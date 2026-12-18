package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"

	// IMPORTANT: Ensure your go.mod file correctly references github.com/fastly/go-fastly/v17
	// If errors persist, try running:
	// go clean -modcache
	// go get -u github.com/fastly/go-fastly/v17/fastly
	// go mod tidy
	"github.com/fastly/go-fastly/v17/fastly"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/lists"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/rules"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/scope"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/signals"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/datadog"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/jira"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/mailinglist"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/microsoftteams"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/opsgenie"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/pagerduty"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/slack"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/alerts/webhook"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/redactions"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/thresholds"
	"github.com/fastly/go-fastly/v17/fastly/ngwaf/v1/workspaces/virtualpatches"
	"github.com/fastly/go-fastly/v17/fastly/objectstorage/accesskeys"

	hcl "github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/zclconf/go-cty/cty"
)

var (
	// Regular expressions for sanitizing names for Terraform.
	nonAlphanumericUnderscore = regexp.MustCompile(`[^a-zA-Z0-9_]`)
	leadingNumeric            = regexp.MustCompile(`^[0-9]`)
	leadingUnderscores        = regexp.MustCompile(`^_+`)
	trailingUnderscores       = regexp.MustCompile(`_+$`)
	multipleUnderscores       = regexp.MustCompile(`__+`)
)

// sanitizeForTerraformResourceName converts a string into a valid Terraform resource name.
// It converts to lowercase, replaces non-alphanumeric characters (except '_') with '_',
// handles leading numbers, and cleans up multiple/leading/trailing underscores.
func sanitizeForTerraformResourceName(name, defaultPrefix string) string {
	if name == "" {
		return defaultPrefix + "_unnamed"
	}

	s := nonAlphanumericUnderscore.ReplaceAllString(name, "_")
	s = strings.ToLower(s)
	s = multipleUnderscores.ReplaceAllString(s, "_")
	s = leadingUnderscores.ReplaceAllString(s, "")
	s = trailingUnderscores.ReplaceAllString(s, "")

	if s == "" {
		return defaultPrefix + "_sanitized_empty" // If name was purely non-alphanumeric like "///"
	}

	if leadingNumeric.MatchString(s) {
		s = "tf_" + s // Prepend "tf_" if it starts with a number
	}
	if s == "_" { // Avoid single underscore names if that was the result
		return defaultPrefix + "_underscore"
	}
	return s
}

// generateWorkspacePrefixedResourceName creates a workspace-prefixed Terraform resource name
// for workspace-scoped NGWAF resources to prevent naming conflicts.
// Format: {sanitized_workspace_id}_{resource_name}_{sanitized_resource_id}
func generateWorkspacePrefixedResourceName(workspaceID, resourceName, resourceID, basePrefix string) string {
	// Sanitize the workspace ID to use as prefix
	sanitizedWorkspaceID := sanitizeForTerraformResourceName(workspaceID, "ws")

	// Sanitize the resource ID to ensure uniqueness
	sanitizedResourceID := sanitizeForTerraformResourceName(resourceID, "id")

	// Generate the base resource name
	var baseResourceName string
	if resourceName == "" {
		// Use a generic name when resource name is empty
		baseResourceName = "resource"
	} else {
		baseResourceName = sanitizeForTerraformResourceName(resourceName, "resource")
	}

	// Combine workspace prefix, resource name, and resource ID to ensure uniqueness
	// Format: {sanitized_workspace_id}_{resource_name}_{sanitized_resource_id}
	return fmt.Sprintf("%s_%s_%s", sanitizedWorkspaceID, baseResourceName, sanitizedResourceID)
}

// validateImportMode validates and normalizes the import mode
func validateImportMode(mode string) string {
	if mode != "all" && mode != "ngwaf" {
		return "all" // default fallback
	}
	return mode
}

// filterServicesByVCLServiceID filters a service list to only the service with the given ID.
// If vclServiceID is empty, the original services slice is returned unmodified.
// An error is returned if the ID is not found or identifies a non-VCL service.
func filterServicesByVCLServiceID(services []*fastly.Service, vclServiceID string) ([]*fastly.Service, error) {
	if vclServiceID == "" {
		return services, nil
	}
	for _, svc := range services {
		if svc.ServiceID != nil && *svc.ServiceID == vclServiceID {
			if svc.Type != nil && *svc.Type != "vcl" {
				return nil, fmt.Errorf("service ID %s is not a VCL service (type: %s)", vclServiceID, *svc.Type)
			}
			return []*fastly.Service{svc}, nil
		}
	}
	return nil, fmt.Errorf("no VCL service found with ID %s", vclServiceID)
}

// Provider flavors supported by the -provider flag. providerBeta targets the
// fastly-beta provider's explicit/default resource family
// (https://registry.terraform.io/providers/fastly/fastly-beta/latest/docs).
const (
	providerClassic = "classic"
	providerBeta    = "beta"
)

// activeProvider is set once from the -provider flag in main() and read by rt().
var activeProvider = providerClassic

// resourceTypeNames maps each logical resource kind this tool discovers to the
// Terraform resource type name under the classic provider and under fastly-beta's
// explicit resource family. An empty beta value means the mapping has not been
// verified against the fastly-beta provider docs yet; rt() skips that resource
// under -provider beta rather than guessing a name that might not exist.
var resourceTypeNames = map[string]struct{ classic, beta string }{
	"service_vcl":     {"fastly_service_vcl", "fastly_service_cdn"},
	"service_compute": {"fastly_service_compute", "fastly_service_compute"},
	// Ambiguous: fastly-beta docs list both service_dynamic_snippet_content.md
	// (likely the auto-family nested equivalent) and service_dynamic_vcl_snippet.md
	// (likely the explicit-family resource). Verify before mapping.
	"service_dynamic_snippet_content": {"fastly_service_dynamic_snippet_content", ""},
	"configstore":                     {"fastly_configstore", "fastly_configstore"},
	"kvstore":                         {"fastly_kvstore", "fastly_kvstore"},
	"secretstore":                     {"fastly_secretstore", "fastly_secretstore"},
	"object_storage_access_keys":      {"fastly_object_storage_access_keys", "fastly_object_storage_access_keys"},
	"tls_subscription":                {"fastly_tls_subscription", "fastly_tls_subscription"},
	"tls_activation":                  {"fastly_tls_activation", "fastly_tls_activation"},
	"tls_certificate":                 {"fastly_tls_certificate", "fastly_tls_certificate"},
	// No matching resource doc found under fastly-beta; verify before mapping.
	"tls_configuration": {"fastly_tls_configuration", ""},
	"tls_private_key":   {"fastly_tls_private_key", "fastly_tls_private_key"},
	// Not present among fastly-beta's documented resources as of this writing;
	// confirm whether dropped, renamed, or simply undocumented pre-release.
	"user":                  {"fastly_user", ""},
	"service_authorization": {"fastly_service_authorization", ""},
	"ngwaf_workspace":       {"fastly_ngwaf_workspace", "fastly_ngwaf_workspace"},
	// fastly-beta splits account/workspace lists and rules into per-type resources
	// (e.g. ngwaf_{country,ip,signal,string,wildcard}_list, ngwaf_{request,signal,
	// rate_limit,templated_signal}_rule). Mapping requires knowing which List.Type/
	// Rule.Type enum value corresponds to which resource name; verify before mapping.
	"ngwaf_account_list":          {"fastly_ngwaf_account_list", ""},
	"ngwaf_account_rule":          {"fastly_ngwaf_account_rule", ""},
	"ngwaf_account_signal":        {"fastly_ngwaf_account_signal", "fastly_ngwaf_signal"},
	"ngwaf_workspace_list":        {"fastly_ngwaf_workspace_list", ""},
	"ngwaf_workspace_rule":        {"fastly_ngwaf_workspace_rule", ""},
	"ngwaf_workspace_signal":      {"fastly_ngwaf_workspace_signal", "fastly_ngwaf_workspace_signal"},
	"ngwaf_alert_datadog":         {"fastly_ngwaf_alert_datadog_integration", "fastly_ngwaf_workspace_alert_datadog_integration"},
	"ngwaf_alert_jira":            {"fastly_ngwaf_alert_jira_integration", "fastly_ngwaf_workspace_alert_jira_integration"},
	"ngwaf_alert_mailing_list":    {"fastly_ngwaf_alert_mailing_list_integration", "fastly_ngwaf_workspace_alert_mailing_list_integration"},
	"ngwaf_alert_microsoft_teams": {"fastly_ngwaf_alert_microsoft_teams_integration", "fastly_ngwaf_workspace_alert_microsoft_teams_integration"},
	"ngwaf_alert_opsgenie":        {"fastly_ngwaf_alert_opsgenie_integration", "fastly_ngwaf_workspace_alert_opsgenie_integration"},
	"ngwaf_alert_pagerduty":       {"fastly_ngwaf_alert_pagerduty_integration", "fastly_ngwaf_workspace_alert_pagerduty_integration"},
	"ngwaf_alert_slack":           {"fastly_ngwaf_alert_slack_integration", "fastly_ngwaf_workspace_alert_slack_integration"},
	"ngwaf_alert_webhook":         {"fastly_ngwaf_alert_webhook_integration", "fastly_ngwaf_workspace_alert_webhook_integration"},
	"ngwaf_redaction":             {"fastly_ngwaf_redaction", "fastly_ngwaf_workspace_redaction"},
	"ngwaf_thresholds":            {"fastly_ngwaf_thresholds", "fastly_ngwaf_workspace_threshold"},
	"ngwaf_virtual_patches":       {"fastly_ngwaf_virtual_patches", "fastly_ngwaf_workspace_virtual_patch"},
}

// queryCoveredResourceTypes are the fastly-beta explicit-family service resource types
// that support Terraform's native `terraform query -generate-config-out` discovery
// (see docs/list-resources in the fastly-beta provider repo). fastly-terraformer does
// not hand-write import blocks for these under -provider beta; instead it emits a
// .tfquery.hcl file and the user runs `terraform query` directly. Verified against
// `terraform providers schema -json` -> list_resource_schemas; diff that output
// against these slices to find new list types.
var queryCoveredResourceTypes = []string{
	"fastly_service_backend",
	"fastly_service_cache_setting",
	"fastly_service_cdn",
	"fastly_service_cdn_acl",
	"fastly_service_cdn_acl_entries",
	"fastly_service_compute",
	"fastly_service_condition",
	"fastly_service_custom_vcl",
	"fastly_service_dictionary",
	"fastly_service_director",
	"fastly_service_domain",
	"fastly_service_gzip",
	"fastly_service_header",
	"fastly_service_healthcheck",
	"fastly_service_image_optimizer_default_settings",
	"fastly_service_logging_bigquery",
	"fastly_service_logging_blobstorage",
	"fastly_service_logging_cloudfiles",
	"fastly_service_logging_datadog",
	"fastly_service_logging_digitalocean",
	"fastly_service_logging_elasticsearch",
	"fastly_service_logging_ftp",
	"fastly_service_logging_gcs",
	"fastly_service_logging_googlepubsub",
	"fastly_service_logging_grafanacloudlogs",
	"fastly_service_logging_heroku",
	"fastly_service_logging_honeycomb",
	"fastly_service_logging_https",
	"fastly_service_logging_kafka",
	"fastly_service_logging_kinesis",
	"fastly_service_logging_loggly",
	"fastly_service_logging_logshuttle",
	"fastly_service_logging_newrelic",
	"fastly_service_logging_newrelicotlp",
	"fastly_service_logging_openstack",
	"fastly_service_logging_papertrail",
	"fastly_service_logging_s3",
	"fastly_service_logging_scalyr",
	"fastly_service_logging_sftp",
	"fastly_service_logging_splunk",
	"fastly_service_logging_sumologic",
	"fastly_service_logging_syslog",
	"fastly_service_ratelimiter",
	"fastly_service_request_setting",
	"fastly_service_resource_link",
	"fastly_service_response_object",
	"fastly_service_settings",
}

// ngwafQueryCoveredResourceTypes are the NGWAF list types discovered via
// `terraform query`. Exceptions deliberately absent (query output unusable, imported
// with hand-written import blocks instead): fastly_ngwaf_workspace_virtual_patch (full
// mostly-disabled catalog per workspace; very slow) and fastly_ngwaf_workspace_threshold
// (empty names fail provider validation).
// fastly_ngwaf_workspace_templated_signal_rule stays here but queryTypesFor drops it
// unless -include-templated-signal-rules is set (platform rules with no conditions fail
// with "Missing rule conditions").
var ngwafQueryCoveredResourceTypes = []string{
	"fastly_ngwaf_country_list",
	"fastly_ngwaf_ip_list",
	"fastly_ngwaf_request_rule",
	"fastly_ngwaf_signal",
	"fastly_ngwaf_signal_list",
	"fastly_ngwaf_signal_rule",
	"fastly_ngwaf_string_list",
	"fastly_ngwaf_wildcard_list",
	"fastly_ngwaf_workspace",
	"fastly_ngwaf_workspace_alert_datadog_integration",
	"fastly_ngwaf_workspace_alert_jira_integration",
	"fastly_ngwaf_workspace_alert_mailing_list_integration",
	"fastly_ngwaf_workspace_alert_microsoft_teams_integration",
	"fastly_ngwaf_workspace_alert_opsgenie_integration",
	"fastly_ngwaf_workspace_alert_pagerduty_integration",
	"fastly_ngwaf_workspace_alert_slack_integration",
	"fastly_ngwaf_workspace_alert_webhook_integration",
	"fastly_ngwaf_workspace_country_list",
	"fastly_ngwaf_workspace_ip_list",
	"fastly_ngwaf_workspace_rate_limit_rule",
	"fastly_ngwaf_workspace_redaction",
	"fastly_ngwaf_workspace_request_rule",
	"fastly_ngwaf_workspace_signal",
	"fastly_ngwaf_workspace_signal_list",
	"fastly_ngwaf_workspace_signal_rule",
	"fastly_ngwaf_workspace_string_list",
	"fastly_ngwaf_workspace_templated_signal_rule",
	"fastly_ngwaf_workspace_wildcard_list",
}

const templatedSignalRuleType = "fastly_ngwaf_workspace_templated_signal_rule"

// queryTypesFor returns the `list` block types for fastly.tfquery.hcl.
// ngwafOnly (-import ngwaf) yields NGWAF types only; excludeNGWAF (-vcl-service-id)
// yields service types only.
func queryTypesFor(ngwafOnly, excludeNGWAF, includeTemplatedSignalRules bool) []string {
	var types []string
	if !ngwafOnly {
		types = append(types, queryCoveredResourceTypes...)
	}
	if !excludeNGWAF {
		for _, t := range ngwafQueryCoveredResourceTypes {
			if t == templatedSignalRuleType && !includeTemplatedSignalRules {
				continue
			}
			types = append(types, t)
		}
	}
	return types
}

// queryCoveredKind reports whether kind is discovered by `terraform query` under the
// active provider, so no hand-written import block should be emitted for it. The
// NGWAF list/rule kinds are split by API Type into several beta resources, all of
// which are query-covered.
func queryCoveredKind(kind string) bool {
	if activeProvider != providerBeta {
		return false
	}
	switch kind {
	case "ngwaf_account_list", "ngwaf_account_rule", "ngwaf_workspace_list", "ngwaf_workspace_rule":
		return true
	}
	t := resourceTypeNames[kind].beta
	return t != "" && (slices.Contains(queryCoveredResourceTypes, t) || slices.Contains(ngwafQueryCoveredResourceTypes, t))
}

// importRT is rt() for importers: it returns "" when the kind should not get a
// hand-written import block (unmapped, or covered by `terraform query`).
func importRT(kind string) string {
	if queryCoveredKind(kind) {
		return ""
	}
	return rt(kind)
}

// skipReason explains why importRT returned "" for kind.
func skipReason(kind string) string {
	if queryCoveredKind(kind) {
		return "covered by `terraform query` (fastly.tfquery.hcl)"
	}
	return fmt.Sprintf("not yet mapped for the %s provider", activeProvider)
}

// listUnlessCovered runs a go-fastly List call, except when kind is covered by
// `terraform query`, in which case it returns an empty result without hitting the
// (throttled) API.
func listUnlessCovered[I, T any](kind string, list func(context.Context, *fastly.Client, I) (*T, error), client *fastly.Client, input I) (*T, error) {
	if queryCoveredKind(kind) {
		return new(T), nil
	}
	return list(context.Background(), client, input)
}

// rt returns the Terraform resource type name for kind under the active provider
// flavor. It returns "" if the mapping for that flavor hasn't been verified yet;
// callers must check for that and skip rather than emit a guessed resource type.
func rt(kind string) string {
	entry, ok := resourceTypeNames[kind]
	if !ok {
		log.Fatalf("internal error: unknown resource kind %q", kind)
	}
	if activeProvider == providerBeta {
		return entry.beta
	}
	return entry.classic
}

// writeQueryFile writes a .tfquery.hcl file with one `list` block per resource type,
// for use with `terraform query -generate-config-out=<file>`. limit overrides
// Terraform's default of 100 results per list block; 0 omits the attribute.
func writeQueryFile(path, providerLocalName string, types []string, limit int) error {
	queryFile := hclwrite.NewEmptyFile()
	queryBody := queryFile.Body()
	for _, resourceType := range types {
		listBlock := queryBody.AppendNewBlock("list", []string{resourceType, "all"})
		listBody := listBlock.Body()
		listBody.SetAttributeTraversal("provider", hcl.Traversal{
			hcl.TraverseRoot{Name: providerLocalName},
		})
		if limit > 0 {
			listBody.SetAttributeValue("limit", cty.NumberIntVal(int64(limit)))
		}
		queryBody.AppendNewline()
	}
	return os.WriteFile(path, queryFile.Bytes(), 0644)
}

// importNGWAFWorkspaces handles importing NGWAF workspace resources
func importNGWAFWorkspaces(client *fastly.Client, rootBody *hclwrite.Body) (*workspaces.Workspaces, int, error) {
	fmt.Println("\nFetching NGWAF workspaces...")
	ngwafWorkspaces, err := workspaces.List(context.Background(), client, &workspaces.ListInput{})
	if err != nil {
		log.Printf("Error listing NGWAF workspaces: %v. Skipping NGWAF workspace imports.", err)
		return nil, 0, err
	}

	resourceType := importRT("ngwaf_workspace")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF workspace imports: %s.\n", skipReason("ngwaf_workspace"))
		return ngwafWorkspaces, 0, nil
	}

	importCount := 0
	if len(ngwafWorkspaces.Data) == 0 {
		fmt.Println("No NGWAF workspaces found for this account.")
	} else {
		fmt.Printf("Found %d NGWAF workspace(s). Adding to import.tf...\n", len(ngwafWorkspaces.Data))

		for _, workspace := range ngwafWorkspaces.Data {
			if workspace.WorkspaceID == "" {
				log.Printf("Skipping NGWAF workspace with empty ID (Name: %s)\n", workspace.Name)
				continue
			}

			// Sanitize the workspace name for the Terraform resource
			tfWorkspaceResourceName := sanitizeForTerraformResourceName(workspace.Name, "ngwaf_workspace")
			if workspace.Name == "" || tfWorkspaceResourceName == "ngwaf_workspace_unnamed" || tfWorkspaceResourceName == "ngwaf_workspace_sanitized_empty" {
				// If original workspace name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(workspace.WorkspaceID, "ws")
				tfWorkspaceResourceName = fmt.Sprintf("ngwaf_workspace_%s", sanitizedIDForName)
			}

			// Create the import block for the NGWAF workspace
			workspaceImportBlock := rootBody.AppendNewBlock("import", nil)
			workspaceImportBody := workspaceImportBlock.Body()
			workspaceImportBody.SetAttributeValue("id", cty.StringVal(workspace.WorkspaceID))

			// Set the Terraform resource type and name
			// Note: Using fastly_ngwaf_workspace based on Fastly provider conventions
			// This should match the actual Terraform provider resource name for NGWAF workspaces
			workspaceImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfWorkspaceResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for NGWAF workspace: %s (ID: %s) as %s.%s\n", workspace.Name, workspace.WorkspaceID, resourceType, tfWorkspaceResourceName)
		}
	}

	return ngwafWorkspaces, importCount, nil
}

// importNGWAFAccountLists handles importing NGWAF account list resources
func importNGWAFAccountLists(client *fastly.Client, rootBody *hclwrite.Body) (*lists.Lists, int, error) {
	fmt.Println("\nFetching NGWAF account lists...")
	if queryCoveredKind("ngwaf_account_list") {
		fmt.Printf("Skipping NGWAF account list imports: %s.\n", skipReason("ngwaf_account_list"))
		return nil, 0, nil
	}
	accountScope := &scope.Scope{
		Type:      scope.ScopeTypeAccount,
		AppliesTo: []string{"*"},
	}

	ngwafLists, err := lists.ListLists(context.Background(), client, &lists.ListInput{Scope: accountScope})
	if err != nil {
		log.Printf("Error listing NGWAF account lists: %v. Skipping NGWAF list imports.", err)
		return nil, 0, err
	}

	resourceType := importRT("ngwaf_account_list")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF account list imports: %s.\n", skipReason("ngwaf_account_list"))
		return ngwafLists, 0, nil
	}

	importCount := 0
	if len(ngwafLists.Data) == 0 {
		fmt.Println("No NGWAF account lists found for this account.")
	} else {
		fmt.Printf("Found %d NGWAF account list(s). Adding to import.tf...\n", len(ngwafLists.Data))

		for _, list := range ngwafLists.Data {
			if list.ListID == "" {
				log.Printf("Skipping NGWAF account list with empty ID (Name: %s)\n", list.Name)
				continue
			}

			// Sanitize the list name for the Terraform resource
			tfListResourceName := sanitizeForTerraformResourceName(list.Name, "ngwaf_account_list")
			if list.Name == "" || tfListResourceName == "ngwaf_account_list_unnamed" || tfListResourceName == "ngwaf_account_list_sanitized_empty" {
				// If original list name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(list.ListID, "list")
				tfListResourceName = fmt.Sprintf("ngwaf_account_list_%s", sanitizedIDForName)
			}

			// Create the import block for the NGWAF account list
			listImportBlock := rootBody.AppendNewBlock("import", nil)
			listImportBody := listImportBlock.Body()
			listImportBody.SetAttributeValue("id", cty.StringVal(list.ListID))

			// Set the Terraform resource type and name
			listImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfListResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for NGWAF account list: %s (ID: %s) as %s.%s\n", list.Name, list.ListID, resourceType, tfListResourceName)
		}
	}

	return ngwafLists, importCount, nil
}

// importNGWAFAccountRules handles importing NGWAF account rule resources
func importNGWAFAccountRules(client *fastly.Client, rootBody *hclwrite.Body) (*rules.Rules, int, error) {
	fmt.Println("\nFetching NGWAF account rules...")
	if queryCoveredKind("ngwaf_account_rule") {
		fmt.Printf("Skipping NGWAF account rule imports: %s.\n", skipReason("ngwaf_account_rule"))
		return nil, 0, nil
	}
	accountScope := &scope.Scope{
		Type:      scope.ScopeTypeAccount,
		AppliesTo: []string{"*"},
	}

	ngwafRules, err := rules.List(context.Background(), client, &rules.ListInput{Scope: accountScope})
	if err != nil {
		log.Printf("Error listing NGWAF account rules: %v. Skipping NGWAF rule imports.", err)
		return nil, 0, err
	}

	resourceType := importRT("ngwaf_account_rule")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF account rule imports: %s.\n", skipReason("ngwaf_account_rule"))
		return ngwafRules, 0, nil
	}

	importCount := 0
	if len(ngwafRules.Data) == 0 {
		fmt.Println("No NGWAF account rules found for this account.")
	} else {
		fmt.Printf("Found %d NGWAF account rule(s). Adding to import.tf...\n", len(ngwafRules.Data))

		for _, rule := range ngwafRules.Data {
			if rule.RuleID == "" {
				log.Printf("Skipping NGWAF account rule with empty ID (Description: %s)\n", rule.Description)
				continue
			}

			// Sanitize the rule description for the Terraform resource name
			tfRuleResourceName := sanitizeForTerraformResourceName(rule.Description, "ngwaf_account_rule")
			if rule.Description == "" || tfRuleResourceName == "ngwaf_account_rule_unnamed" || tfRuleResourceName == "ngwaf_account_rule_sanitized_empty" {
				// If original rule description was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(rule.RuleID, "rule")
				tfRuleResourceName = fmt.Sprintf("ngwaf_account_rule_%s", sanitizedIDForName)
			}

			// Create the import block for the NGWAF account rule
			ruleImportBlock := rootBody.AppendNewBlock("import", nil)
			ruleImportBody := ruleImportBlock.Body()
			ruleImportBody.SetAttributeValue("id", cty.StringVal(rule.RuleID))

			// Set the Terraform resource type and name
			ruleImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfRuleResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for NGWAF account rule: %s (ID: %s) as %s.%s\n", rule.Description, rule.RuleID, resourceType, tfRuleResourceName)
		}
	}

	return ngwafRules, importCount, nil
}

// importNGWAFAccountSignals handles importing NGWAF account signal resources
func importNGWAFAccountSignals(client *fastly.Client, rootBody *hclwrite.Body) (*signals.Signals, int, error) {
	fmt.Println("\nFetching NGWAF account signals...")
	if queryCoveredKind("ngwaf_account_signal") {
		fmt.Printf("Skipping NGWAF account signal imports: %s.\n", skipReason("ngwaf_account_signal"))
		return nil, 0, nil
	}
	accountScope := &scope.Scope{
		Type:      scope.ScopeTypeAccount,
		AppliesTo: []string{"*"},
	}

	ngwafSignals, err := signals.List(context.Background(), client, &signals.ListInput{Scope: accountScope})
	if err != nil {
		log.Printf("Error listing NGWAF account signals: %v. Skipping NGWAF signal imports.", err)
		return nil, 0, err
	}

	resourceType := importRT("ngwaf_account_signal")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF account signal imports: %s.\n", skipReason("ngwaf_account_signal"))
		return ngwafSignals, 0, nil
	}

	importCount := 0
	if len(ngwafSignals.Data) == 0 {
		fmt.Println("No NGWAF account signals found for this account.")
	} else {
		fmt.Printf("Found %d NGWAF account signal(s). Adding to import.tf...\n", len(ngwafSignals.Data))

		for _, signal := range ngwafSignals.Data {
			if signal.SignalID == "" {
				log.Printf("Skipping NGWAF account signal with empty ID (Name: %s)\n", signal.Name)
				continue
			}

			// Sanitize the signal name for the Terraform resource
			tfSignalResourceName := sanitizeForTerraformResourceName(signal.Name, "ngwaf_account_signal")
			if signal.Name == "" || tfSignalResourceName == "ngwaf_account_signal_unnamed" || tfSignalResourceName == "ngwaf_account_signal_sanitized_empty" {
				// If original signal name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(signal.SignalID, "signal")
				tfSignalResourceName = fmt.Sprintf("ngwaf_account_signal_%s", sanitizedIDForName)
			}

			// Create the import block for the NGWAF account signal
			signalImportBlock := rootBody.AppendNewBlock("import", nil)
			signalImportBody := signalImportBlock.Body()
			signalImportBody.SetAttributeValue("id", cty.StringVal(signal.SignalID))

			// Set the Terraform resource type and name
			signalImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfSignalResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for NGWAF account signal: %s (ID: %s) as %s.%s\n", signal.Name, signal.SignalID, resourceType, tfSignalResourceName)
		}
	}

	return ngwafSignals, importCount, nil
}

// importConfigStores handles importing Fastly Config Store resources
func importConfigStores(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly Config Stores...")

	configStores, err := client.ListConfigStores(context.Background(), &fastly.ListConfigStoresInput{})
	if err != nil {
		log.Printf("Error listing Config Stores: %v. Skipping Config Store imports.", err)
		return 0, err
	}

	resourceType := rt("configstore")
	if resourceType == "" {
		fmt.Printf("Skipping Config Store imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(configStores) == 0 {
		fmt.Println("No Config Stores found for this account.")
	} else {
		fmt.Printf("Found %d Config Store(s). Adding to import.tf...\n", len(configStores))

		for _, store := range configStores {
			if store.StoreID == "" {
				log.Printf("Skipping Config Store with empty ID (Name: %s)\n", store.Name)
				continue
			}

			// Sanitize the store name for the Terraform resource
			tfStoreResourceName := sanitizeForTerraformResourceName(store.Name, "configstore")
			if store.Name == "" || tfStoreResourceName == "configstore_unnamed" || tfStoreResourceName == "configstore_sanitized_empty" {
				// If original store name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(store.StoreID, "store")
				tfStoreResourceName = fmt.Sprintf("configstore_%s", sanitizedIDForName)
			}

			// Create the import block for the Config Store
			storeImportBlock := rootBody.AppendNewBlock("import", nil)
			storeImportBody := storeImportBlock.Body()
			storeImportBody.SetAttributeValue("id", cty.StringVal(store.StoreID))

			// Set the Terraform resource type and name
			storeImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfStoreResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for Config Store: %s (ID: %s) as %s.%s\n", store.Name, store.StoreID, resourceType, tfStoreResourceName)
		}
	}

	return importCount, nil
}

// importKVStores handles importing Fastly KV Store resources
func importKVStores(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly KV Stores...")

	kvStoresResponse, err := client.ListKVStores(context.Background(), &fastly.ListKVStoresInput{})
	if err != nil {
		log.Printf("Error listing KV Stores: %v. Skipping KV Store imports.", err)
		return 0, err
	}

	resourceType := rt("kvstore")
	if resourceType == "" {
		fmt.Printf("Skipping KV Store imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(kvStoresResponse.Data) == 0 {
		fmt.Println("No KV Stores found for this account.")
	} else {
		fmt.Printf("Found %d KV Store(s). Adding to import.tf...\n", len(kvStoresResponse.Data))

		for _, store := range kvStoresResponse.Data {
			if store.StoreID == "" {
				log.Printf("Skipping KV Store with empty ID (Name: %s)\n", store.Name)
				continue
			}

			// Sanitize the store name for the Terraform resource
			tfStoreResourceName := sanitizeForTerraformResourceName(store.Name, "kvstore")
			if store.Name == "" || tfStoreResourceName == "kvstore_unnamed" || tfStoreResourceName == "kvstore_sanitized_empty" {
				// If original store name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(store.StoreID, "store")
				tfStoreResourceName = fmt.Sprintf("kvstore_%s", sanitizedIDForName)
			}

			// Create the import block for the KV Store
			storeImportBlock := rootBody.AppendNewBlock("import", nil)
			storeImportBody := storeImportBlock.Body()
			storeImportBody.SetAttributeValue("id", cty.StringVal(store.StoreID))

			// Set the Terraform resource type and name
			storeImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfStoreResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for KV Store: %s (ID: %s) as %s.%s\n", store.Name, store.StoreID, resourceType, tfStoreResourceName)
		}
	}

	return importCount, nil
}

// importSecretStores handles importing Fastly Secret Store resources
func importSecretStores(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly Secret Stores...")

	secretStoresResponse, err := client.ListSecretStores(context.Background(), &fastly.ListSecretStoresInput{})
	if err != nil {
		log.Printf("Error listing Secret Stores: %v. Skipping Secret Store imports.", err)
		return 0, err
	}

	resourceType := rt("secretstore")
	if resourceType == "" {
		fmt.Printf("Skipping Secret Store imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(secretStoresResponse.Data) == 0 {
		fmt.Println("No Secret Stores found for this account.")
	} else {
		fmt.Printf("Found %d Secret Store(s). Adding to import.tf...\n", len(secretStoresResponse.Data))

		for _, store := range secretStoresResponse.Data {
			if store.StoreID == "" {
				log.Printf("Skipping Secret Store with empty ID (Name: %s)\n", store.Name)
				continue
			}

			// Sanitize the store name for the Terraform resource
			tfStoreResourceName := sanitizeForTerraformResourceName(store.Name, "secretstore")
			if store.Name == "" || tfStoreResourceName == "secretstore_unnamed" || tfStoreResourceName == "secretstore_sanitized_empty" {
				// If original store name was empty or problematic, use sanitized ID for a more stable name
				sanitizedIDForName := sanitizeForTerraformResourceName(store.StoreID, "store")
				tfStoreResourceName = fmt.Sprintf("secretstore_%s", sanitizedIDForName)
			}

			// Create the import block for the Secret Store
			storeImportBlock := rootBody.AppendNewBlock("import", nil)
			storeImportBody := storeImportBlock.Body()
			storeImportBody.SetAttributeValue("id", cty.StringVal(store.StoreID))

			// Set the Terraform resource type and name
			storeImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfStoreResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for Secret Store: %s (ID: %s) as %s.%s\n", store.Name, store.StoreID, resourceType, tfStoreResourceName)
		}
	}

	return importCount, nil
}

// generateObjectStorageAccessKeyResourceName creates a Terraform resource name for an
// Object Storage access key. It uses the sanitized description when available, falling
// back to the access key ID, and always appends the sanitized access key ID as a suffix
// to ensure uniqueness, since access key descriptions are not guaranteed to be unique.
func generateObjectStorageAccessKeyResourceName(description, accessKeyID string) string {
	// Generate the base resource name using the description if available, otherwise use ID
	var baseName string
	if description != "" {
		baseName = sanitizeForTerraformResourceName(description, "object_storage_access_key")
	} else {
		baseName = sanitizeForTerraformResourceName(accessKeyID, "object_storage_access_key")
	}

	// Ensure uniqueness by adding the access key ID suffix (descriptions are not unique)
	sanitizedAccessKeyID := sanitizeForTerraformResourceName(accessKeyID, "id")
	return fmt.Sprintf("%s_%s", baseName, sanitizedAccessKeyID)
}

// importObjectStorageAccessKeys handles importing Fastly Object Storage access key resources.
// Note: Object Storage buckets and their contents are not managed by the Fastly Terraform
// provider. They must be maintained with the AWS S3 provider via Fastly Object Storage's
// S3-compatible API, so access keys are the only Object Storage resource imported here.
func importObjectStorageAccessKeys(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly Object Storage access keys...")
	fmt.Println("Note: Object Storage buckets and their contents are not managed by the Fastly Terraform provider.")
	fmt.Println("      Maintain them with the AWS S3 provider using Fastly Object Storage's S3-compatible API:")
	fmt.Println("      https://registry.terraform.io/providers/fastly/fastly/latest/docs/guides/fastly_object_storage")

	accessKeysResponse, err := accesskeys.ListAccessKeys(context.Background(), client)
	if err != nil {
		log.Printf("Error listing Object Storage access keys: %v. Skipping Object Storage access key imports.", err)
		return 0, err
	}

	resourceType := rt("object_storage_access_keys")
	if resourceType == "" {
		fmt.Printf("Skipping Object Storage access key imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(accessKeysResponse.Data) == 0 {
		fmt.Println("No Object Storage access keys found for this account.")
	} else {
		fmt.Printf("Found %d Object Storage access key(s). Adding to import.tf...\n", len(accessKeysResponse.Data))

		for _, accessKey := range accessKeysResponse.Data {
			if accessKey.AccessKeyID == "" {
				log.Printf("Skipping Object Storage access key with empty ID (Description: %s)", accessKey.Description)
				continue
			}

			// Generate a unique resource name from the description and access key ID
			tfAccessKeyResourceName := generateObjectStorageAccessKeyResourceName(accessKey.Description, accessKey.AccessKeyID)

			// Create the import block for the Object Storage access key
			accessKeyImportBlock := rootBody.AppendNewBlock("import", nil)
			accessKeyImportBody := accessKeyImportBlock.Body()
			accessKeyImportBody.SetAttributeValue("id", cty.StringVal(accessKey.AccessKeyID))

			// Set the Terraform resource type and name
			accessKeyImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfAccessKeyResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for Object Storage access key: %s (ID: %s) as %s.%s\n", accessKey.Description, accessKey.AccessKeyID, resourceType, tfAccessKeyResourceName)
		}
	}

	return importCount, nil
}

// importTLSSubscriptions handles importing Fastly TLS subscription resources
func importTLSSubscriptions(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly TLS subscriptions...")

	tlsSubscriptions, err := client.ListTLSSubscriptions(context.Background(), &fastly.ListTLSSubscriptionsInput{})
	if err != nil {
		log.Printf("Error listing TLS subscriptions: %v. Skipping TLS subscription imports.", err)
		return 0, err
	}

	resourceType := rt("tls_subscription")
	if resourceType == "" {
		fmt.Printf("Skipping TLS subscription imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(tlsSubscriptions) == 0 {
		fmt.Println("No TLS subscriptions found for this account.")
	} else {
		fmt.Printf("Found %d TLS subscription(s). Adding to import.tf...\n", len(tlsSubscriptions))

		for _, subscription := range tlsSubscriptions {
			if subscription.ID == "" {
				log.Printf("Skipping TLS subscription with empty ID\n")
				continue
			}

			// Sanitize the subscription ID for the Terraform resource name
			tfSubscriptionResourceName := sanitizeForTerraformResourceName(subscription.ID, "tls_subscription")

			// Create the import block for the TLS subscription
			subscriptionImportBlock := rootBody.AppendNewBlock("import", nil)
			subscriptionImportBody := subscriptionImportBlock.Body()
			subscriptionImportBody.SetAttributeValue("id", cty.StringVal(subscription.ID))

			// Set the Terraform resource type and name
			subscriptionImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfSubscriptionResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for TLS subscription: %s as %s.%s\n", subscription.ID, resourceType, tfSubscriptionResourceName)
		}
	}

	return importCount, nil
}

// importTLSActivations handles importing Fastly TLS activation resources
func importTLSActivations(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly TLS activations...")

	tlsActivations, err := client.ListTLSActivations(context.Background(), &fastly.ListTLSActivationsInput{})
	if err != nil {
		log.Printf("Error listing TLS activations: %v. Skipping TLS activation imports.", err)
		return 0, err
	}

	resourceType := rt("tls_activation")
	if resourceType == "" {
		fmt.Printf("Skipping TLS activation imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(tlsActivations) == 0 {
		fmt.Println("No TLS activations found for this account.")
	} else {
		fmt.Printf("Found %d TLS activation(s). Adding to import.tf...\n", len(tlsActivations))

		for _, activation := range tlsActivations {
			if activation.ID == "" {
				log.Printf("Skipping TLS activation with empty ID\n")
				continue
			}

			// Verify the activation still resolves before writing an import block for it;
			// the list endpoint can return stale/removed activations that 404 on GET.
			if _, getErr := client.GetTLSActivation(context.Background(), &fastly.GetTLSActivationInput{ID: activation.ID}); getErr != nil {
				if httpErr, ok := getErr.(*fastly.HTTPError); ok && httpErr.IsNotFound() {
					log.Printf("Skipping TLS activation %s: no longer found (404)\n", activation.ID)
				} else {
					log.Printf("Skipping TLS activation %s: error verifying it still exists: %v\n", activation.ID, getErr)
				}
				continue
			}

			// Sanitize the activation ID for the Terraform resource name
			tfActivationResourceName := sanitizeForTerraformResourceName(activation.ID, "tls_activation")

			// Create the import block for the TLS activation
			activationImportBlock := rootBody.AppendNewBlock("import", nil)
			activationImportBody := activationImportBlock.Body()
			activationImportBody.SetAttributeValue("id", cty.StringVal(activation.ID))

			// Set the Terraform resource type and name
			activationImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfActivationResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for TLS activation: %s as %s.%s\n", activation.ID, resourceType, tfActivationResourceName)
		}
	}

	return importCount, nil
}

// importTLSCertificates handles importing Fastly TLS certificate resources
func importTLSCertificates(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly TLS certificates...")

	tlsCertificates, err := client.ListCustomTLSCertificates(context.Background(), &fastly.ListCustomTLSCertificatesInput{})
	if err != nil {
		log.Printf("Error listing TLS certificates: %v. Skipping TLS certificate imports.", err)
		return 0, err
	}

	resourceType := rt("tls_certificate")
	if resourceType == "" {
		fmt.Printf("Skipping TLS certificate imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(tlsCertificates) == 0 {
		fmt.Println("No TLS certificates found for this account.")
	} else {
		fmt.Printf("Found %d TLS certificate(s). Adding to import.tf...\n", len(tlsCertificates))

		for _, certificate := range tlsCertificates {
			if certificate.ID == "" {
				log.Printf("Skipping TLS certificate with empty ID\n")
				continue
			}

			// Sanitize the certificate ID for the Terraform resource name
			tfCertificateResourceName := sanitizeForTerraformResourceName(certificate.ID, "tls_certificate")

			// Create the import block for the TLS certificate
			certificateImportBlock := rootBody.AppendNewBlock("import", nil)
			certificateImportBody := certificateImportBlock.Body()
			certificateImportBody.SetAttributeValue("id", cty.StringVal(certificate.ID))

			// Set the Terraform resource type and name
			certificateImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfCertificateResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for TLS certificate: %s as %s.%s\n", certificate.ID, resourceType, tfCertificateResourceName)
		}
	}

	return importCount, nil
}

// importTLSConfigurations handles importing Fastly TLS configuration resources
func importTLSConfigurations(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly TLS configurations...")

	tlsConfigurations, err := client.ListCustomTLSConfigurations(context.Background(), &fastly.ListCustomTLSConfigurationsInput{})
	if err != nil {
		log.Printf("Error listing TLS configurations: %v. Skipping TLS configuration imports.", err)
		return 0, err
	}

	resourceType := rt("tls_configuration")
	if resourceType == "" {
		fmt.Printf("Skipping TLS configuration imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(tlsConfigurations) == 0 {
		fmt.Println("No TLS configurations found for this account.")
	} else {
		fmt.Printf("Found %d TLS configuration(s). Adding to import.tf...\n", len(tlsConfigurations))

		for _, configuration := range tlsConfigurations {
			if configuration.ID == "" {
				log.Printf("Skipping TLS configuration with empty ID\n")
				continue
			}

			// Sanitize the configuration ID for the Terraform resource name
			tfConfigurationResourceName := sanitizeForTerraformResourceName(configuration.ID, "tls_configuration")

			// Create the import block for the TLS configuration
			configurationImportBlock := rootBody.AppendNewBlock("import", nil)
			configurationImportBody := configurationImportBlock.Body()
			configurationImportBody.SetAttributeValue("id", cty.StringVal(configuration.ID))

			// Set the Terraform resource type and name
			configurationImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfConfigurationResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for TLS configuration: %s as %s.%s\n", configuration.ID, resourceType, tfConfigurationResourceName)
		}
	}

	return importCount, nil
}

// importTLSPrivateKeys handles importing Fastly TLS private key resources
func importTLSPrivateKeys(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly TLS private keys...")

	tlsPrivateKeys, err := client.ListPrivateKeys(context.Background(), &fastly.ListPrivateKeysInput{})
	if err != nil {
		log.Printf("Error listing TLS private keys: %v. Skipping TLS private key imports.", err)
		return 0, err
	}

	resourceType := rt("tls_private_key")
	if resourceType == "" {
		fmt.Printf("Skipping TLS private key imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(tlsPrivateKeys) == 0 {
		fmt.Println("No TLS private keys found for this account.")
	} else {
		fmt.Printf("Found %d TLS private key(s). Adding to import.tf...\n", len(tlsPrivateKeys))

		for _, privateKey := range tlsPrivateKeys {
			if privateKey.ID == "" {
				log.Printf("Skipping TLS private key with empty ID\n")
				continue
			}

			// Sanitize the private key ID for the Terraform resource name
			tfPrivateKeyResourceName := sanitizeForTerraformResourceName(privateKey.ID, "tls_private_key")

			// Create the import block for the TLS private key
			privateKeyImportBlock := rootBody.AppendNewBlock("import", nil)
			privateKeyImportBody := privateKeyImportBlock.Body()
			privateKeyImportBody.SetAttributeValue("id", cty.StringVal(privateKey.ID))

			// Set the Terraform resource type and name
			privateKeyImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfPrivateKeyResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for TLS private key: %s as %s.%s\n", privateKey.ID, resourceType, tfPrivateKeyResourceName)
		}
	}

	return importCount, nil
}

// importUsers handles importing Fastly user resources
func importUsers(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly users...")

	users, err := client.ListCustomerUsers(context.Background(), &fastly.ListCustomerUsersInput{})
	if err != nil {
		log.Printf("Error listing users: %v. Skipping user imports.", err)
		return 0, err
	}

	resourceType := rt("user")
	if resourceType == "" {
		fmt.Printf("Skipping user imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if len(users) == 0 {
		fmt.Println("No users found for this account.")
	} else {
		fmt.Printf("Found %d user(s). Adding to import.tf...\n", len(users))

		for _, user := range users {
			if user.UserID == nil || *user.UserID == "" {
				log.Printf("Skipping user with empty ID\n")
				continue
			}

			userID := *user.UserID
			var userName string
			if user.Name != nil {
				userName = *user.Name
			}

			// Generate resource name using user name if available, otherwise use ID
			var tfUserResourceName string
			if userName != "" {
				tfUserResourceName = sanitizeForTerraformResourceName(userName, "user")
			} else {
				tfUserResourceName = sanitizeForTerraformResourceName(userID, "user")
			}

			// Ensure uniqueness by adding user ID suffix
			sanitizedUserID := sanitizeForTerraformResourceName(userID, "id")
			tfUserResourceName = fmt.Sprintf("%s_%s", tfUserResourceName, sanitizedUserID)

			userImportBlock := rootBody.AppendNewBlock("import", nil)
			userImportBody := userImportBlock.Body()
			userImportBody.SetAttributeValue("id", cty.StringVal(userID))

			userImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfUserResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("  Added import for user: %s (ID: %s) as %s.%s\n", userName, userID, resourceType, tfUserResourceName)
		}
	}

	return importCount, nil
}

// importServiceAuthorizations handles importing Fastly service authorization resources
func importServiceAuthorizations(client *fastly.Client, rootBody *hclwrite.Body) (int, error) {
	fmt.Println("\nFetching Fastly service authorizations...")

	serviceAuthorizations, err := client.ListServiceAuthorizations(context.Background(), &fastly.ListServiceAuthorizationsInput{})
	if err != nil {
		log.Printf("Error listing service authorizations: %v. Skipping service authorization imports.", err)
		return 0, err
	}

	resourceType := rt("service_authorization")
	if resourceType == "" {
		fmt.Printf("Skipping service authorization imports: not yet mapped for the %s provider.\n", activeProvider)
		return 0, nil
	}

	importCount := 0
	if serviceAuthorizations == nil || len(serviceAuthorizations.Items) == 0 {
		fmt.Println("No service authorizations found for this account.")
	} else {
		fmt.Printf("Found %d service authorization(s). Adding to import.tf...\n", len(serviceAuthorizations.Items))

		for _, serviceAuth := range serviceAuthorizations.Items {
			if serviceAuth.ID == "" {
				log.Printf("Skipping service authorization with empty ID\n")
				continue
			}

			serviceAuthID := serviceAuth.ID

			// Generate resource name using service auth ID
			tfServiceAuthResourceName := sanitizeForTerraformResourceName(serviceAuthID, "service_authorization")

			serviceAuthImportBlock := rootBody.AppendNewBlock("import", nil)
			serviceAuthImportBody := serviceAuthImportBlock.Body()
			serviceAuthImportBody.SetAttributeValue("id", cty.StringVal(serviceAuthID))

			serviceAuthImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfServiceAuthResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			// Show service and user info if available
			var serviceInfo, userInfo string
			if serviceAuth.Service != nil && serviceAuth.Service.ID != "" {
				serviceInfo = fmt.Sprintf("Service: %s", serviceAuth.Service.ID)
			}
			if serviceAuth.User != nil && serviceAuth.User.ID != "" {
				userInfo = fmt.Sprintf("User: %s", serviceAuth.User.ID)
			}

			fmt.Printf("  Added import for service authorization: %s (%s, %s) as %s.%s\n", serviceAuthID, serviceInfo, userInfo, resourceType, tfServiceAuthResourceName)
		}
	}

	return importCount, nil
}

// importNGWAFWorkspaceLists handles importing NGWAF workspace-scoped list resources
func importNGWAFWorkspaceLists(client *fastly.Client, rootBody *hclwrite.Body, ngwafWorkspaces *workspaces.Workspaces) (int, error) {
	importCount := 0

	if ngwafWorkspaces == nil || len(ngwafWorkspaces.Data) == 0 {
		fmt.Println("No workspaces available for workspace-scoped list imports.")
		return 0, nil
	}

	resourceType := importRT("ngwaf_workspace_list")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF workspace list imports: %s.\n", skipReason("ngwaf_workspace_list"))
		return 0, nil
	}

	fmt.Println("\nFetching NGWAF workspace-scoped lists...")

	for _, workspace := range ngwafWorkspaces.Data {
		if workspace.WorkspaceID == "" {
			continue
		}

		fmt.Printf("  Fetching lists for workspace: %s (ID: %s)\n", workspace.Name, workspace.WorkspaceID)

		workspaceScope := &scope.Scope{
			Type:      scope.ScopeTypeWorkspace,
			AppliesTo: []string{workspace.WorkspaceID},
		}

		ngwafLists, err := lists.ListLists(context.Background(), client, &lists.ListInput{Scope: workspaceScope})
		if err != nil {
			log.Printf("Error listing NGWAF lists for workspace %s: %v. Skipping.", workspace.WorkspaceID, err)
			continue
		}

		if len(ngwafLists.Data) == 0 {
			fmt.Printf("    No lists found for workspace %s\n", workspace.WorkspaceID)
			continue
		}

		fmt.Printf("    Found %d list(s) for workspace %s\n", len(ngwafLists.Data), workspace.WorkspaceID)

		for _, list := range ngwafLists.Data {
			if list.ListID == "" {
				log.Printf("Skipping NGWAF workspace list with empty ID (Name: %s) in workspace %s\n", list.Name, workspace.WorkspaceID)
				continue
			}

			importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, list.ListID)

			// Generate workspace-prefixed resource name to prevent conflicts
			tfListResourceName := generateWorkspacePrefixedResourceName(
				workspace.WorkspaceID,
				list.Name,
				list.ListID,
				"ngwaf_workspace_list",
			)

			listImportBlock := rootBody.AppendNewBlock("import", nil)
			listImportBody := listImportBlock.Body()
			listImportBody.SetAttributeValue("id", cty.StringVal(importID))

			listImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfListResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("    Added import for NGWAF workspace list: %s (ID: %s) as %s.%s\n", list.Name, importID, resourceType, tfListResourceName)
		}
	}

	return importCount, nil
}

// importNGWAFWorkspaceRules handles importing NGWAF workspace-scoped rule resources
func importNGWAFWorkspaceRules(client *fastly.Client, rootBody *hclwrite.Body, ngwafWorkspaces *workspaces.Workspaces) (int, error) {
	importCount := 0

	if ngwafWorkspaces == nil || len(ngwafWorkspaces.Data) == 0 {
		fmt.Println("No workspaces available for workspace-scoped rule imports.")
		return 0, nil
	}

	resourceType := importRT("ngwaf_workspace_rule")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF workspace rule imports: %s.\n", skipReason("ngwaf_workspace_rule"))
		return 0, nil
	}

	fmt.Println("\nFetching NGWAF workspace-scoped rules...")

	for _, workspace := range ngwafWorkspaces.Data {
		if workspace.WorkspaceID == "" {
			continue
		}

		fmt.Printf("  Fetching rules for workspace: %s (ID: %s)\n", workspace.Name, workspace.WorkspaceID)

		workspaceScope := &scope.Scope{
			Type:      scope.ScopeTypeWorkspace,
			AppliesTo: []string{workspace.WorkspaceID},
		}

		ngwafRules, err := rules.List(context.Background(), client, &rules.ListInput{Scope: workspaceScope})
		if err != nil {
			log.Printf("Error listing NGWAF rules for workspace %s: %v. Skipping.", workspace.WorkspaceID, err)
			continue
		}

		if len(ngwafRules.Data) == 0 {
			fmt.Printf("    No rules found for workspace %s\n", workspace.WorkspaceID)
			continue
		}

		fmt.Printf("    Found %d rule(s) for workspace %s\n", len(ngwafRules.Data), workspace.WorkspaceID)

		for _, rule := range ngwafRules.Data {
			if rule.RuleID == "" {
				log.Printf("Skipping NGWAF workspace rule with empty ID (Description: %s) in workspace %s\n", rule.Description, workspace.WorkspaceID)
				continue
			}

			importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, rule.RuleID)

			// Generate workspace-prefixed resource name to prevent conflicts
			tfRuleResourceName := generateWorkspacePrefixedResourceName(
				workspace.WorkspaceID,
				rule.Description,
				rule.RuleID,
				"ngwaf_workspace_rule",
			)

			ruleImportBlock := rootBody.AppendNewBlock("import", nil)
			ruleImportBody := ruleImportBlock.Body()
			ruleImportBody.SetAttributeValue("id", cty.StringVal(importID))

			ruleImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfRuleResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("    Added import for NGWAF workspace rule: %s (ID: %s) as %s.%s\n", rule.Description, importID, resourceType, tfRuleResourceName)
		}
	}

	return importCount, nil
}

// importNGWAFWorkspaceSignals handles importing NGWAF workspace-scoped signal resources
func importNGWAFWorkspaceSignals(client *fastly.Client, rootBody *hclwrite.Body, ngwafWorkspaces *workspaces.Workspaces) (int, error) {
	importCount := 0

	if ngwafWorkspaces == nil || len(ngwafWorkspaces.Data) == 0 {
		fmt.Println("No workspaces available for workspace-scoped signal imports.")
		return 0, nil
	}

	resourceType := importRT("ngwaf_workspace_signal")
	if resourceType == "" {
		fmt.Printf("Skipping NGWAF workspace signal imports: %s.\n", skipReason("ngwaf_workspace_signal"))
		return 0, nil
	}

	fmt.Println("\nFetching NGWAF workspace-scoped signals...")

	for _, workspace := range ngwafWorkspaces.Data {
		if workspace.WorkspaceID == "" {
			continue
		}

		fmt.Printf("  Fetching signals for workspace: %s (ID: %s)\n", workspace.Name, workspace.WorkspaceID)

		workspaceScope := &scope.Scope{
			Type:      scope.ScopeTypeWorkspace,
			AppliesTo: []string{workspace.WorkspaceID},
		}

		ngwafSignals, err := signals.List(context.Background(), client, &signals.ListInput{Scope: workspaceScope})
		if err != nil {
			log.Printf("Error listing NGWAF signals for workspace %s: %v. Skipping.", workspace.WorkspaceID, err)
			continue
		}

		if len(ngwafSignals.Data) == 0 {
			fmt.Printf("    No signals found for workspace %s\n", workspace.WorkspaceID)
			continue
		}

		fmt.Printf("    Found %d signal(s) for workspace %s\n", len(ngwafSignals.Data), workspace.WorkspaceID)

		for _, signal := range ngwafSignals.Data {
			if signal.SignalID == "" {
				log.Printf("Skipping NGWAF workspace signal with empty ID (Name: %s) in workspace %s\n", signal.Name, workspace.WorkspaceID)
				continue
			}

			importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, signal.SignalID)

			// Generate workspace-prefixed resource name to prevent conflicts
			tfSignalResourceName := generateWorkspacePrefixedResourceName(
				workspace.WorkspaceID,
				signal.Name,
				signal.SignalID,
				"ngwaf_workspace_signal",
			)

			signalImportBlock := rootBody.AppendNewBlock("import", nil)
			signalImportBody := signalImportBlock.Body()
			signalImportBody.SetAttributeValue("id", cty.StringVal(importID))

			signalImportBody.SetAttributeTraversal("to", hcl.Traversal{
				hcl.TraverseRoot{Name: resourceType},
				hcl.TraverseAttr{Name: tfSignalResourceName},
			})
			rootBody.AppendNewline()
			importCount++

			fmt.Printf("    Added import for NGWAF workspace signal: %s (ID: %s) as %s.%s\n", signal.Name, importID, resourceType, tfSignalResourceName)
		}
	}

	return importCount, nil
}

// importNGWAFWorkspaceScopedResources handles importing all workspace-scoped NGWAF resources (alerts, redactions, thresholds, virtual patches)
func importNGWAFWorkspaceScopedResources(client *fastly.Client, rootBody *hclwrite.Body, ngwafWorkspaces *workspaces.Workspaces) (int, error) {
	importCount := 0

	// For each workspace, fetch all alert integrations and other workspace-scoped resources
	if ngwafWorkspaces != nil && len(ngwafWorkspaces.Data) > 0 {
		fmt.Println("\nFetching NGWAF workspace alert integrations...")

		for _, workspace := range ngwafWorkspaces.Data {
			if workspace.WorkspaceID == "" {
				continue
			}

			fmt.Printf("  Processing alerts for workspace: %s (ID: %s)\n", workspace.Name, workspace.WorkspaceID)

			// Datadog alerts
			datadogResourceType := importRT("ngwaf_alert_datadog")
			datadogAlerts, err := listUnlessCovered("ngwaf_alert_datadog", datadog.List, client, &datadog.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace datadog alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if datadogResourceType == "" && len(datadogAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d datadog alert(s): %s.\n", len(datadogAlerts.Data), skipReason("ngwaf_alert_datadog"))
			} else if len(datadogAlerts.Data) > 0 {
				fmt.Printf("    Found %d datadog alert(s)\n", len(datadogAlerts.Data))
				for _, alert := range datadogAlerts.Data {
					if alert.ID == "" {
						continue
					}

					// Use workspace ID + alert ID as composite import ID
					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_datadog",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: datadogResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF datadog alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, datadogResourceType, tfAlertResourceName)
				}
			}

			// Jira alerts
			jiraResourceType := importRT("ngwaf_alert_jira")
			jiraAlerts, err := listUnlessCovered("ngwaf_alert_jira", jira.List, client, &jira.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace jira alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if jiraResourceType == "" && len(jiraAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d jira alert(s): %s.\n", len(jiraAlerts.Data), skipReason("ngwaf_alert_jira"))
			} else if len(jiraAlerts.Data) > 0 {
				fmt.Printf("    Found %d jira alert(s)\n", len(jiraAlerts.Data))
				for _, alert := range jiraAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_jira",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: jiraResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF jira alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, jiraResourceType, tfAlertResourceName)
				}
			}

			// Mailing list alerts
			mailinglistResourceType := importRT("ngwaf_alert_mailing_list")
			mailinglistAlerts, err := listUnlessCovered("ngwaf_alert_mailing_list", mailinglist.List, client, &mailinglist.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace mailing list alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if mailinglistResourceType == "" && len(mailinglistAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d mailing list alert(s): %s.\n", len(mailinglistAlerts.Data), skipReason("ngwaf_alert_mailing_list"))
			} else if len(mailinglistAlerts.Data) > 0 {
				fmt.Printf("    Found %d mailing list alert(s)\n", len(mailinglistAlerts.Data))
				for _, alert := range mailinglistAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_mailing_list",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: mailinglistResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF mailing list alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, mailinglistResourceType, tfAlertResourceName)
				}
			}

			// Microsoft Teams alerts
			microsoftteamsResourceType := importRT("ngwaf_alert_microsoft_teams")
			microsoftteamsAlerts, err := listUnlessCovered("ngwaf_alert_microsoft_teams", microsoftteams.List, client, &microsoftteams.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace microsoft teams alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if microsoftteamsResourceType == "" && len(microsoftteamsAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d microsoft teams alert(s): %s.\n", len(microsoftteamsAlerts.Data), skipReason("ngwaf_alert_microsoft_teams"))
			} else if len(microsoftteamsAlerts.Data) > 0 {
				fmt.Printf("    Found %d microsoft teams alert(s)\n", len(microsoftteamsAlerts.Data))
				for _, alert := range microsoftteamsAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_microsoft_teams",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: microsoftteamsResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF microsoft teams alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, microsoftteamsResourceType, tfAlertResourceName)
				}
			}

			// Opsgenie alerts
			opsgenieResourceType := importRT("ngwaf_alert_opsgenie")
			opsgenieAlerts, err := listUnlessCovered("ngwaf_alert_opsgenie", opsgenie.List, client, &opsgenie.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace opsgenie alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if opsgenieResourceType == "" && len(opsgenieAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d opsgenie alert(s): %s.\n", len(opsgenieAlerts.Data), skipReason("ngwaf_alert_opsgenie"))
			} else if len(opsgenieAlerts.Data) > 0 {
				fmt.Printf("    Found %d opsgenie alert(s)\n", len(opsgenieAlerts.Data))
				for _, alert := range opsgenieAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_opsgenie",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: opsgenieResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF opsgenie alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, opsgenieResourceType, tfAlertResourceName)
				}
			}

			// PagerDuty alerts
			pagerdutyResourceType := importRT("ngwaf_alert_pagerduty")
			pagerdutyAlerts, err := listUnlessCovered("ngwaf_alert_pagerduty", pagerduty.List, client, &pagerduty.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace pagerduty alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if pagerdutyResourceType == "" && len(pagerdutyAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d pagerduty alert(s): %s.\n", len(pagerdutyAlerts.Data), skipReason("ngwaf_alert_pagerduty"))
			} else if len(pagerdutyAlerts.Data) > 0 {
				fmt.Printf("    Found %d pagerduty alert(s)\n", len(pagerdutyAlerts.Data))
				for _, alert := range pagerdutyAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_pagerduty",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: pagerdutyResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF pagerduty alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, pagerdutyResourceType, tfAlertResourceName)
				}
			}

			// Slack alerts
			slackResourceType := importRT("ngwaf_alert_slack")
			slackAlerts, err := listUnlessCovered("ngwaf_alert_slack", slack.List, client, &slack.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace slack alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if slackResourceType == "" && len(slackAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d slack alert(s): %s.\n", len(slackAlerts.Data), skipReason("ngwaf_alert_slack"))
			} else if len(slackAlerts.Data) > 0 {
				fmt.Printf("    Found %d slack alert(s)\n", len(slackAlerts.Data))
				for _, alert := range slackAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_slack",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: slackResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF slack alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, slackResourceType, tfAlertResourceName)
				}
			}

			// Webhook alerts
			webhookResourceType := importRT("ngwaf_alert_webhook")
			webhookAlerts, err := listUnlessCovered("ngwaf_alert_webhook", webhook.List, client, &webhook.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace webhook alerts for workspace %s: %v", workspace.WorkspaceID, err)
			} else if webhookResourceType == "" && len(webhookAlerts.Data) > 0 {
				fmt.Printf("    Skipping %d webhook alert(s): %s.\n", len(webhookAlerts.Data), skipReason("ngwaf_alert_webhook"))
			} else if len(webhookAlerts.Data) > 0 {
				fmt.Printf("    Found %d webhook alert(s)\n", len(webhookAlerts.Data))
				for _, alert := range webhookAlerts.Data {
					if alert.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, alert.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfAlertResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						alert.Description,
						alert.ID,
						"ngwaf_alert_webhook",
					)

					alertImportBlock := rootBody.AppendNewBlock("import", nil)
					alertImportBody := alertImportBlock.Body()
					alertImportBody.SetAttributeValue("id", cty.StringVal(importID))

					alertImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: webhookResourceType},
						hcl.TraverseAttr{Name: tfAlertResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF webhook alert: %s (ID: %s) as %s.%s\n", alert.Description, importID, webhookResourceType, tfAlertResourceName)
				}
			}

			// Redactions
			redactionResourceType := importRT("ngwaf_redaction")
			workspaceRedactions, err := listUnlessCovered("ngwaf_redaction", redactions.List, client, &redactions.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace redactions for workspace %s: %v", workspace.WorkspaceID, err)
			} else if redactionResourceType == "" && len(workspaceRedactions.Data) > 0 {
				fmt.Printf("    Skipping %d redaction(s): %s.\n", len(workspaceRedactions.Data), skipReason("ngwaf_redaction"))
			} else if len(workspaceRedactions.Data) > 0 {
				fmt.Printf("    Found %d redaction(s)\n", len(workspaceRedactions.Data))
				for _, redaction := range workspaceRedactions.Data {
					if redaction.RedactionID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, redaction.RedactionID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfRedactionResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						redaction.Field,
						redaction.RedactionID,
						"ngwaf_redaction",
					)

					redactionImportBlock := rootBody.AppendNewBlock("import", nil)
					redactionImportBody := redactionImportBlock.Body()
					redactionImportBody.SetAttributeValue("id", cty.StringVal(importID))

					redactionImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: redactionResourceType},
						hcl.TraverseAttr{Name: tfRedactionResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF redaction: %s (ID: %s) as %s.%s\n", redaction.Field, importID, redactionResourceType, tfRedactionResourceName)
				}
			}

			// Thresholds
			thresholdResourceType := importRT("ngwaf_thresholds")
			workspaceThresholds, err := listUnlessCovered("ngwaf_thresholds", thresholds.List, client, &thresholds.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace thresholds for workspace %s: %v", workspace.WorkspaceID, err)
			} else if thresholdResourceType == "" && len(workspaceThresholds.Data) > 0 {
				fmt.Printf("    Skipping %d threshold(s): %s.\n", len(workspaceThresholds.Data), skipReason("ngwaf_thresholds"))
			} else if len(workspaceThresholds.Data) > 0 {
				fmt.Printf("    Found %d threshold(s)\n", len(workspaceThresholds.Data))
				for _, threshold := range workspaceThresholds.Data {
					if threshold.ThresholdID == "" {
						continue
					}
					// The provider requires name to be 3-50 chars, so unnamed thresholds
					// (e.g. auto-created for virtual patches) cannot be generated.
					if len(threshold.Name) < 3 {
						fmt.Printf("      Skipping NGWAF threshold %s: name %q is shorter than the provider's 3-character minimum.\n", threshold.ThresholdID, threshold.Name)
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, threshold.ThresholdID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfThresholdResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						threshold.Name,
						threshold.ThresholdID,
						"ngwaf_thresholds",
					)

					thresholdImportBlock := rootBody.AppendNewBlock("import", nil)
					thresholdImportBody := thresholdImportBlock.Body()
					thresholdImportBody.SetAttributeValue("id", cty.StringVal(importID))

					thresholdImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: thresholdResourceType},
						hcl.TraverseAttr{Name: tfThresholdResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF threshold: %s (ID: %s) as %s.%s\n", threshold.Name, importID, thresholdResourceType, tfThresholdResourceName)
				}
			}

			// Virtual Patches
			virtualPatchResourceType := importRT("ngwaf_virtual_patches")
			workspaceVirtualPatches, err := listUnlessCovered("ngwaf_virtual_patches", virtualpatches.List, client, &virtualpatches.ListInput{WorkspaceID: &workspace.WorkspaceID})
			if err != nil {
				log.Printf("Error listing NGWAF workspace virtual patches for workspace %s: %v", workspace.WorkspaceID, err)
			} else if virtualPatchResourceType == "" && len(workspaceVirtualPatches.Data) > 0 {
				fmt.Printf("    Skipping %d virtual patch(es): %s.\n", len(workspaceVirtualPatches.Data), skipReason("ngwaf_virtual_patches"))
			} else if len(workspaceVirtualPatches.Data) > 0 {
				fmt.Printf("    Found %d virtual patch(es)\n", len(workspaceVirtualPatches.Data))
				for _, virtualPatch := range workspaceVirtualPatches.Data {
					if virtualPatch.ID == "" {
						continue
					}

					importID := fmt.Sprintf("%s/%s", workspace.WorkspaceID, virtualPatch.ID)

					// Generate workspace-prefixed resource name to prevent conflicts
					tfVirtualPatchResourceName := generateWorkspacePrefixedResourceName(
						workspace.WorkspaceID,
						virtualPatch.Description,
						virtualPatch.ID,
						"ngwaf_virtual_patches",
					)

					virtualPatchImportBlock := rootBody.AppendNewBlock("import", nil)
					virtualPatchImportBody := virtualPatchImportBlock.Body()
					virtualPatchImportBody.SetAttributeValue("id", cty.StringVal(importID))

					virtualPatchImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: virtualPatchResourceType},
						hcl.TraverseAttr{Name: tfVirtualPatchResourceName},
					})
					rootBody.AppendNewline()
					importCount++

					fmt.Printf("      Added import for NGWAF virtual patch: %s (ID: %s) as %s.%s\n", virtualPatch.Description, importID, virtualPatchResourceType, tfVirtualPatchResourceName)
				}
			}
		}
	}

	return importCount, nil
}

// writeQueryFileOrLog writes fastly.tfquery.hcl for the given list types and reports the result.
func writeQueryFileOrLog(path string, types []string, limit int) {
	if err := writeQueryFile(path, "fastly", types, limit); err != nil {
		log.Printf("Error writing %s: %v", path, err)
		return
	}
	fmt.Printf("Successfully generated %s with %d `list` block(s). Run `terraform query -generate-config-out=generated-query.tf` to discover them.\n", path, len(types))
}

func main() {
	// --- 0. Parse CLI Arguments ---
	var importMode = flag.String("import", "all", "Specify which resources to import: all (default) or ngwaf")
	var showHelp = flag.Bool("help", false, "Show help information")
	var vclServiceID = flag.String("vcl-service-id", "", "Specify a single VCL service ID to import (optional, only applicable with -import all)")
	var providerFlag = flag.String("provider", providerClassic, "Target Terraform provider: classic (default) or beta (fastly-beta explicit resource family)")
	var queryLimit = flag.Int("query-limit", 1000, "limit applied to each `list` block in fastly.tfquery.hcl (beta only; Terraform's default of 100 would truncate)")
	var includeTemplatedSignalRules = flag.Bool("include-templated-signal-rules", false, "add the templated signal rule `list` block under -provider beta (default off: platform rules fail with 'Missing rule conditions')")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\nfastly-terraformer generates Terraform import blocks for Fastly resources.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nImport Modes:\n")
		fmt.Fprintf(os.Stderr, "  all    Import all resources (Fastly services, dynamic snippets, NGWAF workspaces, lists, rules, signals, etc.) - default\n")
		fmt.Fprintf(os.Stderr, "  ngwaf  Import only NGWAF-specific resources (workspaces, lists, rules, signals, and all NGWAF sub-resources)\n")
		fmt.Fprintf(os.Stderr, "\nEnvironment Variables:\n")
		fmt.Fprintf(os.Stderr, "  FASTLY_API_TOKEN  Your Fastly API token (required)\n")
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s                                      # Import all resources\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -import all                          # Import all resources (explicit)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -import ngwaf                        # Import only NGWAF resources\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -vcl-service-id SERVICE_ID           # Import only the specified VCL service (requires -import all)\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -provider beta                       # Target the fastly-beta provider's explicit resource family\n", os.Args[0])
	}
	flag.Parse()

	if *showHelp {
		flag.Usage()
		return
	}

	if *providerFlag != providerClassic && *providerFlag != providerBeta {
		fmt.Fprintf(os.Stderr, "Error: Invalid provider '%s'. Valid options are '%s' or '%s'. Using default '%s'.\n", *providerFlag, providerClassic, providerBeta, providerClassic)
		*providerFlag = providerClassic
	}
	activeProvider = *providerFlag
	fmt.Printf("Target provider: %s\n", activeProvider)

	// Validate import mode
	originalMode := *importMode
	*importMode = validateImportMode(*importMode)
	if originalMode != *importMode {
		fmt.Fprintf(os.Stderr, "Error: Invalid import mode '%s'. Valid options are 'all' or 'ngwaf'.\n", originalMode)
		fmt.Fprintf(os.Stderr, "Using default mode 'all'.\n\n")
	}

	if *vclServiceID != "" && *importMode != "all" {
		fmt.Fprintf(os.Stderr, "Warning: -vcl-service-id flag is only applicable with -import all mode and will be ignored.\n")
	}

	fmt.Printf("Import mode: %s\n", *importMode)

	// --- 1. Initialize Fastly Client ---
	apiToken := os.Getenv("FASTLY_API_TOKEN")
	if apiToken == "" {
		log.Fatal("FASTLY_API_TOKEN environment variable not set. Please set it before running the program.")
	}

	client, err := fastly.NewClient(apiToken)
	if err != nil {
		log.Fatalf("Error creating Fastly client: %v", err)
	}

	// --- 2. Generate Terraform Import File ---
	hclFile := hclwrite.NewEmptyFile()
	rootBody := hclFile.Body()
	importCount := 0

	// Declare variables for resources that will be shown in the summary
	var services []*fastly.Service

	// --- 3. Process Resources Based on Import Mode ---
	switch *importMode {
	case "all":
		// --- 3a. List All Services ---
		listServicesInput := &fastly.ListServicesInput{}

		fmt.Println("Fetching Fastly services...")
		var err error
		services, err = client.ListServices(context.Background(), listServicesInput)
		if err != nil {
			log.Fatalf("Error listing Fastly services: %v", err)
		}

		// If a specific VCL service ID was requested, filter to only that service
		if *vclServiceID != "" {
			services, err = filterServicesByVCLServiceID(services, *vclServiceID)
			if err != nil {
				log.Fatalf("Error filtering services by VCL service ID: %v", err)
			}
			fmt.Printf("Filtered to VCL service ID: %s\n", *vclServiceID)
		}

		if len(services) == 0 {
			fmt.Println("No Fastly services found for this account.")
		} else {
			fmt.Printf("Found %d Fastly service(s). Adding to import.tf...\n", len(services))

			// Process Fastly services (VCL, Compute) and their dynamic snippets
			for _, service := range services { // service is of type *fastly.Service
				var serviceIDValue string
				// The fastly.Service struct (from ListServices) has a 'ServiceID *string `mapstructure:"id"`' field.
				if service.ServiceID != nil {
					serviceIDValue = *service.ServiceID
				}

				var serviceName string
				if service.Name != nil {
					serviceName = *service.Name
				}

				var serviceType string
				if service.Type != nil {
					serviceType = *service.Type
				}

				if serviceIDValue == "" {
					log.Printf("Skipping service with empty ID (Name: %s)\n", serviceName)
					continue
				}

				// Sanitize the service name for the Terraform resource
				tfServiceResourceName := sanitizeForTerraformResourceName(serviceName, "service")
				if serviceName == "" || tfServiceResourceName == "service_unnamed" || tfServiceResourceName == "service_sanitized_empty" {
					// If original service name was empty or problematic, use sanitized ID for a more stable name
					sanitizedIDForName := sanitizeForTerraformResourceName(serviceIDValue, "svc")
					tfServiceResourceName = fmt.Sprintf("service_%s", sanitizedIDForName)
				}

				var serviceKind string
				switch serviceType {
				case "vcl":
					serviceKind = "service_vcl"
				case "wasm":
					serviceKind = "service_compute"
				default:
					log.Printf("Warning: Unknown service type '%s' for service ID %s. Defaulting to 'service_vcl' mapping. Please verify.", serviceType, serviceIDValue)
					serviceKind = "service_vcl"
				}
				tfResourceType := rt(serviceKind)

				if activeProvider == providerBeta {
					// fastly_service_cdn/fastly_service_compute support `terraform query`
					// under fastly-beta; skip hand-writing an import block for the service
					// itself and rely on the generated .tfquery.hcl instead.
					fmt.Printf("Skipping hand-written import for service %s (ID: %s): use `terraform query` (fastly.tfquery.hcl) to discover %s resources instead.\n", serviceName, serviceIDValue, tfResourceType)
				} else {
					// Create the import block for the service itself
					serviceImportBlock := rootBody.AppendNewBlock("import", nil)
					serviceImportBody := serviceImportBlock.Body()
					serviceImportBody.SetAttributeValue("id", cty.StringVal(serviceIDValue))

					serviceImportBody.SetAttributeTraversal("to", hcl.Traversal{
						hcl.TraverseRoot{Name: tfResourceType},
						hcl.TraverseAttr{Name: tfServiceResourceName},
					})
					rootBody.AppendNewline()
					importCount++
				}

				if serviceType == "vcl" {
					fmt.Printf("Processing VCL service: %s (ID: %s) for dynamic snippets...\n", serviceName, serviceIDValue)

					serviceDetails, err := client.GetService(context.Background(), &fastly.GetServiceInput{ServiceID: serviceIDValue})
					if err != nil {
						log.Printf("Error fetching service details for service ID %s: %v. Skipping dynamic snippets.", serviceIDValue, err)
						continue
					}

					var activeVersionNumber int
					foundActiveVersion := false

					var activeVersionData *int
					if serviceDetails.ActiveVersion != nil {
						activeVersionData = serviceDetails.ActiveVersion
						if activeVersionData != nil {
							activeVersionNumber = *activeVersionData
							foundActiveVersion = true
							fmt.Printf("  Found active version %d via serviceDetails.ActiveVersion.Number field.\n", activeVersionNumber)
						}
					}

					if !foundActiveVersion && serviceDetails.Versions != nil && len(serviceDetails.Versions) > 0 {
						fmt.Printf("  ActiveVersion field not directly populated or its Number is nil. Iterating %d versions to find active one.\n", len(serviceDetails.Versions))
						latestVersionNumber := 0
						for _, v := range serviceDetails.Versions {
							var vNum int
							if v.Number != nil {
								vNum = *v.Number
							} else {
								continue
							}

							if vNum > latestVersionNumber {
								latestVersionNumber = vNum
							}
							if v.Active != nil && *v.Active {
								activeVersionNumber = vNum
								foundActiveVersion = true
								fmt.Printf("    Found active version %d by iteration.\n", activeVersionNumber)
								break
							}
						}
						if !foundActiveVersion {
							log.Printf("  No active version found by iterating for service ID %s. Skipping dynamic snippets.", serviceIDValue)
							continue
						}
					} else if !foundActiveVersion {
						log.Printf("  No version information (neither ActiveVersion with Number nor Versions slice) found for service ID %s. Skipping dynamic snippets.", serviceIDValue)
						continue
					}

					if !foundActiveVersion {
						log.Printf("  Could not determine an active version for service ID %s after all checks. Skipping dynamic snippets.", serviceIDValue)
						continue
					}

					dynamicSnippetResourceType := rt("service_dynamic_snippet_content")
					if dynamicSnippetResourceType == "" {
						fmt.Printf("  Skipping dynamic snippet imports for service %s: not yet mapped for the %s provider.\n", serviceName, activeProvider)
						continue
					}

					allSnippets, err := client.ListSnippets(context.Background(), &fastly.ListSnippetsInput{
						ServiceID:      serviceIDValue,
						ServiceVersion: activeVersionNumber,
					})
					if err != nil {
						log.Printf("  Error listing all snippets for service ID %s, version %d: %v", serviceIDValue, activeVersionNumber, err)
						continue
					}

					dynamicSnippetsFoundCount := 0
					for _, listedSnippet := range allSnippets { // listedSnippet is *fastly.Snippet

						isDynamic := false
						if listedSnippet.Dynamic != nil {
							if *listedSnippet.Dynamic == 1 { // 1 indicates a dynamic snippet
								isDynamic = true
							}
						}

						if isDynamic {
							dynamicSnippetsFoundCount++
							var currentSnippetID string
							if listedSnippet.SnippetID != nil { // fastly.Snippet uses 'SnippetID *string `mapstructure:"id"`'
								currentSnippetID = *listedSnippet.SnippetID
							}

							var currentSnippetName string
							if listedSnippet.Name != nil {
								currentSnippetName = *listedSnippet.Name
							}

							if currentSnippetID == "" {
								log.Printf("    Skipping dynamic snippet with empty ID (Name: %s) for service ID %s", currentSnippetName, serviceIDValue)
								continue
							}

							// Sanitize the original snippet name for the base part of the resource name
							tfBaseSnippetResourceName := sanitizeForTerraformResourceName(currentSnippetName, "snippet")
							if currentSnippetName == "" || tfBaseSnippetResourceName == "snippet_unnamed" || tfBaseSnippetResourceName == "snippet_sanitized_empty" {
								// If original snippet name is problematic, use its sanitized ID as part of base name
								sanitizedSnippetIDForBaseName := sanitizeForTerraformResourceName(currentSnippetID, "snipid")
								tfBaseSnippetResourceName = fmt.Sprintf("snippet_%s", sanitizedSnippetIDForBaseName)
							}

							// The import ID for fastly_service_dynamic_snippet_content is "service_id/snippet_id"
							importIDValue := fmt.Sprintf("%s/%s", serviceIDValue, currentSnippetID)

							// Sanitize the full importIDValue (e.g., "service123/snippetABC" -> "service123_snippetabc")
							// This part will be appended to make the Terraform resource name unique.
							sanitizedImportIDPart := sanitizeForTerraformResourceName(importIDValue, "ref")

							// Combine to form the final Terraform resource name.
							// e.g., "my_snippet_name_service123_snippetabc"
							finalTfResourceName := fmt.Sprintf("%s_%s", tfBaseSnippetResourceName, sanitizedImportIDPart)

							importBlock := rootBody.AppendNewBlock("import", nil)
							importBody := importBlock.Body()
							importBody.SetAttributeValue("id", cty.StringVal(importIDValue)) // This is the actual ID Fastly uses

							// Construct the 'to' attribute:
							// e.g., fastly_service_dynamic_snippet_content.my_snippet_name_sanitized_service_id_sanitized_snippet_id
							importBody.SetAttributeTraversal("to", hcl.Traversal{
								hcl.TraverseRoot{Name: dynamicSnippetResourceType},
								hcl.TraverseAttr{Name: finalTfResourceName},
							})
							rootBody.AppendNewline()
							importCount++
							fmt.Printf("    Added import for dynamic snippet: %s (Import ID: %s) as %s.%s\n", currentSnippetName, importIDValue, dynamicSnippetResourceType, finalTfResourceName)
						}
					}
					if dynamicSnippetsFoundCount > 0 {
						fmt.Printf("  Processed %d snippets and found %d dynamic snippets for service %s (version %d).\n", len(allSnippets), dynamicSnippetsFoundCount, serviceName, activeVersionNumber)
					} else {
						fmt.Printf("  Processed %d snippets. No snippets with Dynamic flag set found for service %s (version %d).\n", len(allSnippets), serviceName, activeVersionNumber)
					}
				}
			}
		}

		// --- 4. Process Store Resources ---
		configStoreImportCount, err := importConfigStores(client, rootBody)
		if err == nil {
			importCount += configStoreImportCount
		}

		kvStoreImportCount, err := importKVStores(client, rootBody)
		if err == nil {
			importCount += kvStoreImportCount
		}

		secretStoreImportCount, err := importSecretStores(client, rootBody)
		if err == nil {
			importCount += secretStoreImportCount
		}

		// Object Storage access keys (buckets themselves are managed via the AWS S3 provider)
		objectStorageAccessKeyImportCount, err := importObjectStorageAccessKeys(client, rootBody)
		if err == nil {
			importCount += objectStorageAccessKeyImportCount
		}

		// --- 5. Process TLS Resources ---
		tlsSubscriptionImportCount, err := importTLSSubscriptions(client, rootBody)
		if err == nil {
			importCount += tlsSubscriptionImportCount
		}

		tlsActivationImportCount, err := importTLSActivations(client, rootBody)
		if err == nil {
			importCount += tlsActivationImportCount
		}

		tlsCertificateImportCount, err := importTLSCertificates(client, rootBody)
		if err == nil {
			importCount += tlsCertificateImportCount
		}

		tlsConfigurationImportCount, err := importTLSConfigurations(client, rootBody)
		if err == nil {
			importCount += tlsConfigurationImportCount
		}

		tlsPrivateKeyImportCount, err := importTLSPrivateKeys(client, rootBody)
		if err == nil {
			importCount += tlsPrivateKeyImportCount
		}

		// --- 6. Process User and Authorization Resources ---
		userImportCount, err := importUsers(client, rootBody)
		if err == nil {
			importCount += userImportCount
		}

		serviceAuthorizationImportCount, err := importServiceAuthorizations(client, rootBody)
		if err == nil {
			importCount += serviceAuthorizationImportCount
		}

		// --- 7. Process NGWAF Resources ---
		// Skip NGWAF imports when scoped to a single VCL service via -vcl-service-id,
		// since NGWAF settings are account/workspace-level resources, not service-specific.
		var ngwafWorkspaces *workspaces.Workspaces
		var ngwafLists *lists.Lists
		var ngwafRules *rules.Rules
		var ngwafSignals *signals.Signals
		if *vclServiceID == "" {
			var workspaceImportCount int
			ngwafWorkspaces, workspaceImportCount, err = importNGWAFWorkspaces(client, rootBody)
			if err == nil {
				importCount += workspaceImportCount
			}

			var listsImportCount int
			ngwafLists, listsImportCount, err = importNGWAFAccountLists(client, rootBody)
			if err == nil {
				importCount += listsImportCount
			}

			var rulesImportCount int
			ngwafRules, rulesImportCount, err = importNGWAFAccountRules(client, rootBody)
			if err == nil {
				importCount += rulesImportCount
			}

			var signalsImportCount int
			ngwafSignals, signalsImportCount, err = importNGWAFAccountSignals(client, rootBody)
			if err == nil {
				importCount += signalsImportCount
			}

			// Import workspace-scoped lists, rules, and signals
			workspaceListsImportCount, err := importNGWAFWorkspaceLists(client, rootBody, ngwafWorkspaces)
			if err == nil {
				importCount += workspaceListsImportCount
			}

			workspaceRulesImportCount, err := importNGWAFWorkspaceRules(client, rootBody, ngwafWorkspaces)
			if err == nil {
				importCount += workspaceRulesImportCount
			}

			workspaceSignalsImportCount, err := importNGWAFWorkspaceSignals(client, rootBody, ngwafWorkspaces)
			if err == nil {
				importCount += workspaceSignalsImportCount
			}

			workspaceScopedImportCount, err := importNGWAFWorkspaceScopedResources(client, rootBody, ngwafWorkspaces)
			if err == nil {
				importCount += workspaceScopedImportCount
			}
		} else {
			fmt.Println("\nSkipping NGWAF imports because -vcl-service-id is set.")
		}

		outputPath := "./import.tf"
		err = os.WriteFile(outputPath, hclFile.Bytes(), 0644)
		if err != nil {
			log.Fatalf("Error writing import.tf file: %v", err)
		}

		fmt.Printf("\nSuccessfully generated %s with %d import block(s).\n", outputPath, importCount)

		if activeProvider == providerBeta {
			writeQueryFileOrLog("./fastly.tfquery.hcl", queryTypesFor(false, *vclServiceID != "", *includeTemplatedSignalRules), *queryLimit)
		}

		// --- Summary Sections (for reference) ---
		if *importMode == "all" && len(services) > 0 {
			fmt.Println("\n--- Service Details Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, service := range services {
				fmt.Printf("Service %d:\n", i+1)
				var id, name, typeStr string
				if service.ServiceID != nil {
					id = *service.ServiceID
				}
				if service.Name != nil {
					name = *service.Name
				}
				if service.Type != nil {
					typeStr = *service.Type
				}
				fmt.Printf("  ID:   %s\n", id)
				fmt.Printf("  Name: %s\n", name)
				fmt.Printf("  Type: %s\n", typeStr)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF workspace summary
		if ngwafWorkspaces != nil && len(ngwafWorkspaces.Data) > 0 {
			fmt.Println("\n--- NGWAF Workspace Details Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, workspace := range ngwafWorkspaces.Data {
				fmt.Printf("NGWAF Workspace %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", workspace.WorkspaceID)
				fmt.Printf("  Name:        %s\n", workspace.Name)
				fmt.Printf("  Description: %s\n", workspace.Description)
				fmt.Printf("  Mode:        %s\n", workspace.Mode)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account lists summary
		if ngwafLists != nil && len(ngwafLists.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Lists Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, list := range ngwafLists.Data {
				fmt.Printf("NGWAF Account List %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", list.ListID)
				fmt.Printf("  Name:        %s\n", list.Name)
				fmt.Printf("  Description: %s\n", list.Description)
				fmt.Printf("  Type:        %s\n", list.Type)
				fmt.Printf("  ReferenceID: %s\n", list.ReferenceID)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account rules summary
		if ngwafRules != nil && len(ngwafRules.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Rules Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, rule := range ngwafRules.Data {
				fmt.Printf("NGWAF Account Rule %d:\n", i+1)
				fmt.Printf("  ID:              %s\n", rule.RuleID)
				fmt.Printf("  Description:     %s\n", rule.Description)
				fmt.Printf("  Type:            %s\n", rule.Type)
				fmt.Printf("  Enabled:         %t\n", rule.Enabled)
				fmt.Printf("  GroupOperator:   %s\n", rule.GroupOperator)
				fmt.Printf("  RequestLogging:  %s\n", rule.RequestLogging)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account signals summary
		if ngwafSignals != nil && len(ngwafSignals.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Signals Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, signal := range ngwafSignals.Data {
				fmt.Printf("NGWAF Account Signal %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", signal.SignalID)
				fmt.Printf("  Name:        %s\n", signal.Name)
				fmt.Printf("  Description: %s\n", signal.Description)
				fmt.Printf("  ReferenceID: %s\n", signal.ReferenceID)
				fmt.Println("------------------------------------")
			}
		}
	case "ngwaf":
		// Handle NGWAF import modes
		ngwafWorkspaces, workspaceImportCount, err := importNGWAFWorkspaces(client, rootBody)
		if err == nil {
			importCount += workspaceImportCount
		}

		ngwafLists, listsImportCount, err := importNGWAFAccountLists(client, rootBody)
		if err == nil {
			importCount += listsImportCount
		}

		ngwafRules, rulesImportCount, err := importNGWAFAccountRules(client, rootBody)
		if err == nil {
			importCount += rulesImportCount
		}

		ngwafSignals, signalsImportCount, err := importNGWAFAccountSignals(client, rootBody)
		if err == nil {
			importCount += signalsImportCount
		}

		// Import workspace-scoped lists, rules, and signals
		workspaceListsImportCount, err := importNGWAFWorkspaceLists(client, rootBody, ngwafWorkspaces)
		if err == nil {
			importCount += workspaceListsImportCount
		}

		workspaceRulesImportCount, err := importNGWAFWorkspaceRules(client, rootBody, ngwafWorkspaces)
		if err == nil {
			importCount += workspaceRulesImportCount
		}

		workspaceSignalsImportCount, err := importNGWAFWorkspaceSignals(client, rootBody, ngwafWorkspaces)
		if err == nil {
			importCount += workspaceSignalsImportCount
		}

		workspaceScopedImportCount, err := importNGWAFWorkspaceScopedResources(client, rootBody, ngwafWorkspaces)
		if err == nil {
			importCount += workspaceScopedImportCount
		}

		outputPath := "./import.tf"
		err = os.WriteFile(outputPath, hclFile.Bytes(), 0644)
		if err != nil {
			log.Fatalf("Error writing import.tf file: %v", err)
		}

		fmt.Printf("\nSuccessfully generated %s with %d import block(s).\n", outputPath, importCount)

		if activeProvider == providerBeta {
			writeQueryFileOrLog("./fastly.tfquery.hcl", queryTypesFor(true, false, *includeTemplatedSignalRules), *queryLimit)
		}

		// --- Summary Sections (for reference) ---
		// Add NGWAF workspace summary
		if ngwafWorkspaces != nil && len(ngwafWorkspaces.Data) > 0 {
			fmt.Println("\n--- NGWAF Workspace Details Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, workspace := range ngwafWorkspaces.Data {
				fmt.Printf("NGWAF Workspace %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", workspace.WorkspaceID)
				fmt.Printf("  Name:        %s\n", workspace.Name)
				fmt.Printf("  Description: %s\n", workspace.Description)
				fmt.Printf("  Mode:        %s\n", workspace.Mode)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account lists summary
		if ngwafLists != nil && len(ngwafLists.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Lists Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, list := range ngwafLists.Data {
				fmt.Printf("NGWAF Account List %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", list.ListID)
				fmt.Printf("  Name:        %s\n", list.Name)
				fmt.Printf("  Description: %s\n", list.Description)
				fmt.Printf("  Type:        %s\n", list.Type)
				fmt.Printf("  ReferenceID: %s\n", list.ReferenceID)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account rules summary
		if ngwafRules != nil && len(ngwafRules.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Rules Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, rule := range ngwafRules.Data {
				fmt.Printf("NGWAF Account Rule %d:\n", i+1)
				fmt.Printf("  ID:              %s\n", rule.RuleID)
				fmt.Printf("  Description:     %s\n", rule.Description)
				fmt.Printf("  Type:            %s\n", rule.Type)
				fmt.Printf("  Enabled:         %t\n", rule.Enabled)
				fmt.Printf("  GroupOperator:   %s\n", rule.GroupOperator)
				fmt.Printf("  RequestLogging:  %s\n", rule.RequestLogging)
				fmt.Println("------------------------------------")
			}
		}

		// Add NGWAF account signals summary
		if ngwafSignals != nil && len(ngwafSignals.Data) > 0 {
			fmt.Println("\n--- NGWAF Account Signals Summary (for reference) ---")
			fmt.Println("------------------------------------")
			for i, signal := range ngwafSignals.Data {
				fmt.Printf("NGWAF Account Signal %d:\n", i+1)
				fmt.Printf("  ID:          %s\n", signal.SignalID)
				fmt.Printf("  Name:        %s\n", signal.Name)
				fmt.Printf("  Description: %s\n", signal.Description)
				fmt.Printf("  ReferenceID: %s\n", signal.ReferenceID)
				fmt.Println("------------------------------------")
			}
		}
	default:
		// Handle default import mode
		fmt.Printf("Import mode '%s' is not recognized. Supported modes are 'all' and 'ngwaf'.\n", *importMode)
	}
}

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fastly/go-fastly/v17/fastly"
)

func TestSanitizeForTerraformResourceName(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		prefix   string
		expected string
	}{
		{
			name:     "normal workspace name",
			input:    "Production Workspace",
			prefix:   "ngwaf_workspace",
			expected: "production_workspace",
		},
		{
			name:     "empty workspace name",
			input:    "",
			prefix:   "ngwaf_workspace",
			expected: "ngwaf_workspace_unnamed",
		},
		{
			name:     "workspace name with special characters",
			input:    "Test-Workspace_123!@#",
			prefix:   "ngwaf_workspace",
			expected: "test_workspace_123",
		},
		{
			name:     "workspace name starting with number",
			input:    "123workspace",
			prefix:   "ngwaf_workspace",
			expected: "tf_123workspace",
		},
		{
			name:     "workspace ID for fallback",
			input:    "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
			prefix:   "ws",
			expected: "a1b2c3d4_e5f6_7890_abcd_ef1234567890",
		},
		// Test cases for NGWAF account list
		{
			name:     "normal list name",
			input:    "IP Blocklist",
			prefix:   "ngwaf_account_list",
			expected: "ip_blocklist",
		},
		{
			name:     "empty list name",
			input:    "",
			prefix:   "ngwaf_account_list",
			expected: "ngwaf_account_list_unnamed",
		},
		{
			name:     "list ID for fallback",
			input:    "list-12345-abcde",
			prefix:   "list",
			expected: "list_12345_abcde",
		},
		// Test cases for NGWAF account rule
		{
			name:     "normal rule description",
			input:    "Block malicious requests",
			prefix:   "ngwaf_account_rule",
			expected: "block_malicious_requests",
		},
		{
			name:     "empty rule description",
			input:    "",
			prefix:   "ngwaf_account_rule",
			expected: "ngwaf_account_rule_unnamed",
		},
		{
			name:     "rule ID for fallback",
			input:    "rule-67890-xyz",
			prefix:   "rule",
			expected: "rule_67890_xyz",
		},
		// Test cases for NGWAF account signal
		{
			name:     "normal signal name",
			input:    "SQL Injection Signal",
			prefix:   "ngwaf_account_signal",
			expected: "sql_injection_signal",
		},
		{
			name:     "empty signal name",
			input:    "",
			prefix:   "ngwaf_account_signal",
			expected: "ngwaf_account_signal_unnamed",
		},
		{
			name:     "signal ID for fallback",
			input:    "signal-abc123-def456",
			prefix:   "signal",
			expected: "signal_abc123_def456",
		},
		// Test cases for NGWAF alert integrations
		{
			name:     "normal alert description",
			input:    "Critical Performance Alert",
			prefix:   "ngwaf_alert_datadog",
			expected: "critical_performance_alert",
		},
		{
			name:     "empty alert description",
			input:    "",
			prefix:   "ngwaf_alert_slack",
			expected: "ngwaf_alert_slack_unnamed",
		},
		{
			name:     "alert ID for fallback",
			input:    "alert-uuid-123",
			prefix:   "alert",
			expected: "alert_uuid_123",
		},
		// Test cases for NGWAF workspace resources
		{
			name:     "normal redaction field",
			input:    "user_password",
			prefix:   "ngwaf_redaction",
			expected: "user_password",
		},
		{
			name:     "empty redaction field",
			input:    "",
			prefix:   "ngwaf_redaction",
			expected: "ngwaf_redaction_unnamed",
		},
		{
			name:     "normal threshold name",
			input:    "Rate Limit Threshold",
			prefix:   "ngwaf_thresholds",
			expected: "rate_limit_threshold",
		},
		{
			name:     "normal virtual patch description",
			input:    "SQL Injection Protection",
			prefix:   "ngwaf_virtual_patches",
			expected: "sql_injection_protection",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeForTerraformResourceName(tt.input, tt.prefix)
			if result != tt.expected {
				t.Errorf("sanitizeForTerraformResourceName(%q, %q) = %q, want %q",
					tt.input, tt.prefix, result, tt.expected)
			}
		})
	}
}

func TestGenerateWorkspacePrefixedResourceName(t *testing.T) {
	tests := []struct {
		name         string
		workspaceID  string
		resourceName string
		resourceID   string
		basePrefix   string
		expected     string
	}{
		{
			name:         "normal workspace and resource names",
			workspaceID:  "prod_tf_ngwaf_site",
			resourceName: "SQL Injection Protection",
			resourceID:   "CVE-2025-12345",
			basePrefix:   "ngwaf_virtual_patches",
			expected:     "prod_tf_ngwaf_site_sql_injection_protection_cve_2025_12345",
		},
		{
			name:         "workspace ID with special chars and empty resource name",
			workspaceID:  "prod-workspace-123",
			resourceName: "",
			resourceID:   "alert-uuid-456",
			basePrefix:   "ngwaf_alert_slack",
			expected:     "prod_workspace_123_resource_alert_uuid_456",
		},
		{
			name:         "complex workspace ID and resource name",
			workspaceID:  "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
			resourceName: "Critical Performance Alert",
			resourceID:   "alert-789",
			basePrefix:   "ngwaf_alert_datadog",
			expected:     "a1b2c3d4_e5f6_7890_abcd_ef1234567890_critical_performance_alert_alert_789",
		},
		{
			name:         "workspace with numbers and threshold",
			workspaceID:  "123workspace",
			resourceName: "Rate Limit Threshold",
			resourceID:   "threshold-abc",
			basePrefix:   "ngwaf_thresholds",
			expected:     "tf_123workspace_rate_limit_threshold_threshold_abc",
		},
		{
			name:         "redaction field with underscores",
			workspaceID:  "dev_workspace",
			resourceName: "user_password",
			resourceID:   "redaction-123",
			basePrefix:   "ngwaf_redaction",
			expected:     "dev_workspace_user_password_redaction_123",
		},
		{
			name:         "empty resource name falls back to ID",
			workspaceID:  "test_ws",
			resourceName: "",
			resourceID:   "virtual-patch-456",
			basePrefix:   "ngwaf_virtual_patches",
			expected:     "test_ws_resource_virtual_patch_456",
		},
		{
			name:         "resource name with problematic characters",
			workspaceID:  "workspace-one",
			resourceName: "Test-Alert!@#$%",
			resourceID:   "alert-999",
			basePrefix:   "ngwaf_alert_webhook",
			expected:     "workspace_one_test_alert_alert_999",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := generateWorkspacePrefixedResourceName(tt.workspaceID, tt.resourceName, tt.resourceID, tt.basePrefix)
			if result != tt.expected {
				t.Errorf("generateWorkspacePrefixedResourceName(%q, %q, %q, %q) = %q, want %q",
					tt.workspaceID, tt.resourceName, tt.resourceID, tt.basePrefix, result, tt.expected)
			}
		})
	}
}

// TestGenerateWorkspacePrefixedResourceNameUniqueness tests that resources with the same name get unique identifiers
func TestGenerateWorkspacePrefixedResourceNameUniqueness(t *testing.T) {
	// Test scenario: Multiple resources with the same name should generate unique resource names
	workspaceID := "dev_tf_ngwaf_site"
	resourceName := "foo" // Same name for both resources
	basePrefix := "ngwaf_workspace_rule"

	// Two different resource IDs representing the same named resources
	resourceID1 := "67f92e6930d0ab5d50ceca89"
	resourceID2 := "67f919f39c8407b6764e942f"

	result1 := generateWorkspacePrefixedResourceName(workspaceID, resourceName, resourceID1, basePrefix)
	result2 := generateWorkspacePrefixedResourceName(workspaceID, resourceName, resourceID2, basePrefix)

	// Results should be different to avoid duplicate import blocks
	if result1 == result2 {
		t.Errorf("Expected different resource names for same-named resources, but got: %q and %q", result1, result2)
	}

	// Both should contain the resource name
	if !strings.Contains(result1, "foo") {
		t.Errorf("Expected result1 %q to contain resource name 'foo'", result1)
	}
	if !strings.Contains(result2, "foo") {
		t.Errorf("Expected result2 %q to contain resource name 'foo'", result2)
	}

	// Both should contain their respective resource IDs to ensure uniqueness
	expectedSubstring1 := "tf_67f92e6930d0ab5d50ceca89"
	expectedSubstring2 := "tf_67f919f39c8407b6764e942f"

	if !strings.Contains(result1, expectedSubstring1) {
		t.Errorf("Expected result1 %q to contain resource ID substring %q", result1, expectedSubstring1)
	}
	if !strings.Contains(result2, expectedSubstring2) {
		t.Errorf("Expected result2 %q to contain resource ID substring %q", result2, expectedSubstring2)
	}

	// Verify both results follow the expected pattern: workspace_resourcename_resourceid
	expectedPattern1 := "dev_tf_ngwaf_site_foo_tf_67f92e6930d0ab5d50ceca89"
	expectedPattern2 := "dev_tf_ngwaf_site_foo_tf_67f919f39c8407b6764e942f"

	if result1 != expectedPattern1 {
		t.Errorf("Expected result1 to be %q, got %q", expectedPattern1, result1)
	}
	if result2 != expectedPattern2 {
		t.Errorf("Expected result2 to be %q, got %q", expectedPattern2, result2)
	}
}

func TestValidateImportMode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "valid mode all",
			input:    "all",
			expected: "all",
		},
		{
			name:     "valid mode ngwaf",
			input:    "ngwaf",
			expected: "ngwaf",
		},
		{
			name:     "invalid mode should default to all",
			input:    "invalid",
			expected: "all",
		},
		{
			name:     "empty mode should default to all",
			input:    "",
			expected: "all",
		},
		{
			name:     "case sensitive - NGWAF should default to all",
			input:    "NGWAF",
			expected: "all",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateImportMode(tt.input)
			if result != tt.expected {
				t.Errorf("validateImportMode(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestFilterServicesByVCLServiceID tests the service filtering helper function
func TestFilterServicesByVCLServiceID(t *testing.T) {
	vclType := "vcl"
	wasmType := "wasm"
	id1 := "abc123"
	id2 := "def456"
	name1 := "VCL Service"
	name2 := "Compute Service"

	services := []*fastly.Service{
		{ServiceID: &id1, Name: &name1, Type: &vclType},
		{ServiceID: &id2, Name: &name2, Type: &wasmType},
	}

	tests := []struct {
		name         string
		vclServiceID string
		expectCount  int
		expectError  bool
	}{
		{
			name:         "empty ID returns all services",
			vclServiceID: "",
			expectCount:  2,
			expectError:  false,
		},
		{
			name:         "valid VCL service ID returns that service",
			vclServiceID: "abc123",
			expectCount:  1,
			expectError:  false,
		},
		{
			name:         "non-VCL service ID returns error",
			vclServiceID: "def456",
			expectCount:  0,
			expectError:  true,
		},
		{
			name:         "unknown service ID returns error",
			vclServiceID: "unknown",
			expectCount:  0,
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := filterServicesByVCLServiceID(services, tt.vclServiceID)
			if tt.expectError && err == nil {
				t.Error("Expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Expected no error but got: %v", err)
			}
			if !tt.expectError && len(result) != tt.expectCount {
				t.Errorf("Expected %d services, got %d", tt.expectCount, len(result))
			}
			// When filtering to a specific service, verify it's the correct one
			if !tt.expectError && tt.vclServiceID != "" && len(result) == 1 {
				if result[0].ServiceID == nil || *result[0].ServiceID != tt.vclServiceID {
					t.Errorf("Expected service ID %s, got %v", tt.vclServiceID, result[0].ServiceID)
				}
			}
		})
	}
}

// TestImportNGWAFWorkspaces tests the NGWAF workspace import function with minimal verification
func TestImportNGWAFWorkspaces(t *testing.T) {
	// This test verifies the function exists and has the right signature
	// We don't call it because it requires a valid client and would make API calls

	// Verify function signature by checking it can be assigned to a variable
	fn := importNGWAFWorkspaces
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportNGWAFAccountLists tests the NGWAF account lists import function
func TestImportNGWAFAccountLists(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFAccountLists
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportNGWAFAccountRules tests the NGWAF account rules import function
func TestImportNGWAFAccountRules(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFAccountRules
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportNGWAFAccountSignals tests the NGWAF account signals import function
func TestImportNGWAFAccountSignals(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFAccountSignals
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportNGWAFWorkspaceScopedResources tests the workspace-scoped import function
func TestImportNGWAFWorkspaceScopedResources(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFWorkspaceScopedResources
	_ = fn // Use the variable to avoid unused variable error

	// Test with nil workspaces (should return 0 count and no error)
	importCount, err := importNGWAFWorkspaceScopedResources(nil, nil, nil)
	if importCount != 0 {
		t.Error("Expected 0 import count when workspaces is nil")
	}
	if err != nil {
		t.Errorf("Expected no error when workspaces is nil, got %v", err)
	}
}

// TestImportNGWAFWorkspaceLists tests the workspace-scoped lists import function
func TestImportNGWAFWorkspaceLists(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFWorkspaceLists
	_ = fn // Use the variable to avoid unused variable error

	// Test with nil workspaces (should return 0 count and no error)
	importCount, err := importNGWAFWorkspaceLists(nil, nil, nil)
	if importCount != 0 {
		t.Error("Expected 0 import count when workspaces is nil")
	}
	if err != nil {
		t.Errorf("Expected no error when workspaces is nil, got %v", err)
	}
}

// TestImportNGWAFWorkspaceRules tests the workspace-scoped rules import function
func TestImportNGWAFWorkspaceRules(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFWorkspaceRules
	_ = fn // Use the variable to avoid unused variable error

	// Test with nil workspaces (should return 0 count and no error)
	importCount, err := importNGWAFWorkspaceRules(nil, nil, nil)
	if importCount != 0 {
		t.Error("Expected 0 import count when workspaces is nil")
	}
	if err != nil {
		t.Errorf("Expected no error when workspaces is nil, got %v", err)
	}
}

// TestImportNGWAFWorkspaceSignals tests the workspace-scoped signals import function
func TestImportNGWAFWorkspaceSignals(t *testing.T) {
	// Verify function signature exists
	fn := importNGWAFWorkspaceSignals
	_ = fn // Use the variable to avoid unused variable error

	// Test with nil workspaces (should return 0 count and no error)
	importCount, err := importNGWAFWorkspaceSignals(nil, nil, nil)
	if importCount != 0 {
		t.Error("Expected 0 import count when workspaces is nil")
	}
	if err != nil {
		t.Errorf("Expected no error when workspaces is nil, got %v", err)
	}
}

// TestImportConfigStores tests the Config Store import function
func TestImportConfigStores(t *testing.T) {
	// Verify function signature exists
	fn := importConfigStores
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportKVStores tests the KV Store import function
func TestImportKVStores(t *testing.T) {
	// Verify function signature exists
	fn := importKVStores
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportSecretStores tests the Secret Store import function
func TestImportSecretStores(t *testing.T) {
	// Verify function signature exists
	fn := importSecretStores
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportObjectStorageAccessKeys tests the Object Storage access key import function
func TestImportObjectStorageAccessKeys(t *testing.T) {
	// Verify function signature exists
	fn := importObjectStorageAccessKeys
	_ = fn // Use the variable to avoid unused variable error
}

func TestGenerateObjectStorageAccessKeyResourceName(t *testing.T) {
	tests := []struct {
		name        string
		description string
		accessKeyID string
		expected    string
	}{
		{
			name:        "normal description and access key ID",
			description: "Production Object Storage Key",
			accessKeyID: "AKIAEXAMPLE123",
			expected:    "production_object_storage_key_akiaexample123",
		},
		{
			name:        "empty description falls back to access key ID",
			description: "",
			accessKeyID: "AKIAEXAMPLE123",
			expected:    "akiaexample123_akiaexample123",
		},
		{
			name:        "description with special characters",
			description: "Read-Only Key!@#",
			accessKeyID: "abc-123-def",
			expected:    "read_only_key_abc_123_def",
		},
		{
			name:        "description starting with number",
			description: "123 backup key",
			accessKeyID: "keyXYZ",
			expected:    "tf_123_backup_key_keyxyz",
		},
		{
			name:        "description with only special characters",
			description: "!!!",
			accessKeyID: "ak456",
			expected:    "object_storage_access_key_sanitized_empty_ak456",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := generateObjectStorageAccessKeyResourceName(tt.description, tt.accessKeyID)
			if result != tt.expected {
				t.Errorf("generateObjectStorageAccessKeyResourceName(%q, %q) = %q, want %q",
					tt.description, tt.accessKeyID, result, tt.expected)
			}
		})
	}
}

// TestGenerateObjectStorageAccessKeyResourceNameUniqueness tests that access keys with the
// same description get unique resource names, since descriptions are not guaranteed unique
func TestGenerateObjectStorageAccessKeyResourceNameUniqueness(t *testing.T) {
	// Two access keys sharing the same description
	description := "shared key"
	accessKeyID1 := "key1"
	accessKeyID2 := "key2"

	result1 := generateObjectStorageAccessKeyResourceName(description, accessKeyID1)
	result2 := generateObjectStorageAccessKeyResourceName(description, accessKeyID2)

	// Results should be different to avoid duplicate import blocks
	if result1 == result2 {
		t.Errorf("Expected different resource names for same-described access keys, but got: %q and %q", result1, result2)
	}

	// Both should contain the shared description
	if !strings.Contains(result1, "shared_key") {
		t.Errorf("Expected result1 %q to contain description 'shared_key'", result1)
	}
	if !strings.Contains(result2, "shared_key") {
		t.Errorf("Expected result2 %q to contain description 'shared_key'", result2)
	}

	// Verify both results follow the expected pattern: description_accesskeyid
	expectedPattern1 := "shared_key_key1"
	expectedPattern2 := "shared_key_key2"

	if result1 != expectedPattern1 {
		t.Errorf("Expected result1 to be %q, got %q", expectedPattern1, result1)
	}
	if result2 != expectedPattern2 {
		t.Errorf("Expected result2 to be %q, got %q", expectedPattern2, result2)
	}
}

// TestImportTLSSubscriptions tests the TLS subscription import function
func TestImportTLSSubscriptions(t *testing.T) {
	// Verify function signature exists
	fn := importTLSSubscriptions
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportTLSActivations tests the TLS activation import function
func TestImportTLSActivations(t *testing.T) {
	// Verify function signature exists
	fn := importTLSActivations
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportTLSCertificates tests the TLS certificate import function
func TestImportTLSCertificates(t *testing.T) {
	// Verify function signature exists
	fn := importTLSCertificates
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportTLSConfigurations tests the TLS configuration import function
func TestImportTLSConfigurations(t *testing.T) {
	// Verify function signature exists
	fn := importTLSConfigurations
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportTLSPrivateKeys tests the TLS private key import function
func TestImportTLSPrivateKeys(t *testing.T) {
	// Verify function signature exists
	fn := importTLSPrivateKeys
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportUsers tests the user import function
func TestImportUsers(t *testing.T) {
	// Verify function signature exists
	fn := importUsers
	_ = fn // Use the variable to avoid unused variable error
}

// TestImportServiceAuthorizations tests the service authorization import function
func TestImportServiceAuthorizations(t *testing.T) {
	// Verify function signature exists
	fn := importServiceAuthorizations
	_ = fn // Use the variable to avoid unused variable error
}

// TestRT verifies the provider resource-type lookup table: every classic mapping
// must resolve to a non-empty, "fastly_"-prefixed name for both provider flavors,
// while unverified beta mappings must resolve to "" rather than a guess.
func TestRT(t *testing.T) {
	originalProvider := activeProvider
	defer func() { activeProvider = originalProvider }()

	for kind, entry := range resourceTypeNames {
		if entry.classic == "" {
			t.Errorf("resourceTypeNames[%q].classic is empty; every kind must have a classic mapping", kind)
		} else if !strings.HasPrefix(entry.classic, "fastly_") {
			t.Errorf("resourceTypeNames[%q].classic = %q, want a name prefixed with fastly_", kind, entry.classic)
		}
		if entry.beta != "" && !strings.HasPrefix(entry.beta, "fastly_") {
			t.Errorf("resourceTypeNames[%q].beta = %q, want a name prefixed with fastly_", kind, entry.beta)
		}

		activeProvider = providerClassic
		if got := rt(kind); got != entry.classic {
			t.Errorf("rt(%q) under classic = %q, want %q", kind, got, entry.classic)
		}
		activeProvider = providerBeta
		if got := rt(kind); got != entry.beta {
			t.Errorf("rt(%q) under beta = %q, want %q", kind, got, entry.beta)
		}
	}

	// Known-verified beta mappings that must resolve (regression guard against
	// accidentally clearing a confirmed mapping).
	verifiedBeta := map[string]string{
		"service_vcl":         "fastly_service_cdn",
		"service_compute":     "fastly_service_compute",
		"configstore":         "fastly_configstore",
		"ngwaf_alert_datadog": "fastly_ngwaf_workspace_alert_datadog_integration",
		"ngwaf_redaction":     "fastly_ngwaf_workspace_redaction",
	}
	activeProvider = providerBeta
	for kind, want := range verifiedBeta {
		if got := rt(kind); got != want {
			t.Errorf("rt(%q) under beta = %q, want %q", kind, got, want)
		}
	}

	// Known-unverified kinds must not silently gain a guessed beta mapping.
	unverifiedBeta := []string{
		"user", "service_authorization", "tls_configuration",
		"ngwaf_account_list", "ngwaf_account_rule",
		"ngwaf_workspace_list", "ngwaf_workspace_rule",
		"service_dynamic_snippet_content",
	}
	for _, kind := range unverifiedBeta {
		if got := rt(kind); got != "" {
			t.Errorf("rt(%q) under beta = %q, want \"\" (unverified mapping)", kind, got)
		}
	}
}

// TestWriteQueryFile verifies the generated .tfquery.hcl contains one `list`
// block per requested type, referencing the given provider and limit.
func TestWriteQueryFile(t *testing.T) {
	types := queryTypesFor(false, false, false)
	path := filepath.Join(t.TempDir(), "fastly.tfquery.hcl")
	if err := writeQueryFile(path, "fastly", types, 1000); err != nil {
		t.Fatalf("writeQueryFile returned error: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read generated query file: %v", err)
	}
	body := string(contents)
	if got := strings.Count(body, "list \""); got != len(types) {
		t.Errorf("got %d `list` blocks, want %d", got, len(types))
	}
	for _, resourceType := range types {
		if !strings.Contains(body, "list \""+resourceType+"\"") {
			t.Errorf("query file missing list block for %s", resourceType)
		}
	}
	if got := strings.Count(body, "provider = fastly"); got != len(types) {
		t.Errorf("got %d provider references, want %d", got, len(types))
	}
	if got := strings.Count(body, "= 1000"); got != len(types) {
		t.Errorf("got %d limit attributes, want %d", got, len(types))
	}
}

func TestWriteQueryFileNoLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.tfquery.hcl")
	if err := writeQueryFile(path, "fastly", []string{"fastly_ngwaf_workspace"}, 0); err != nil {
		t.Fatal(err)
	}
	contents, _ := os.ReadFile(path)
	if strings.Contains(string(contents), "limit") {
		t.Errorf("limit 0 should omit the attribute, got:\n%s", contents)
	}
}

func TestQueryTypesFor(t *testing.T) {
	has := func(types []string, want string) bool { return slices.Contains(types, want) }

	ngwafOnly := queryTypesFor(true, false, false)
	if has(ngwafOnly, "fastly_service_cdn") {
		t.Error("-import ngwaf must not include service types")
	}
	if !has(ngwafOnly, "fastly_ngwaf_ip_list") || !has(ngwafOnly, "fastly_ngwaf_workspace_request_rule") {
		t.Error("-import ngwaf must include NGWAF list and rule types")
	}
	if has(ngwafOnly, templatedSignalRuleType) {
		t.Error("templated signal rule must be excluded by default")
	}
	if !has(queryTypesFor(true, false, true), templatedSignalRuleType) {
		t.Error("templated signal rule must be included with the flag")
	}
	for _, excluded := range []string{"fastly_ngwaf_workspace_virtual_patch", "fastly_ngwaf_workspace_threshold"} {
		if has(queryTypesFor(false, false, true), excluded) {
			t.Errorf("%s must never be a query type", excluded)
		}
	}
	noNGWAF := queryTypesFor(false, true, true)
	if !has(noNGWAF, "fastly_service_cdn") || len(noNGWAF) != len(queryCoveredResourceTypes) {
		t.Error("excludeNGWAF must yield service types only")
	}
}

func TestQueryCoveredKind(t *testing.T) {
	defer func(p string) { activeProvider = p }(activeProvider)

	activeProvider = providerClassic
	if queryCoveredKind("ngwaf_account_list") || importRT("ngwaf_account_list") != "fastly_ngwaf_account_list" {
		t.Error("classic provider must keep hand-written list imports")
	}

	activeProvider = providerBeta
	covered := []string{"ngwaf_account_list", "ngwaf_account_rule", "ngwaf_workspace_list", "ngwaf_workspace_rule",
		"ngwaf_workspace", "ngwaf_account_signal", "ngwaf_workspace_signal", "ngwaf_alert_slack", "ngwaf_redaction"}
	for _, kind := range covered {
		if !queryCoveredKind(kind) || importRT(kind) != "" {
			t.Errorf("%s should be query-covered under beta", kind)
		}
		if !strings.Contains(skipReason(kind), "terraform query") {
			t.Errorf("skipReason(%s) = %q", kind, skipReason(kind))
		}
	}
	for _, kind := range []string{"ngwaf_thresholds", "ngwaf_virtual_patches"} {
		if queryCoveredKind(kind) || importRT(kind) == "" {
			t.Errorf("%s must keep a hand-written import under beta", kind)
		}
	}
}

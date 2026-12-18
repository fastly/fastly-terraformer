# fastly-terraformer

[![Tests](https://github.com/fastly/fastly-terraformer/actions/workflows/test.yml/badge.svg)](https://github.com/fastly/fastly-terraformer/actions/workflows/test.yml)
[![golangci-lint](https://github.com/fastly/fastly-terraformer/actions/workflows/lint.yml/badge.svg)](https://github.com/fastly/fastly-terraformer/actions/workflows/lint.yml)

`fastly-terraformer` is a specialized tool that generates Terraform import blocks for Fastly Edge Cloud resources. It automatically discovers your existing Fastly infrastructure and creates the necessary Terraform import statements to bring those resources under Terraform management.

## Features

- **Comprehensive Resource Discovery**: Automatically detects and imports multiple types of Fastly resources
- **Two Import Modes**: Choose between importing all resources or only NGWAF (Next-Gen WAF) resources
- **Robust Naming**: Intelligent resource name generation with sanitization for Terraform compatibility
- **Workspace-Scoped NGWAF**: Full support for workspace-scoped NGWAF resources with conflict prevention
- **Error Handling**: Graceful error handling with detailed logging and progress reporting

## Supported Resources (Imported)

### Fastly Core Services
- ✅ **`fastly_service_vcl`** - VCL services (whole service; domains, backends, request
  settings, response objects, health checks, directors, ACLs, dictionaries, snippets,
  custom VCL files, and logging endpoints are all nested blocks of this resource and are
  populated by `terraform plan -generate-config-out`, not by a separate import block)
- ✅ **`fastly_service_compute`** - Compute (WASM) services (same nested-block note as above)
- ✅ **`fastly_service_dynamic_snippet_content`** - Dynamic snippets for VCL services

### Fastly Store Resources
- ✅ **`fastly_configstore`** - Config store resources
- ✅ **`fastly_kvstore`** - Key-value store resources
- ✅ **`fastly_secretstore`** - Secret store resources

### Fastly Object Storage
- ✅ **`fastly_object_storage_access_keys`** - Object Storage access keys

> **Note**: Object Storage buckets and their contents are not managed by the Fastly Terraform
> provider and are therefore not imported by this tool. Maintain them with the AWS S3 provider
> using Fastly Object Storage's S3-compatible API, as described in the
> [provider guide](https://registry.terraform.io/providers/fastly/fastly/latest/docs/guides/fastly_object_storage).
> Also note that the `secret_key` of an access key is only returned by the Fastly API at creation
> time, so it cannot be recovered by importing an existing access key.

### TLS and Security  
- ✅ **`fastly_tls_subscription`** - TLS subscriptions
- ✅ **`fastly_tls_activation`** - TLS certificate activations
- ✅ **`fastly_tls_certificate`** - TLS certificates
- ✅ **`fastly_tls_configuration`** - TLS configurations  
- ✅ **`fastly_tls_private_key`** - TLS private keys

### Account-Level Resources
- ✅ **`fastly_user`** - User management
- ✅ **`fastly_service_authorization`** - Service authorization tokens

### NGWAF Account-Level Resources
- ✅ **`fastly_ngwaf_workspace`** - NGWAF workspace management
- ✅ **`fastly_ngwaf_account_list`** - Account-level lists
- ✅ **`fastly_ngwaf_account_rule`** - Account-level rules
- ✅ **`fastly_ngwaf_account_signal`** - Account-level signals

### NGWAF Workspace-Scoped Resources
- ✅ **`fastly_ngwaf_workspace_list`** - Workspace-specific lists
- ✅ **`fastly_ngwaf_workspace_rule`** - Workspace-specific rules
- ✅ **`fastly_ngwaf_workspace_signal`** - Workspace-specific signals

### NGWAF Alert Integrations (Workspace-Scoped)
- ✅ **`fastly_ngwaf_alert_datadog_integration`** - Datadog alert integration
- ✅ **`fastly_ngwaf_alert_jira_integration`** - Jira alert integration  
- ✅ **`fastly_ngwaf_alert_mailing_list_integration`** - Mailing list alert integration
- ✅ **`fastly_ngwaf_alert_microsoft_teams_integration`** - Microsoft Teams alert integration
- ✅ **`fastly_ngwaf_alert_opsgenie_integration`** - Opsgenie alert integration
- ✅ **`fastly_ngwaf_alert_pagerduty_integration`** - PagerDuty alert integration
- ✅ **`fastly_ngwaf_alert_slack_integration`** - Slack alert integration
- ✅ **`fastly_ngwaf_alert_webhook_integration`** - Webhook alert integration

### NGWAF Additional Workspace Resources
- ✅ **`fastly_ngwaf_redaction`** - Data redaction rules
- ✅ **`fastly_ngwaf_thresholds`** - Rate limiting thresholds
- ✅ **`fastly_ngwaf_virtual_patches`** - Virtual security patches

## Experimental: fastly-beta Provider Support

`fastly-terraformer` can also target the [`fastly-beta` provider](https://registry.terraform.io/providers/fastly/fastly-beta/latest/docs)'s **explicit resource family** (`fastly_service_cdn`/`fastly_service_compute` plus first-class per-object resources, as opposed to the auto-compatibility family) via `-provider beta`. This is experimental and only covers a verified subset of the ~91 resources fastly-beta documents:

- **Handled by `terraform query` instead of hand-written imports**: `fastly_service_cdn`, `fastly_service_compute`, `fastly_service_domain`, `fastly_service_backend`, `fastly_service_condition`, `fastly_service_vcl`, `fastly_service_cdn_acl`(+`_entries`), and the 11 `fastly_service_logging_*` types. These support Terraform's native `terraform query -generate-config-out` discovery, which returns fully-populated resource blocks with import blocks already attached — see [Workflow](#beta-workflow) below.
- **Hand-written imports, same as classic**: `fastly_configstore`, `fastly_kvstore`, `fastly_secretstore`, `fastly_object_storage_access_keys`, `fastly_tls_subscription`, `fastly_tls_activation`, `fastly_tls_certificate`, `fastly_tls_private_key`, `fastly_ngwaf_workspace`, `fastly_ngwaf_signal`, `fastly_ngwaf_workspace_signal`, and the 8 `fastly_ngwaf_workspace_alert_*_integration` types, plus `fastly_ngwaf_workspace_redaction`/`_threshold`/`_virtual_patch`.
- **Not yet supported under `-provider beta`** (the tool prints a "not yet mapped" message and skips these rather than guess): `fastly_tls_configuration`, `fastly_user`, `fastly_service_authorization` (none appear in fastly-beta's documented resources as of this writing — confirm whether dropped, renamed, or undocumented pre-release before relying on parity), dynamic snippet content (ambiguous between `fastly_service_dynamic_snippet_content` and `fastly_service_dynamic_vcl_snippet` in the beta docs), and nothing else NGWAF-related.
- **NGWAF under beta**: workspaces, account/workspace lists (`fastly_ngwaf_{country,ip,signal,string,wildcard}_list` and workspace variants), rules (request, signal, rate limit), signals, alert integrations and redactions are discovered with `terraform query` (27 NGWAF `list` blocks in `fastly.tfquery.hcl`; `-import ngwaf` writes an NGWAF-only file). Thresholds and enabled virtual patches stay hand-written imports because their query output is unusable. The templated signal rule block is off unless `-include-templated-signal-rules` is set. Use `-query-limit N` (default 1000) to change the `limit` on each `list` block.

> **Classic provider note:** the classic `fastly/fastly` provider only reads `FASTLY_API_KEY`. The Makefile mirrors `FASTLY_API_TOKEN` into it automatically; if you run `terraform` by hand under the classic provider, also run `export FASTLY_API_KEY="$FASTLY_API_TOKEN"`.

### Beta Workflow

1. Copy the beta provider config over the classic one (a root module can only have one active, since both use the local provider name `fastly`): `cp providers-beta.tf.example providers.tf`
2. `terraform init`
3. `export FASTLY_API_TOKEN="your-fastly-api-token"` (the only credential you set: both the Go tool, for discovery, and the fastly-beta *provider*, at `terraform plan`/`query` time, read it)
4. `./fastly-terraformer -provider beta` — writes `import.tf` (hand-written imports only, per the list above) and `fastly.tfquery.hcl` (one `list` block per query-covered resource type)
5. `terraform query -generate-config-out=generated.tf` — discovers services, domains, backends, conditions, VCL, ACLs, and logging endpoints
6. `terraform plan -generate-config-out=generated.tf` — fills in the hand-written-import resources' attributes
7. Review `import.tf` and `generated.tf`, then `terraform apply`

Unlike the classic provider (and fastly-beta's own auto-compatibility family), the explicit family does **not** clone or activate service versions automatically — generated resources are pinned to whatever version was active (or latest) at discovery time, and further edits require you to manage version cloning/activation yourself.

Makefile shortcuts: `make ngwaf` (build + discover NGWAF resources via `terraform query` + plan) and `make rengwaf` (clean + `make ngwaf`). There is no all-resources make target; run `./fastly-terraformer -provider beta` and `terraform query -generate-config-out=generated-query.tf` by hand for that.

## Currently Unsupported Resources (Not Imported)

The following Fastly provider resources are **not currently imported** by this tool:

### Core Fastly Resources
- ❌ **`fastly_service_waf_configuration`** - Legacy WAF configurations

> **Note**: Legacy WAF configurations are not accessible through the current Fastly API. If you need WAF functionality, consider using the modern NGWAF resources which are fully supported by this tool.

## Prerequisites

- **Go 1.24.4+** (as specified in go.mod)
- **Fastly API Token** with appropriate permissions
- **Terraform** (for applying the generated import configuration)

## Installation

### Download Pre-built Binary

Download the latest release for your platform from the [Releases](https://github.com/fastly/fastly-terraformer/releases) page.

Replace `VERSION` below with the desired version (e.g., `v1.0.0`):

```bash
# For Linux (amd64)
VERSION=v1.0.0  # Replace with desired version
curl -L -o fastly-terraformer.tar.gz "https://github.com/fastly/fastly-terraformer/releases/download/${VERSION}/fastly-terraformer_${VERSION#v}_linux_amd64.tar.gz"
tar -xzf fastly-terraformer.tar.gz
chmod +x fastly-terraformer

# For macOS (arm64)
VERSION=v1.0.0  # Replace with desired version
curl -L -o fastly-terraformer.tar.gz "https://github.com/fastly/fastly-terraformer/releases/download/${VERSION}/fastly-terraformer_${VERSION#v}_darwin_arm64.tar.gz"
tar -xzf fastly-terraformer.tar.gz
chmod +x fastly-terraformer
```

### Build from Source

Clone the repository and build the tool:

```bash
git clone https://github.com/fastly/fastly-terraformer.git
cd fastly-terraformer
go mod tidy
go build -o fastly-terraformer
```

## Usage

### Environment Variables

Set your Fastly API token:

```bash
export FASTLY_API_TOKEN="your-fastly-api-token-here"
```

For Terraform generation with sensitive fields:

```bash
export FASTLY_TF_DISPLAY_SENSITIVE_FIELDS="true"
```

### Command Line Options

The tool supports two import modes and an optional service filter:

```bash
# Import all resources (default)
./fastly-terraformer
./fastly-terraformer -import all

# Import only NGWAF resources  
./fastly-terraformer -import ngwaf

# Import only a specific VCL service (and its associated sub-resources)
./fastly-terraformer -vcl-service-id SERVICE_ID

# Target the fastly-beta provider's explicit resource family (experimental, see below)
./fastly-terraformer -provider beta

# Show help
./fastly-terraformer -help
```

#### `-provider {classic|beta}`

Selects which Terraform provider the generated resource-type names target. Defaults to `classic` (the `fastly/fastly` provider). See [Experimental: fastly-beta Provider Support](#experimental-fastly-beta-provider-support) for what `beta` covers today.

#### `-vcl-service-id SERVICE_ID`

Restricts the import to a single VCL service, identified by its Fastly service ID. This is useful when you want to bring one service under Terraform management without importing your entire account.

**Behavior:**

- Only applicable with `-import all` mode (the default). If used with `-import ngwaf`, the flag is ignored and a warning is printed.
- The specified service must exist and must be a VCL service (not a Compute service). The tool returns an error if the ID is not found or belongs to a non-VCL service.
- NGWAF imports are automatically skipped when this flag is set, because the import is scoped to a single service.

**Example:**

```bash
export FASTLY_API_TOKEN="your-fastly-api-token-here"
./fastly-terraformer -import all -vcl-service-id abc123def456
```

### Complete Workflow

1. **Generate import blocks**:
   ```bash
   export FASTLY_API_TOKEN="your-token"
   export FASTLY_TF_DISPLAY_SENSITIVE_FIELDS="true"
   ./fastly-terraformer
   ```

2. **Generate Terraform configuration**:
   ```bash
   terraform init
   terraform plan -generate-config-out=generated.tf
   ```

3. **Review and apply**:
   ```bash
   # Review the generated files
   cat import.tf generated.tf
   
   # Apply the import
   terraform apply
   ```

### Makefile Shortcuts

The repository includes convenient Make targets:

```bash
# Clean previous runs and import only NGWAF resources (beta provider)
make rengwaf

# Build and run (NGWAF only, beta provider)
make ngwaf

# Initialize Terraform
make build

# Clean generated files
make clean
```

## Output Files

- **`import.tf`** - Contains all the Terraform import blocks
- **`generated.tf`** - Contains the resource configurations (generated by `terraform plan -generate-config-out`)

## Example Output

### Import Blocks (`import.tf`)
```hcl
import {
  id = "abc123def456"
  to = fastly_service_vcl.my_service
}

import {
  id = "workspace-123/list-456"
  to = fastly_ngwaf_workspace_list.ws_abc123def456_custom_blocklist_list_456
}

import {
  id = "workspace-123/alert-789"
  to = fastly_ngwaf_alert_slack_integration.ws_abc123def456_security_alerts_alert_789
}
```

### Resource Naming

The tool uses intelligent naming conventions:

- **Services**: Uses service name, falls back to service ID
- **NGWAF Account Resources**: Uses descriptive names (list name, rule description, etc.)  
- **NGWAF Workspace Resources**: Prefixed with workspace ID to prevent conflicts
  - Format: `{sanitized_workspace_id}_{resource_name}_{sanitized_resource_id}`
  - Example: `ws_prod_tf_ngwaf_security_alerts_alert_789`

## Resource Discovery Process

### For "all" Mode:
1. **Fastly Services**: Discovers all VCL and Compute services
2. **Dynamic Snippets**: For each VCL service, finds all dynamic snippets
3. **NGWAF Resources**: Discovers all NGWAF resources (same as "ngwaf" mode)

### For "ngwaf" Mode:
1. **Workspaces**: Lists all available NGWAF workspaces
2. **Account-Level**: Lists account-scoped lists, rules, and signals
3. **Workspace-Scoped**: For each workspace, discovers:
   - Workspace-specific lists, rules, and signals
   - Alert integrations (all types)
   - Redactions, thresholds, and virtual patches

## Error Handling

The tool includes robust error handling:

- **API Errors**: Logged but don't stop processing other resources
- **Empty/Invalid IDs**: Resources with missing IDs are skipped
- **Access Issues**: Graceful degradation if workspace access fails
- **Service Discovery**: Continues processing if individual services fail

## Testing

Run the comprehensive test suite:

```bash
go test -v
```

Tests cover:
- Resource name sanitization
- Fallback behavior for empty names  
- Special character handling
- Import function signatures
- Workspace-prefixed resource name generation

## Troubleshooting

### Common Issues

1. **"FASTLY_API_TOKEN environment variable not set"**
   - Ensure you've exported your Fastly API token: `export FASTLY_API_TOKEN="your-token"`

2. **"No services/workspaces found"**  
   - Verify your API token has the necessary permissions
   - Check that you have resources in your Fastly account

3. **Empty import.tf file**
   - The tool may not have found any importable resources
   - Check the console output for error messages

4. **Import ID format errors**
   - Workspace resources use format: `workspace-id/resource-id`  
   - Account resources use format: `resource-id`
   - Service dynamic snippets use format: `service-id/snippet-id`

### Debug Tips

- Run with verbose output to see detailed discovery process
- Check the console summaries showing discovered resources
- Verify generated import.tf file has expected resource references
- Use `terraform plan` to validate import IDs before applying

## Contributing

1. Fork the repository
2. Create a feature branch  
3. Add tests for new functionality
4. Ensure all tests pass: `go test -v`
5. Submit a pull request

## License

This project is licensed under the terms specified in the repository.

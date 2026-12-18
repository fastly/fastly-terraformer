package main

import (
	"context"
	"errors"
	"net/http"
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

type fakeServicesClient struct {
	services  map[string]*fastly.Service
	err       error
	listed    []*fastly.Service
	listErr   error
	calledIDs []string
	listCalls int
}

func (f *fakeServicesClient) GetService(_ context.Context, i *fastly.GetServiceInput) (*fastly.Service, error) {
	f.calledIDs = append(f.calledIDs, i.ServiceID)
	if f.err != nil {
		return nil, f.err
	}
	if svc, ok := f.services[i.ServiceID]; ok {
		return svc, nil
	}
	// The Fastly API answers 400, not 404, for an unknown service ID.
	return nil, &fastly.HTTPError{StatusCode: http.StatusBadRequest}
}

func (f *fakeServicesClient) ListServices(_ context.Context, _ *fastly.ListServicesInput) ([]*fastly.Service, error) {
	f.listCalls++
	return f.listed, f.listErr
}

// TestFetchVCLService tests fetching a single VCL service by ID without listing all services
func TestFetchVCLService(t *testing.T) {
	vclType := "vcl"
	wasmType := "wasm"
	id1 := "abc123"
	id2 := "def456"
	name1 := "VCL Service"
	name2 := "Compute Service"

	otherID := "other789"
	services := map[string]*fastly.Service{
		id1:           {ServiceID: &id1, Name: &name1, Type: &vclType},
		id2:           {ServiceID: &id2, Name: &name2, Type: &wasmType},
		"emptyresp":   {},
		"mismatch":    {ServiceID: &otherID, Name: &name1, Type: &vclType},
		"notype":      {ServiceID: fastly.ToPointer("notype"), Name: &name1},
		"nilresponse": nil,
	}

	tests := []struct {
		name         string
		vclServiceID string
		clientErr    error
		expectCalls  int
		expectError  string
		expectStatus int
	}{
		{
			name:         "valid VCL service ID returns that service",
			vclServiceID: id1,
			expectCalls:  1,
		},
		{
			name:         "non-VCL service ID returns error",
			vclServiceID: id2,
			expectCalls:  1,
			expectError:  "is not a VCL service",
		},
		{
			name:         "unknown service ID (API 400) returns not found error",
			vclServiceID: "unknown",
			expectCalls:  1,
			expectError:  "no service found with ID unknown",
			expectStatus: http.StatusBadRequest,
		},
		{
			name:         "API 404 returns not found error",
			vclServiceID: id1,
			clientErr:    &fastly.HTTPError{StatusCode: http.StatusNotFound},
			expectCalls:  1,
			expectError:  "no service found with ID abc123",
			expectStatus: http.StatusNotFound,
		},
		{
			name:         "other API errors are propagated",
			vclServiceID: id1,
			clientErr:    &fastly.HTTPError{StatusCode: http.StatusForbidden},
			expectCalls:  1,
			expectError:  "error fetching service abc123",
			expectStatus: http.StatusForbidden,
		},
		{
			name:         "dot ID is rejected without a request",
			vclServiceID: ".",
			expectError:  "invalid service ID",
		},
		{
			name:         "dot-dot ID is rejected without a request",
			vclServiceID: "..",
			expectError:  "invalid service ID",
		},
		{
			name:         "ID with path characters is rejected without a request",
			vclServiceID: "abc/def",
			expectError:  "invalid service ID",
		},
		{
			name:         "empty ID is rejected without a request",
			vclServiceID: "",
			expectError:  "invalid service ID",
		},
		{
			name:         "response without an ID is rejected",
			vclServiceID: "emptyresp",
			expectCalls:  1,
			expectError:  "returned service ID",
		},
		{
			name:         "response with a different ID is rejected",
			vclServiceID: "mismatch",
			expectCalls:  1,
			expectError:  "returned service ID",
		},
		{
			name:         "response without a type is rejected",
			vclServiceID: "notype",
			expectCalls:  1,
			expectError:  "has no type",
		},
		{
			name:         "nil response without error is rejected",
			vclServiceID: "nilresponse",
			expectCalls:  1,
			expectError:  "returned no data",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getter := &fakeServicesClient{services: services, err: tt.clientErr}
			svc, err := fetchVCLService(context.Background(), getter, tt.vclServiceID)

			if len(getter.calledIDs) != tt.expectCalls {
				t.Errorf("Expected %d GetService call(s), got %v", tt.expectCalls, getter.calledIDs)
			}
			for _, id := range getter.calledIDs {
				if id != tt.vclServiceID {
					t.Errorf("Expected GetService call for %s, got %s", tt.vclServiceID, id)
				}
			}

			if tt.expectError != "" {
				if err == nil {
					t.Fatalf("Expected error containing %q but got none", tt.expectError)
				}
				if !strings.Contains(err.Error(), tt.expectError) {
					t.Errorf("Expected error containing %q, got %q", tt.expectError, err.Error())
				}
				if tt.expectStatus != 0 {
					var httpErr *fastly.HTTPError
					if !errors.As(err, &httpErr) || httpErr.StatusCode != tt.expectStatus {
						t.Errorf("Expected wrapped HTTP %d error, got %v", tt.expectStatus, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Expected no error but got: %v", err)
			}
			if svc == nil || svc.ServiceID == nil || *svc.ServiceID != tt.vclServiceID {
				t.Errorf("Expected service ID %s, got %v", tt.vclServiceID, svc)
			}
		})
	}
}

// TestSelectServices verifies that a single-service run never lists the whole
// account, which is slow on accounts with many services.
func TestSelectServices(t *testing.T) {
	vclType := "vcl"
	id := "abc123"
	name := "VCL Service"
	svc := &fastly.Service{ServiceID: &id, Name: &name, Type: &vclType}

	t.Run("with service ID fetches only that service", func(t *testing.T) {
		client := &fakeServicesClient{services: map[string]*fastly.Service{id: svc}}
		got, detailed, err := selectServices(context.Background(), client, id)
		if err != nil {
			t.Fatalf("Expected no error but got: %v", err)
		}
		if client.listCalls != 0 {
			t.Errorf("Expected no ListServices calls, got %d", client.listCalls)
		}
		if len(client.calledIDs) != 1 {
			t.Errorf("Expected one GetService call, got %v", client.calledIDs)
		}
		if len(got) != 1 || got[0] != svc {
			t.Errorf("Expected only the fetched service, got %v", got)
		}
		if !detailed {
			t.Error("Expected services fetched by ID to be marked as detailed")
		}
	})

	t.Run("with service ID propagates fetch errors", func(t *testing.T) {
		client := &fakeServicesClient{}
		if _, _, err := selectServices(context.Background(), client, "unknown"); err == nil {
			t.Error("Expected error but got none")
		}
		if client.listCalls != 0 {
			t.Errorf("Expected no ListServices calls, got %d", client.listCalls)
		}
	})

	t.Run("without service ID lists all services", func(t *testing.T) {
		client := &fakeServicesClient{listed: []*fastly.Service{svc, svc}}
		got, detailed, err := selectServices(context.Background(), client, "")
		if err != nil {
			t.Fatalf("Expected no error but got: %v", err)
		}
		if client.listCalls != 1 {
			t.Errorf("Expected one ListServices call, got %d", client.listCalls)
		}
		if len(client.calledIDs) != 0 {
			t.Errorf("Expected no GetService calls, got %v", client.calledIDs)
		}
		if len(got) != 2 {
			t.Errorf("Expected 2 services, got %d", len(got))
		}
		if detailed {
			t.Error("Expected listed services not to be marked as detailed")
		}
	})

	t.Run("without service ID propagates list errors", func(t *testing.T) {
		client := &fakeServicesClient{listErr: errors.New("boom")}
		if _, _, err := selectServices(context.Background(), client, ""); err == nil {
			t.Error("Expected error but got none")
		}
	})
}

// TestServiceDetailsFor verifies that a service already fetched by ID is not
// fetched again for its dynamic snippets.
func TestServiceDetailsFor(t *testing.T) {
	id := "abc123"
	listed := &fastly.Service{ServiceID: &id}
	details := &fastly.Service{ServiceID: &id, ActiveVersion: fastly.ToPointer(3)}

	t.Run("detailed service is reused without a request", func(t *testing.T) {
		client := &fakeServicesClient{}
		got, err := serviceDetailsFor(context.Background(), client, listed, id, true)
		if err != nil {
			t.Fatalf("Expected no error but got: %v", err)
		}
		if got != listed {
			t.Errorf("Expected the same service to be returned, got %v", got)
		}
		if len(client.calledIDs) != 0 {
			t.Errorf("Expected no GetService calls, got %v", client.calledIDs)
		}
	})

	t.Run("listed service is fetched", func(t *testing.T) {
		client := &fakeServicesClient{services: map[string]*fastly.Service{id: details}}
		got, err := serviceDetailsFor(context.Background(), client, listed, id, false)
		if err != nil {
			t.Fatalf("Expected no error but got: %v", err)
		}
		if got != details {
			t.Errorf("Expected fetched details, got %v", got)
		}
		if len(client.calledIDs) != 1 || client.calledIDs[0] != id {
			t.Errorf("Expected one GetService call for %s, got %v", id, client.calledIDs)
		}
	})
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


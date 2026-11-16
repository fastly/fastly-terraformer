# Provider configuration for the fastly-beta provider's explicit resource family.
# https://registry.terraform.io/providers/fastly/fastly-beta/latest/docs
#
# To use `./fastly-terraformer -provider beta`:
#   1. Remove or rename providers.tf (the classic provider) -- a single root module
#      should not declare both providers.tf and this file at once. Both use the
#      local provider name "fastly" (matching how Terraform implicitly associates
#      "fastly_"-prefixed resource/import/list blocks with a provider when no
#      explicit `provider = ...` argument is given), so only one can be active in
#      a given root module at a time. This also matches fastly-beta's own guidance
#      to never mix resource families for the same service.
#   2. Copy this file to providers.tf: cp providers-beta.tf.example providers.tf
#   3. terraform init
#
# Note: the fastly-beta provider reads FASTLY_API_TOKEN (api_token), not the
# FASTLY_API_KEY (api_key) that the classic provider and this tool's own Fastly API
# discovery calls use. Set both env vars when switching to beta mode.
terraform {
  required_providers {
    fastly = {
      source  = "fastly/fastly-beta"
      version = ">= 0.2.9"
    }
  }
}

provider "fastly" {
  # api_token defaults to the FASTLY_API_TOKEN environment variable.
}

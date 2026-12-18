# - rm -r .terraform*
# - rm *.tfstate*
# - rm *.tfstate.backup

# To display sensitive fields in the generated terraform files, run the following command before executing 'make ngwaf'
# export FASTLY_TF_DISPLAY_SENSITIVE_FIELDS="true"

# Terraform's default parallelism is 10, which can trip Fastly API rate limits when
# reading many import blocks. Override with e.g. `make rengwaf TF_PARALLELISM=3`.
TF_PARALLELISM ?= 1

# FASTLY_API_TOKEN is the single credential. The classic fastly/fastly Terraform provider
# only reads FASTLY_API_KEY, so mirror the token into it for every terraform call made
# from here (the fastly-beta provider reads FASTLY_API_TOKEN natively).
ifdef FASTLY_API_TOKEN
export FASTLY_API_KEY := $(FASTLY_API_TOKEN)
endif

# `terraform query -generate-config-out` writes `provider = fastly-beta` (the provider's
# type name), but providers.tf declares the local name `fastly`. Left as is, Terraform
# treats `fastly-beta` as an undeclared provider and `terraform init` fails looking for
# hashicorp/fastly-beta. Rewrite it to the declared local name.
FIX_QUERY_PROVIDER = sed -i.bak 's/^\([[:space:]]*provider[[:space:]]*=[[:space:]]*\)fastly-beta$$/\1fastly/' generated-query.tf && rm -f generated-query.tf.bak
FIX_GENERATED_PROVIDER = sed -i.bak 's/^\([[:space:]]*provider[[:space:]]*=[[:space:]]*\)fastly-beta$$/\1fastly/' generated.tf && rm -f generated.tf.bak

clean:
	- rm fastly-terraformer
	- rm generated.tf
	- rm import.tf
	- rm fastly.tfquery.hcl
	- rm generated-query.tf
	- rm -rf .terraform
	- rm .terraform.lock.hcl

build:
	@if [ ! -d .terraform ] || [ ! -f .terraform.lock.hcl ]; then terraform init; else echo "Skipping terraform init (.terraform and .terraform.lock.hcl exist)"; fi

run:
	make build
	go build -o fastly-terraformer
	./fastly-terraformer -provider beta -import all
	- terraform query -generate-config-out=generated-query.tf
	- $(FIX_QUERY_PROVIDER)
	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf
	- $(FIX_GENERATED_PROVIDER)

ngwaf:
	make build
	./fastly-terraformer -provider beta -import ngwaf
	- terraform query -generate-config-out=generated-query.tf
	- $(FIX_QUERY_PROVIDER)
	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf
	- $(FIX_GENERATED_PROVIDER)

rengwaf:
	make clean
	make ngwaf

rerun:
	make clean
	make run

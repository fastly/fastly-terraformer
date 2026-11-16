# - rm -r .terraform*
# - rm *.tfstate*
# - rm *.tfstate.backup

# To display sensitive fields in the generated terraform files, run the following command before executing 'make run'
# export FASTLY_TF_DISPLAY_SENSITIVE_FIELDS="true"

# Terraform's default parallelism is 10, which can trip Fastly API rate limits when
# reading many import blocks. Override with e.g. `make rerun-query-ngwaf TF_PARALLELISM=3`.
TF_PARALLELISM ?= 1

# `terraform query -generate-config-out` writes `provider = fastly-beta` (the provider's
# type name), but providers.tf declares the local name `fastly`. Left as is, Terraform
# treats `fastly-beta` as an undeclared provider and `terraform init` fails looking for
# hashicorp/fastly-beta. Rewrite it to the declared local name.
FIX_QUERY_PROVIDER = sed -i.bak 's/^\([[:space:]]*provider[[:space:]]*=[[:space:]]*\)fastly-beta$$/\1fastly/' generated-query.tf && rm -f generated-query.tf.bak

clean:
	- rm generated.tf
	- rm import.tf
	- rm fastly.tfquery.hcl
	- rm generated-query.tf

build:
	- terraform init

run:
	go build -o fastly-terraformer
	./fastly-terraformer
	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf

ngwaf:
	go build -o fastly-terraformer
	./fastly-terraformer -import ngwaf
	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf

# query targets the fastly-beta provider's explicit resource family. Before running,
# copy providers-beta.tf.example to providers.tf (see that file for details) and run
# `terraform init`.
query:
	go build -o fastly-terraformer
	./fastly-terraformer -provider beta
	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf
	# terraform requires the -generate-config-out target to not exist, so query uses its own file.
	- terraform query -generate-config-out=generated-query.tf
	- $(FIX_QUERY_PROVIDER)

# query-ngwaf: NGWAF-only run against the fastly-beta provider. NGWAF types are
# discovered via `terraform query` (fastly.tfquery.hcl holds only NGWAF list blocks).
# Virtual patches are the exception: their list block returns the full, mostly
# disabled catalog for every workspace (very slow), so enabled ones are imported via
# import.tf + plan instead. Same prerequisites as `query` (providers.tf = beta,
# terraform init, FASTLY_API_TOKEN).
query-ngwaf:
	go build -o fastly-terraformer
	./fastly-terraformer -provider beta -import ngwaf
# 	- terraform plan -parallelism=$(TF_PARALLELISM) -generate-config-out=generated.tf
	- terraform query -generate-config-out=generated-query.tf
	- $(FIX_QUERY_PROVIDER)

rengwaf:
	make clean
	make ngwaf

rerun-query-ngwaf:
	make clean
	make query-ngwaf

rerun:
	make clean
	make run

rerun-query:
	make clean
	make query

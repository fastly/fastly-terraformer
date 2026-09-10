# - rm -r .terraform*
# - rm *.tfstate*
# - rm *.tfstate.backup

# To display sensitive fields in the generated terraform files, run the following command before executing 'make run'
# export FASTLY_TF_DISPLAY_SENSITIVE_FIELDS="true"

clean:
	- rm generated.tf
	- rm import.tf
	- rm fastly.tfquery.hcl

build:
	- terraform init

run:
	go build -o fastly-terraformer
	./fastly-terraformer
	- terraform plan -generate-config-out=generated.tf

ngwaf:
	go build -o fastly-terraformer
	./fastly-terraformer -import ngwaf
	- terraform plan -generate-config-out=generated.tf

# query targets the fastly-beta provider's explicit resource family. Before running,
# copy providers-beta.tf.example to providers.tf (see that file for details) and run
# `terraform init`.
query:
	go build -o fastly-terraformer
	./fastly-terraformer -provider beta
	- terraform plan -generate-config-out=generated.tf
	- terraform query -generate-config-out=generated.tf

rengwaf:
	make clean
	make ngwaf

rerun:
	make clean
	make run

rerun-query:
	make clean
	make query

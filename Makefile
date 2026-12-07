.PHONY: help prepare run-prepare build-amd64 build-arm64 build build-latest run \
	run-on-background cargo-run

.DEFAULT_GOAL := help

VERSION ?= next
# build_opal_bundle.sh skips the OPA build repo tarball when PDP_VANILLA=true, so the image
# must then build with OPA_BUILD=vanilla (the Dockerfile's default, permit, needs it).
OPA_BUILD ?= $(if $(filter true,$(PDP_VANILLA)),vanilla,permit)

# `make help` lists only the targets whose rule line ends in `## <description>`.
help: ## List the targets and the variables they read
	@echo "Usage: make <target> [VARIABLE=value ...]"
	@echo
	@echo "Targets:"
	@awk -F ':.*## ' '/^[a-zA-Z0-9_-]+:.*## / { printf "  %-20s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo
	@echo "Variables:"
	@echo "  VERSION      Tag of the local image (default: next)"
	@echo "  PDP_VANILLA  true builds with upstream OPA instead of Permit's OPA build"
	@echo "  API_KEY      PDP API key; required by run and run-on-background"

prepare: ## Pack Permit's OPA source into custom/ for the build (PDP_VANILLA=true leaves it empty)
ifndef VERSION
	$(error You must set VERSION variable to build local image)
endif

	./build_opal_bundle.sh

run-prepare:
ifndef API_KEY
	$(error You must set API_KEY variable to run pdp locally)
endif
ifndef VERSION
	$(error You must set VERSION variable to run pdp locally)
endif

build-amd64: prepare ## Build the linux/amd64 image as permitio/pdp-v2:<VERSION>
	@docker buildx build --platform linux/amd64 -t permitio/pdp-v2:$(VERSION) --build-arg OPA_BUILD=$(OPA_BUILD) . --load

build-arm64: prepare ## Build the linux/arm64 image as permitio/pdp-v2:<VERSION>
	@docker buildx build --platform linux/arm64 -t permitio/pdp-v2:$(VERSION) --build-arg OPA_BUILD=$(OPA_BUILD) . --load

build: prepare ## Build the image for this machine's platform as permitio/pdp-v2:<VERSION>
	@docker buildx build -t permitio/pdp-v2:$(VERSION) --build-arg OPA_BUILD=$(OPA_BUILD) . --load

build-latest: prepare ## Build the image for this machine's platform as permitio/pdp-v2:latest
	@docker buildx build -t permitio/pdp-v2:latest --build-arg OPA_BUILD=$(OPA_BUILD) . --load

# The key reaches docker through the environment (`--env PDP_API_KEY` with no value), so it stays
# off the docker command line that `ps` lists.
run: export PDP_API_KEY = $(API_KEY)
run-on-background: export PDP_API_KEY = $(API_KEY)

run: run-prepare ## Run permitio/pdp-v2:<VERSION> in the foreground on port 7766 (needs API_KEY)
	@docker run -it --rm -p 7766:7000 --env PDP_API_KEY --env PDP_DEBUG=true permitio/pdp-v2:$(VERSION)

run-on-background: run-prepare ## Like run, but detached in the background (needs API_KEY)
	@docker run -it --rm -d -p 7766:7000 --env PDP_API_KEY --env PDP_DEBUG=true permitio/pdp-v2:$(VERSION)

cargo-run: ## Run the Rust server alone on port 7766, without the image
	cargo run --bin pdp-server --package pdp-server -- --port 7766 --bin pdp-server --package pdp-server

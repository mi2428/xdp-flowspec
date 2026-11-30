SHELL                   := /bin/bash
.SHELLFLAGS             := -eu -o pipefail -c
.DEFAULT_GOAL           := help

CARGO                   ?= cargo
CARGO_FLAGS             ?= --locked
TARGET_DIR              ?= target
SHELLCHECK              ?= shellcheck
PKGS                    := -p flowspec-common -p flowspec-agent -p flowspec-ctl -p flowspec-gobgp -p flowspec-qa -p flowspec-metrics
MD_FILES                := $(wildcard README.md CHANGELOG.md docs/*.md SECURITY.md)
HELP_NAME_WIDTH         := 12

##@ Development

.PHONY: build test lint gate qa clean
build: ## Build the host workspace in release mode (the eBPF ELF is built and digest-checked by make gate)
	$(CARGO) build $(CARGO_FLAGS) --release --workspace --exclude flowspec-ebpf --target-dir "$(TARGET_DIR)"

test: ## Run the unit suites with nextest
	$(CARGO) nextest run --no-tests=pass $(PKGS) --target-dir "$(TARGET_DIR)"

lint: fmt-check clippy shellcheck prose ## Run every fast static check

gate: ## Run the full gate (scripts/gate.sh); prints GATE_OK when everything passes
	bash scripts/gate.sh

qa: ## Boot the QA VM and run the 95-scenario battery
	bash qa/vm.sh

clean: ## Remove the build output
	$(CARGO) clean --target-dir "$(TARGET_DIR)"

##@ Static checks

.PHONY: fmt-check clippy shellcheck prose
fmt-check: ## Check formatting without writing
	$(CARGO) fmt --all --check

clippy: ## Reject clippy warnings
	$(CARGO) clippy $(PKGS) --all-targets --target-dir "$(TARGET_DIR)" -- -D warnings

shellcheck: ## Reject shellcheck findings in the tracked scripts
	$(SHELLCHECK) qa/*.sh scripts/*.sh pkg/deb/*.sh

prose: ## Enforce the one-sentence-per-line markdown rule
	@if [ -z "$(MD_FILES)" ]; then echo "no markdown files to check"; exit 0; fi; \
	violations=$$(awk '/^```/ { fence = !fence; next } fence { next } /^#/ { next } /^\|/ { next } /^>/ { next } /^\[!\[/ { next } /^[[:space:]]*$$/ { next } $$0 !~ /[.。]$$/ { print FILENAME ":" FNR ": missing terminal period"; next } $$0 ~ /[.。][[:space:]]/ { print FILENAME ":" FNR ": mid-sentence period" }' $(MD_FILES)); \
	if [ -n "$$violations" ]; then echo "::error::markdown lines must end with a period:"; echo "$$violations"; exit 1; fi

##@ Help

.PHONY: help
help: ## Show this help message
	@awk -v width="$(HELP_NAME_WIDTH)" 'BEGIN { FS = ":.*##" } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } \
		/^[a-zA-Z0-9_.-]+:.*##/ { \
			sub(/^[[:space:]]+/, "", $$2); \
			printf "  \033[36m%-*s\033[0m%s\n", width, $$1, $$2 \
		}' $(MAKEFILE_LIST)
	@printf "\n\033[1mVariables:\033[0m\n"
	@printf "  \033[36m%-*s\033[0m%s\n" "$(HELP_NAME_WIDTH)" "CARGO" "Cargo executable (default: cargo)"
	@printf "  \033[36m%-*s\033[0m%s\n" "$(HELP_NAME_WIDTH)" "CARGO_FLAGS" "Cargo policy flags (default: --locked)"
	@printf "  \033[36m%-*s\033[0m%s\n" "$(HELP_NAME_WIDTH)" "TARGET_DIR" "Build output directory (default: target); keeps inherited CARGO_TARGET_DIR out of clean"
	@printf "  \033[36m%-*s\033[0m%s\n" "$(HELP_NAME_WIDTH)" "SHELLCHECK" "shellcheck executable (default: shellcheck)"

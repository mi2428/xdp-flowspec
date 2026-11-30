# Thin wrappers over this repository's own commands, so a contributor runs
# exactly what the gate runs (scripts/gate.sh) without retyping its flags.
CARGO ?= cargo
SHELLCHECK ?= shellcheck

# The crates the gate lints and tests; flowspec-ebpf is built for its own
# target by the gate and is not part of these host checks.
PKGS = -p flowspec-common -p flowspec-agent -p flowspec-ctl -p flowspec-gobgp -p flowspec-qa -p flowspec-metrics

# Prose files the gate holds to the one-sentence-per-line rule. Only files that
# exist are checked, so the rule extends to docs/*.md and SECURITY.md once
# they are present and never fails on their absence.
MD_FILES := $(wildcard README.md CHANGELOG.md docs/*.md SECURITY.md)

# The rule scripts/gate.sh enforces, kept identical so a local run and the gate
# agree: fences, headings, table rows, blockquotes and blank lines are exempt,
# every other line ends in a period and carries no mid-sentence period.
MD_PROSE_AWK = /^```/ { fence = !fence; next } fence { next } /^\#/ { next } /^\|/ { next } /^>/ { next } /^[[:space:]]*$$/ { next } $$0 !~ /[.。]$$/ { print FILENAME ":" FNR ": missing terminal period"; next } $$0 ~ /[.。][[:space:]]/ { print FILENAME ":" FNR ": mid-sentence period" }

.PHONY: build test lint lint-fast fmt-check clippy shellcheck prose gate qa clean

build:
	$(CARGO) build --release --workspace --exclude flowspec-ebpf

test:
	$(CARGO) nextest run --no-tests=pass $(PKGS)

fmt-check:
	$(CARGO) fmt --all --check

clippy:
	$(CARGO) clippy $(PKGS) --all-targets -- -D warnings

shellcheck:
	$(SHELLCHECK) qa/*.sh scripts/*.sh

prose:
	@files="$(MD_FILES)"; \
	if [ -z "$$files" ]; then echo "no markdown files to check"; exit 0; fi; \
	violations=$$(awk '$(MD_PROSE_AWK)' $$files); \
	if [ -n "$$violations" ]; then \
	echo "::error::markdown lines must end with a period:"; \
	echo "$$violations"; \
	exit 1; \
	fi

# Fast subset for a pre-commit hook: formatting plus the compiler's lints.
lint-fast: fmt-check clippy

lint: fmt-check clippy shellcheck prose

gate:
	bash scripts/gate.sh

qa:
	bash qa/vm.sh

clean:
	$(CARGO) clean

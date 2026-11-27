# Checks for the Terraform policy bundles. CI runs:
#   make fmt-check lint check test fixtures-check

OPA   ?= opa
REGAL ?= regal

# Every directory holding policy files is a bundle, i.e. one Terrakube policy set.
BUNDLES := $(sort $(patsubst %/,%,$(dir $(shell find bundles -name '*.rego' ! -name '*_test.rego'))))

.PHONY: all fmt fmt-check lint check test fixtures-check fixtures

all: fmt-check lint check test fixtures-check

fmt:
	$(OPA) fmt --write lib bundles

fmt-check:
	$(OPA) fmt --list --fail lib bundles

# Regal resolves the ignore globs in .regal/config.yaml from the repo root.
lint:
	cd .. && $(REGAL) lint terraform/lib terraform/bundles

# All bundles share `package terraform.analysis`, so each one is compiled and
# tested on its own together with lib/, which is how Terrakube loads it.
check:
	@set -e; for bundle in $(BUNDLES); do \
		echo "$(OPA) check --strict lib $$bundle"; \
		$(OPA) check --strict lib $$bundle; \
	done

test:
	$(OPA) test lib
	@set -e; for bundle in $(BUNDLES); do \
		echo "$(OPA) test lib $$bundle"; \
		$(OPA) test lib $$bundle --run 'terraform\.analysis_test'; \
	done

# Runs every fixture plan through every bundle the way Terrakube does.
fixtures-check:
	./scripts/check-fixtures.sh

# Regenerates fixtures/*/plan.json from fixtures/*/main.tf. Needs terraform.
fixtures:
	./scripts/generate-fixtures.sh

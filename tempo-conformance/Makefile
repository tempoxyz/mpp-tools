# Tempo SDK conformance: TypeScript (viem/ox), Rust (tempo-primitives),
# Go (tempo-go) and Python (pytempo) against a local Tempo dev node.
# The runner uses the MPP conformance runner's environment (../conformance/uv.lock).

TEMPO_IMAGE ?= ghcr.io/tempoxyz/tempo:1.17.0
ADAPTERS ?=
REPORT ?=
ARGS ?=
# A maintainer can retrigger a bot PR. Choose pins by author, not event actor.
ifeq ($(GITHUB_ACTIONS):$(GITHUB_WORKFLOW):$(GITHUB_EVENT_NAME),true:Tempo SDK Conformance:pull_request)
ifneq ($(shell jq -er '.pull_request.user.login | strings | select(length > 0) | ascii_downcase != "dependabot[bot]"' "$$GITHUB_EVENT_PATH"),true)
override SDK := pinned
endif
endif
SDK ?= $(or $(TEMPO_CONFORMANCE_SDK),latest)
PIN ?=
PYTHON ?= uv run --locked --project ../conformance python

RUN = TEMPO_IMAGE=$(TEMPO_IMAGE) $(PYTHON) scripts/run.py $(if $(ADAPTERS),--adapters $(ADAPTERS)) $(if $(REPORT),--report $(REPORT)) --sdk $(SDK) $(if $(PIN),--pin $(PIN)) $(ARGS)

.PHONY: all build test vectors validate test-scripts skips sdk-versions generate help

all: ## Build every adapter at its latest SDK release (SDK=pinned for the lockfiles), run all vectors, submit node scenarios to a fresh dev node per adapter
# Latest SDK differences are advisory. Keep pinned bumps and runner errors blocking.
ifeq ($(GITHUB_ACTIONS):$(GITHUB_WORKFLOW):$(SDK):$(REPORT),true:Tempo SDK Conformance:latest:report.json)
	@test ! -e report.json || { echo "Expected a fresh report path"; exit 1; }
	@$(RUN) --build || { \
		status=$$?; \
		test "$$status" = 1 && jq -e 'any(.adapters[].summary.failed, .node[].summary.fail; . > 0)' report.json >/dev/null || exit "$$status"; \
		echo "::warning::Tempo SDK conformance failed. See the uploaded report."; \
	}
else
	$(RUN) --build
endif

build: ## Build adapters only
	$(PYTHON) scripts/run.py --build-only --sdk $(SDK) $(if $(PIN),--pin $(PIN)) $(if $(ADAPTERS),--adapters $(ADAPTERS))

test: all

vectors: ## Run vectors without the node (fast)
	$(RUN) --no-node

validate: ## Validate vectors, operations.json and adapter manifests against schemas/
	$(PYTHON) scripts/run.py --validate-only

test-scripts: ## Unit tests for the runner's skip rules and SDK version readers
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'

skips: ## List every skipped scenario per adapter with its reason
	$(RUN) --no-node --list-skips

sdk-versions: ## Print the pinned SDK version of each adapter, as sdkVersions sees it
	$(PYTHON) scripts/sdk_version.py

generate: ## Regenerate vectors/*.json from the TypeScript reference (keeps each scenario's skips)
	rm -f adapters/typescript/.sdk-under-test && cd adapters/typescript && npm ci --silent && node generate.ts

help:
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-13s %s\n", $$1, $$2}'

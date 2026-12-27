# Conformance Testing Makefile
# Cross-SDK protocol compatibility testing for MPP implementations

# Stable make shortcuts only. The runner discovers SDKs from their manifests.
ADAPTERS := go java python ruby rust typescript
TEST_TARGETS := $(addprefix test-,$(ADAPTERS))
FLOW_TARGETS := $(addprefix flow-,$(ADAPTERS))

.PHONY: all update-locks update-java install install-runner install-java use-local-sdk test test-all test-sdk $(TEST_TARGETS) test-json sdk-deltas test-tempo-node flow flow-sdk $(FLOW_TARGETS) server-verify server-verify-sdk server-verify-go pair pair-sdk update-pair-snapshots update-flow-golden gap-report abnf-fuzz clean help

RUBY ?= ruby
BUNDLE ?= bundle
ADAPTER ?=
ABNF_FUZZ_ARGS ?=
SDK_PATH ?=
SPECS_PATH ?=
RUNNER_PYTHON ?= uv run --locked python

# Default target
all: install
	$(MAKE) test

#------------------------------------------------------------------------------
# SDK Updates
#------------------------------------------------------------------------------

update-locks:
	@echo "→ Updating package-manager locks..."
	npm install
	cd adapters/rust && cargo update -p mpp
	cd adapters/python && uv lock --upgrade-package pympp
	cd adapters/go && GOTOOLCHAIN=auto go get -u github.com/tempoxyz/mpp-go && GOTOOLCHAIN=auto go mod tidy
	cd adapters/ruby && $(BUNDLE) lock --update mpp-rb sorbet-runtime
	cd adapters/java && ./gradlew --no-daemon dependencies --write-locks

# SDK pins live in package manager manifests and lockfiles:
# - TypeScript: package.json/package-lock.json
# - Rust: adapters/rust/Cargo.toml/Cargo.lock
# - Python: adapters/python/pyproject.toml/uv.lock
# - Go: adapters/go/go.mod/go.sum
# - Ruby: adapters/ruby/Gemfile/Gemfile.lock
# - Java: adapters/java/build.gradle/gradle.lockfile

#------------------------------------------------------------------------------
# Installation
#------------------------------------------------------------------------------

install: install-ts install-rust install-python install-go install-ruby install-java install-scripts
	@echo "✓ All adapters installed"

install-runner: install-ts install-scripts
	@echo "✓ Conformance runner installed"

use-local-sdk:
	@test -n "$(ADAPTER)" || (echo "ADAPTER is required, e.g. ADAPTER=rust" >&2; exit 2)
	@test -n "$(SDK_PATH)" || (echo "SDK_PATH is required, e.g. SDK_PATH=../mpp-rs" >&2; exit 2)
	$(RUNNER_PYTHON) scripts/use_local_sdk.py --adapter "$(ADAPTER)" --sdk-path "$(SDK_PATH)"

install-scripts:
	@echo "→ Installing script dependencies..."
	uv sync --locked --python 3.12

# Bootstrap standalone adapter runs without replacing a prepared local SDK.
node_modules/mppx/package.json:
	$(MAKE) install-ts

install-ts:
	@echo "→ Installing TypeScript dependencies..."
	npm ci

install-rust:
	@echo "→ Building Rust adapter..."
	cd adapters/rust && cargo build --locked --release

install-python:
	@echo "→ Installing Python adapter dependencies..."
	cd adapters/python && uv sync --locked --python 3.12

install-go:
	@echo "→ Preparing Go adapter..."
	cd adapters/go && GOTOOLCHAIN=auto go mod download && GOTOOLCHAIN=auto go build -o adapter .

install-ruby:
	@echo "→ Installing Ruby adapter dependencies..."
	cd adapters/ruby && python3 run_adapter.py --build

install-java:
	@echo "→ Building Java adapter..."
	cd adapters/java && ./gradlew --no-daemon installDist

#------------------------------------------------------------------------------
# Testing
#------------------------------------------------------------------------------

# The pin builder captures test:flow:pair separately and calls the first job "test".
ifeq ($(GITHUB_WORKFLOW):$(GITHUB_JOB),Bump reference SDK pins:build)
test: test-all
else
test:
	$(RUNNER_PYTHON) scripts/run.py $${SDK:+--sdk "$$SDK"} $${SUITE:+--suite "$$SUITE"} $${CASE:+--case "$$CASE"} $${REPORT:+--report "$$REPORT"}
endif

test-sdk:
	@test -n "$(ADAPTER)" || (echo "ADAPTER is required, e.g. ADAPTER=rust" >&2; exit 2)
	@echo "→ Running $(ADAPTER) vector conformance tests..."
	$(RUNNER_PYTHON) scripts/vector_runner.py --adapter "$(ADAPTER)"

flow:
	@echo "→ Running flow conformance tests..."
	$(RUNNER_PYTHON) scripts/flow_runner.py

flow-sdk:
	@test -n "$(ADAPTER)" || (echo "ADAPTER is required, e.g. ADAPTER=rust" >&2; exit 2)
	@echo "→ Running $(ADAPTER) flow conformance tests..."
	$(RUNNER_PYTHON) scripts/flow_runner.py --adapter "$(ADAPTER)"

server-verify:
	@echo "→ Running server verification conformance tests..."
	$(RUNNER_PYTHON) scripts/server_verify_runner.py

server-verify-sdk:
	@test -n "$(ADAPTER)" || (echo "ADAPTER is required, e.g. ADAPTER=go" >&2; exit 2)
	@echo "→ Running $(ADAPTER) server verification conformance tests..."
	$(RUNNER_PYTHON) scripts/server_verify_runner.py --adapter "$(ADAPTER)"

pair:
	@echo "→ Running client-server pair conformance tests..."
	$(RUNNER_PYTHON) scripts/pair_runner.py

pair-sdk:
	@test -n "$(ADAPTER)" || (echo "ADAPTER is required, e.g. ADAPTER=python" >&2; exit 2)
	@echo "→ Running $(ADAPTER) client-server pair conformance tests..."
	$(RUNNER_PYTHON) scripts/pair_runner.py --adapter "$(ADAPTER)"

update-pair-snapshots:
	@echo "→ Updating pair snapshots from the TypeScript client and server..."
	$(RUNNER_PYTHON) scripts/pair_runner.py --update

server-verify-go:
	@echo "→ Running Go server verification conformance tests..."
	$(RUNNER_PYTHON) scripts/server_verify_runner.py --adapter go

$(FLOW_TARGETS): flow-%:
	$(RUNNER_PYTHON) scripts/flow_runner.py --adapter "$*"

update-flow-golden:
	@echo "→ Updating flow golden results..."
	$(RUNNER_PYTHON) scripts/flow_runner.py --update-golden

test-all:
	@echo "→ Running conformance tests for all adapters..."
	$(RUNNER_PYTHON) scripts/vector_runner.py

# Client transaction vectors (tempo.charge.credential_node) against a local
# Tempo dev node in docker; set TEMPO_RPC_URL to use a running fresh node.
test-tempo-node:
	@echo "→ Running Tempo node vectors..."
	$(RUNNER_PYTHON) scripts/vector_runner.py --tempo-node --vector tempo-charge-client $(if $(ADAPTER),--adapter "$(ADAPTER)")

$(TEST_TARGETS): test-%:
	$(RUNNER_PYTHON) scripts/vector_runner.py --adapter "$*"

sdk-deltas:
	@$(RUNNER_PYTHON) scripts/sdk_deltas.py --latest $(if $(ADAPTER),--adapter "$(ADAPTER)")

test-json:
	@echo "→ Running conformance tests (JSON output)..."
	$(RUNNER_PYTHON) scripts/vector_runner.py --output json

# The gap report reads mpp-specs at SPECS_REF, limited to the drafts this suite
# tracks. Override either, or pass SPECS_PATH. GAP_EXCLUDE lists rules that are
# not testable; GAP_FAIL_UNDER (such as core=64) fails the run below a floor.
SPECS_REF ?= main
GAP_DRAFTS ?= core,intent-charge,tempo-charge,stripe-charge
GAP_EXCLUDE ?= requirements-exclusions.json
GAP_FAIL_UNDER ?=

gap-report:
	@echo "→ Writing the requirement gap report..."
	$(RUNNER_PYTHON) scripts/gap_report.py $(if $(SPECS_PATH),--specs "$(SPECS_PATH)",--ref "$(SPECS_REF)") $(if $(GAP_DRAFTS),--drafts "$(GAP_DRAFTS)") $(if $(GAP_EXCLUDE),--exclude "$(GAP_EXCLUDE)") $(foreach floor,$(GAP_FAIL_UNDER),--fail-under "$(floor)")

.PHONY: charge-lifecycle
charge-lifecycle:
	$(RUNNER_PYTHON) scripts/charge_lifecycle.py $(LIFECYCLE_ARGS)

.PHONY: charge-race
charge-race:
	$(RUNNER_PYTHON) scripts/charge_race.py $(RACE_ARGS)

# Credentials created and transactions broadcast by each client's real Tempo
# charge, against a local Tempo dev node in docker (or TEMPO_RPC_URL).
.PHONY: charge-effects
charge-effects:
	$(RUNNER_PYTHON) scripts/charge_effects.py $(EFFECTS_ARGS)

.PHONY: session-lifecycle
session-lifecycle:
	$(RUNNER_PYTHON) scripts/session_lifecycle.py $(if $(ADAPTER),--adapters "$(ADAPTER)")

abnf-fuzz:
	@echo "→ Fuzzing adapters with cases generated from the specification's ABNF..."
	$(RUNNER_PYTHON) scripts/abnf_fuzz.py $(if $(SPECS_PATH),--specs "$(SPECS_PATH)") $(ABNF_FUZZ_ARGS)

#------------------------------------------------------------------------------
# Individual adapter CLI tests (for debugging)
#------------------------------------------------------------------------------

test-parse-www-auth:
	@echo "TypeScript:" && echo 'Payment id="test", realm="api", method="tempo", intent="charge", request="e30"' | npx tsx golden/adapter.ts parse-www-authenticate
	@echo "Rust:" && echo 'Payment id="test", realm="api", method="tempo", intent="charge", request="e30"' | ./adapters/rust/target/release/adapter parse-www-authenticate
	@echo "Python:" && echo 'Payment id="test", realm="api", method="tempo", intent="charge", request="e30"' | uv run --project adapters/python --python 3.12 adapters/python/adapter.py parse-www-authenticate
	@echo "Ruby:" && cd adapters/ruby && echo 'Payment id="test", realm="api", method="tempo", intent="charge", request="e30"' | python3 run_adapter.py parse-www-authenticate
	@echo "Java:" && cd adapters/java && printf '%s' '{"schema":1,"op":"challenge.parse","input":{"header":"Payment id=\"test\", realm=\"api\", method=\"tempo\", intent=\"charge\", request=\"e30\""}}' | ./build/install/mpp-java-adapter/bin/mpp-java-adapter

#------------------------------------------------------------------------------
# Maintenance
#------------------------------------------------------------------------------

clean:
	rm -rf .venv node_modules dist
	rm -f adapters/go/adapter
	rm -rf adapters/go/.gocache
	rm -rf adapters/rust/target
	rm -rf adapters/python/.venv adapters/python/__pycache__ adapters/python/*.egg-info
	rm -rf adapters/ruby/.bundle adapters/ruby/vendor
	rm -rf adapters/java/build adapters/java/.gradle

update-rust:
	cd adapters/rust && cargo update -p mpp

update-python:
	cd adapters/python && uv lock --upgrade-package pympp

update-java:
	cd adapters/java && ./gradlew --no-daemon dependencies --write-locks

#------------------------------------------------------------------------------
# Help
#------------------------------------------------------------------------------

help:
	@echo "MPP Conformance Testing"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  all              Install SDKs and run vectors, flows, verification and pairs"
	@echo "  update-locks     Update pinned SDK package locks"
	@echo "  update-java      Update the Java adapter Gradle lockfile"
	@echo "  install          Install all adapter dependencies"
	@echo "  install-runner   Install shared runner dependencies only"
	@echo "  use-local-sdk    Point one adapter at SDK_PATH, e.g. ADAPTER=rust SDK_PATH=../mpp-rs"
	@echo "  test             Run all suites [SDK=go] [SUITE=vectors|payments|flow|server|pairs|settlement] [CASE=name] [REPORT=file.json]"
	@echo "  sdk-deltas       Compare pins with latest stable SDKs and run vectors (Docker; ADAPTER optional)"
	@echo "  test-sdk         Run vector tests for ADAPTER"
	@echo "  test-tempo-node  Run client transaction vectors on a local Tempo node (docker; ADAPTER optional)"
	@echo "  flow             Run flow conformance tests"
	@echo "  flow-sdk         Run flow tests for ADAPTER"
	@echo "  server-verify    Run server verification conformance tests"
	@echo "  server-verify-sdk  Run server verification tests for ADAPTER"
	@echo "  pair             Run client-server pair conformance tests"
	@echo "  pair-sdk         Run pair tests for ADAPTER against itself and TypeScript"
	@echo "  update-pair-snapshots  Regenerate pair snapshots from the TypeScript pair"
	@echo "  update-flow-golden  Regenerate flow golden results"
	@echo "  gap-report       Report spec requirements vectors and flows cover (SPECS_PATH=../mpp-specs)"
	@echo "  charge-lifecycle  Check HTTP charge exchanges (LIFECYCLE_ARGS='--seed 0 --max-examples 25')"
	@echo "  charge-race      Present one Tempo charge credential to two servers sharing a store (docker; RACE_ARGS='--adapters python')"
	@echo "  charge-effects   Count credentials and broadcasts of real Tempo charges (docker; EFFECTS_ARGS='--adapters python')"
	@echo "  session-lifecycle  Open, pay, top up and close a Tempo session on a local node (ADAPTER=python)"
	@echo "  abnf-fuzz        Fuzz adapters with cases from the spec ABNF (SPECS_PATH=../mpp-specs, ABNF_FUZZ_ARGS='--seed 0 --cases 200')"
	@echo "  test-<adapter>   Run vectors for one adapter: $(ADAPTERS)"
	@echo "  flow-<adapter>   Run flows for one adapter: $(ADAPTERS)"
	@echo "  clean            Remove build artifacts and generated files"
	@echo "  help             Show this help message"
	@echo ""
	@echo "SDK Packages:"
	@echo "  TypeScript: mppx (npm)"
	@echo "  Rust:       mpp (Cargo)"
	@echo "  Python:     pympp (uv/PyPI)"
	@echo "  Go:         github.com/tempoxyz/mpp-go (Go module)"
	@echo "  Ruby:       mpp-rb (Bundler/RubyGems)"
	@echo "  Java:       com.github.stripe:mpp-java (Gradle/JitPack)"

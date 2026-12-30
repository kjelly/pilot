.PHONY: build test clean vet lint pilot-mcp-cross pilot-approve-cross mcp-remote-test help install install-callback-user install-callback-system uninstall-callback test-callback test-prereq pilot-cli-image pilot-cli-test-image

BIN := pilot
PKG := ./cmd/pilot
CALLBACK_SRC := ansible_callback/pilot_diagnose.py
PILOT_CLI_IMAGE ?= pilot-cli:latest
DETECTION_ENGINE_VERSION ?= 0.0.0-dev
AGENT_CONTROLLER_VERSION ?= 0.0.0-dev
PILOT_ACCESS_GATEWAY_VERSION ?= 0.0.0-dev
# OCI build provenance for `make pilot-cli-image`.  Callers can override these
# (for example a CI checkout that already has its revision as an environment
# variable), while local builds derive them from this worktree.
PILOT_GIT_SHA ?= $(shell git rev-parse --verify HEAD 2>/dev/null || echo unknown)
PILOT_GIT_DIRTY ?= $(shell if git diff --quiet --ignore-submodules HEAD -- 2>/dev/null; then echo false; else echo true; fi)

# `./...` stops at tmp/: tmp/go.mod makes the gitignored scratch directory (checkouts
# of other PRs, loose test programs) a separate module, so `make test`, `make vet` and
# `make lint` never compile it (AGENTS.md §5). Keep the literal `./...` in the Go targets:
# TestCompleteTestSuitesRunSequentially drives them with a stub `go` that checks the
# exact arguments.
# golangci-lint v1 cannot read this repository's v2 config and reports it as a config
# error; CI pins v2.12.1 (.github/workflows/ci.yml). Override the binary with GOLANGCI_LINT=.
GOLANGCI_LINT ?= golangci-lint

USER_CALLBACK_DIR := $(HOME)/.ansible/plugins/callback
SYSTEM_CALLBACK_DIR := /etc/ansible/plugins/callback

help:          	## Show this help
	@echo "Available targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-25s %s\n", $$1, $$2}'

build:         	## Compile the binary (with debug info, for local dev)
	go build -o $(BIN) $(PKG)

pilot-cli-image: ## Build the deployment/control-node Docker image
	docker build \
		--build-arg PILOT_GIT_SHA=$(PILOT_GIT_SHA) \
		--build-arg DETECTION_ENGINE_VERSION=$(DETECTION_ENGINE_VERSION) \
		--build-arg AGENT_CONTROLLER_VERSION=$(AGENT_CONTROLLER_VERSION) \
		--build-arg PILOT_ACCESS_GATEWAY_VERSION=$(PILOT_ACCESS_GATEWAY_VERSION) \
		--build-arg PILOT_GIT_DIRTY=$(PILOT_GIT_DIRTY) \
		-t $(PILOT_CLI_IMAGE) -f images/Dockerfile.pilot-cli .

pilot-cli-test-image: PILOT_CLI_IMAGE := pilot-cli:test
pilot-cli-test-image: pilot-cli-image ## Build a locally tagged test deployment/control-node image

release:       	## Compile stripped release binary
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) $(PKG)
	@echo "Built $(BIN) (stripped, no debug info)"

# -timeout 45m: same per-package budget as test-race below (see its comment).
test:          	## Run all Go tests with the same per-package budget as CI
	$(if $(filter 1,$(PILOT_COMPLETE_TEST_SUITES)),$(PILOT_COMPLETE_GO_ENV) )go test -count=1 -timeout 45m ./...

# pilot-mcp runs on the user's machine, which may be macOS: cmd/pilot does
# not build for darwin, so pilot-mcp must (spec 2026-10-30-pilot-mcp-remote-access §5.1).
pilot-mcp-cross: ## Build pilot-mcp for linux and darwin (amd64, arm64)
	@for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
		echo "pilot-mcp $$t"; \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/pilot-mcp || exit 1; \
	done

# pilot-approve runs on the approver's machine: Linux, macOS or Windows
# (kjelly/pilot#706). vet type-checks the tests for each platform as well.
pilot-approve-cross: ## Build pilot-approve for linux, darwin and windows (amd64, arm64)
	@for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		echo "pilot-approve $$t"; \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/pilot-approve || exit 1; \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go vet ./cmd/pilot-approve || exit 1; \
	done

# pilot-mcp against a real sshd on 127.0.0.1, whose docker is a stand-in
# that execs the real pilot mcp remote (spec 2026-10-30-pilot-mcp-remote-access
# §13.2). PILOT_REQUIRE_SSHD_TESTS=1 turns the no-sshd skip into a failure.
mcp-remote-test: ## Run the pilot-mcp integration tests against a local sshd
	PILOT_REQUIRE_SSHD_TESTS=1 go test -count=1 -timeout 10m -run 'TestIntegration' ./internal/mcpclient

vet:           	## Run go vet
	go vet ./...

lint:          	## Run golangci-lint (v2; CI pins v2.12.1)
	@v=$$($(GOLANGCI_LINT) version 2>&1 | head -n 1); \
	  echo "$$v" | grep -Eq 'version v?2\.' || { echo "make lint: golangci-lint v2 required (CI pins v2.12.1 in .github/workflows/ci.yml; go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.12.1); found: $$v" >&2; exit 1; }
	$(GOLANGCI_LINT) run ./...

# -timeout: go test's default is 10m per package. Under -race on GitHub
# runners, internal/spec takes 12-15m when it passes (738-895 s on
# 2026-10-15/16), and four runs on 2026-10-15 hit the old 15m limit at 900 s.
# cmd/pilot/cmd takes 7-8m. internal/spec has since outgrown 30m: it took
# about 1760 s (29.3 m) locally at 448cf330 and went past 30m on the CI
# runner, so main's last three pushes (runs 40802511042, 40802136845,
# 40793595116) all died with "panic: test timed out after 30m0s". 45m leaves
# about 1.5x over the 29.3 m local figure for the slowest package. CI runs this
# target; its job timeout-minutes must stay at least 10m above this
# (TestCIGoTestTimeoutFiresBeforeJobLimit).
GO_TEST_PACKAGES ?= ./...
# Full suites bypass orchestration and scrub only its private scope. Merely
# using env -u before recursive make cannot clear command-line MAKEOVERRIDES.
PILOT_COMPLETE_GO_ENV := env -u GO_TEST_RUN_REGEX -u GO_TEST_REPORT_DIR -u GO_TEST_JSON -u CI_SHARD_INDEX -u PILOT_COMPLETE_TEST_SUITES -u MAKEFLAGS -u MFLAGS
ifeq ($(PILOT_COMPLETE_TEST_SUITES),1)
GO_TEST_RACE_PREFIX = $(PILOT_COMPLETE_GO_ENV)
GO_TEST_RACE_JSON =
else
GO_TEST_RACE_PREFIX = $(if $(or $(GO_TEST_REPORT_DIR),$(filter-out undefined,$(origin GO_TEST_RUN_REGEX))),python3 scripts/ci-go-test-shards.py record -- )
GO_TEST_RACE_JSON = $(if $(filter 1,$(GO_TEST_JSON)), -json)
endif
test-race:     	## Run tests with the race detector (CI selects a package shard)
	$(GO_TEST_RACE_PREFIX) go test -race -count=1 -timeout 45m $(GO_TEST_PACKAGES)$(GO_TEST_RACE_JSON)

# Keep these as ordered recipe steps, not prerequisites: `make -j test-all`
# must not run two complete subprocess-heavy suites against the same machine.
# Stop after a failed normal suite; a successful validation requires both runs.
test-all:      	## Run complete normal and race suites sequentially
	$(MAKE) test PILOT_COMPLETE_TEST_SUITES=1
	$(MAKE) test-race GO_TEST_PACKAGES=./... PILOT_COMPLETE_TEST_SUITES=1

clean:         	## Remove build artifacts
	rm -f $(BIN)
	rm -rf dist/

install: build 	## Install binary to /usr/local/bin
	install -m 0755 $(BIN) /usr/local/bin/$(BIN)

install-callback-user: ## Install callback to ~/.ansible/plugins/callback/
	install -d $(USER_CALLBACK_DIR)
	install -m 0644 $(CALLBACK_SRC) $(USER_CALLBACK_DIR)/
	@echo "✓ Installed to $(USER_CALLBACK_DIR)/pilot_diagnose.py"
	@echo ""
	@echo "Enable in ansible.cfg:"
	@echo "  [defaults]"
	@echo "  callbacks_enabled = pilot"
	@echo ""
	@echo "Or set env var: ANSIBLE_CALLBACKS_ENABLED=pilot"

install-callback-system: ## Install callback plugin to /etc/ansible/plugins/callback/
	install -d $(SYSTEM_CALLBACK_DIR)
	install -m 0644 $(CALLBACK_SRC) $(SYSTEM_CALLBACK_DIR)/
	@echo "✓ Installed to $(SYSTEM_CALLBACK_DIR)/pilot_diagnose.py"

uninstall-callback: ## Remove installed callback plugin
	rm -f $(USER_CALLBACK_DIR)/pilot_diagnose.py
	rm -f $(SYSTEM_CALLBACK_DIR)/pilot_diagnose.py
	@echo "✓ Removed"

test-callback: ## Run Python callback unit tests
	cd ansible_callback && python3 -m unittest test_pilot_diagnose.py test_pilot_result.py -v

.PHONY: ci-workflow-test
ci-workflow-test: ## Verify CI impact selection, candidate reuse and shard evidence controls
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_ci_impact.py'
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_ci_validation_reuse.py'
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_ci_go_test_shards.py'

.PHONY: ci-go-runtime-test
ci-go-runtime-test: ## Verify Go CI evidence against small real race binaries
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_ci_go_test_shards_runtime.py'

# Re-measure scripts/ci-go-test-weights.json from the shard artifacts of the newest completed ci.yml push and nightly
# (schedule) runs of kjelly/pilot's main; a push that reused its pull request's validation has no shard artifacts and is
# skipped. A run counts when its spec and cmd shards all passed and the set is whole, whether the run ended
# success or failure (a cancelled, timed out or skipped run never counts): a run that went red only because
# enforce-freshness failed is exactly the run to refresh from, and a run with a failed or missing shard is skipped and
# said so. Artifacts expire after 7 days, so run this while they exist. Needs an authenticated gh. Run it whenever the
# Go test summary warns "Go shard weights are stale" or the "Enforce fresh Go shard weights (main only)" step fails; see
# TESTING.md 1.1 for the whole procedure.
GO_WEIGHTS_RUNS ?= 5
GO_WEIGHTS_MIN_RUNS ?= 3
.PHONY: ci-go-weights-refresh
ci-go-weights-refresh: ## Rewrite scripts/ci-go-test-weights.json from the last GO_WEIGHTS_RUNS (5) completed main push or nightly CI runs whose shard artifacts verify; fails when fewer than GO_WEIGHTS_MIN_RUNS (3) are usable
	python3 scripts/ci-go-test-shards.py refresh-weights --runs $(GO_WEIGHTS_RUNS) --min-runs $(GO_WEIGHTS_MIN_RUNS)

.PHONY: skill-test
skill-test:    ## Run the unit tests of every project-local agent skill (.agents/skills/*/tests; CI coverage: .agents/skills/_shared/local-validation.md); SKILL_SUITES="a b" on the command line runs only those suites
	@set -f; \
	if [ "$(origin SKILL_SUITES)" = "environment" ] || [ "$(origin SKILL_SUITES)" = "environment override" ]; then \
	  echo "skill-test: SKILL_SUITES is set in the environment; pass it on the command line: make skill-test SKILL_SUITES=\"a b\"" >&2; exit 2; \
	fi; \
	set -- $$SKILL_SUITES; set +f; \
	chosen=" "; \
	for name in "$$@"; do \
	  case "$$name" in ''|-*|*[!A-Za-z0-9_-]*) echo "skill-test: bad suite name '$$name'" >&2; exit 2;; esac; \
	  [ -d ".agents/skills/$$name/tests" ] || { echo "skill-test: no suite '$$name' (.agents/skills/$$name/tests)" >&2; exit 2; }; \
	  chosen="$$chosen$$name "; \
	done; \
	for skill in .agents/skills/*/; do \
	  [ -d "$$skill/tests" ] || continue; \
	  if [ $$# -gt 0 ]; then name=$${skill%/}; case "$$chosen" in *" $${name##*/} "*) ;; *) continue;; esac; fi; \
	  printf '── %s\n' "$$skill"; \
	  (cd "$$skill" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p 'test_*.py') || exit 1; \
	done

# The two suites below read the whole tracked tree through git, which no changed-path list can name (scripts/ci-impact.py
# needs_skill_tests cannot see a file mode or the go:embed lines of a Go file), so the `skills` job runs this target for
# every change, with no `if:`. scripts/tests/test_ci_impact.py pins the module list to what the derivation reports.
.PHONY: skill-tree-test
skill-tree-test: ## Run the whole-tree invariants of the issue-to-pr suite (every tracked symlink against .github/pr-evidence.json; no go:embed target declared non-execution); CI uses this when skipping skill-test
	cd .agents/skills/issue-to-pr && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_repo_symlinks tests.test_repo_manifest_declarations

.PHONY: skill-repo-lint
skill-repo-lint: ## Run the repo-wide Go lints that read .agents/.claude (CI fallback when Go shards are skipped)
	go test -count=1 -timeout 5m ./internal/spec -run '^(TestRegression_SSHControlPathTemplatesAreBounded|TestRegression_NoArchivedYAMLImport)$$'
	go test -count=1 -timeout 5m ./cmd/pilot/cmd -run '^(TestRawCommandLimitInDocsMatchesTheControlledTool|TestRawDocs)'
	go test -count=1 -timeout 5m ./internal/mcpremote/rawgrant -run '^TestDocs'

test-prereq: ## Check go / docker / ansible availability
	@command -v go >/dev/null              && echo "go OK"              || (echo "go MISSING"; exit 1)
	@command -v docker >/dev/null          && echo "docker OK"          || (echo "docker MISSING"; exit 1)
	@command -v ansible-playbook >/dev/null && echo "ansible OK"        || (echo "ansible MISSING"; exit 1)
	@docker ps >/dev/null 2>&1              && echo "docker daemon OK"   || (echo "docker daemon NOT REACHABLE"; exit 1)

playbook-lint: ## L1 syntax (blocking) + L2 lint (advisory) over ALL playbooks — no VM needed
	@fail=0; \
	for pb in playbooks/site.yml playbooks/preflight.yml playbooks/apply/*.yml playbooks/decommission/*.yml playbooks/verify/*.yml playbooks/check/*.yml; do \
	  [ -e "$$pb" ] || continue; \
	  printf '── syntax-check %s\n' "$$pb"; \
	  ansible-playbook --syntax-check "$$pb" || fail=1; \
	done; \
	if [ $$fail -ne 0 ]; then echo "✗ syntax check failed (blocking)"; exit 1; fi; \
	echo "✓ syntax clean"; \
	echo "── duplicate YAML key check (repo-wide — .yml AND .yaml, so roster/vars files count too)"; \
	python3 scripts/check-yaml-duplicate-keys.py || exit 1; \
	if command -v ansible-lint >/dev/null 2>&1; then \
	  echo "── ansible-lint playbooks/ (advisory — does not block)"; \
	  ansible-lint playbooks/ || echo "⚠ ansible-lint reported findings (advisory; run 'ansible-lint playbooks/' to review)"; \
	else \
	  echo "ansible-lint not installed — skipping L2 (pip install ansible-lint)"; \
	fi

thanos-retention-test: ## Run the Thanos Compactor with the playbook's retention defaults against synthetic blocks; fails if data younger than 90 days is deleted (needs docker, python3). See scripts/thanos-retention-behavior-test.sh.
	./scripts/thanos-retention-behavior-test.sh

alert-rules-test: ## Run the host-health/login-probe alert rules under the pinned promtool, the Alertmanager inhibit rules in the pinned Alertmanager and the login-probe/host-monitoring playbook-task tests and the Thanos CA-rotation restart tests (needs docker, ansible-playbook); pulls the images and fails instead of skipping.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -run '^(TestRegression_HostHealth|TestRegression_HostIOStall|TestRegression_HostMetricsMissing|TestRegression_HostMonitoringTextfile|TestRegression_Alertmanager|TestRegression_StaleInhibit|TestRegression_LoginProbe|TestRegression_PrometheusTaggedRuntime|TestRegression_Thanos(ObjstoreCARotationChangesObjstoreOnAHostWithBothRoles|CARotationRestartsTheContainerAfterASkippedRun))' ./internal/spec/
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -run '^(TestRegression_LoginProbeDecommissionRuntime|TestFreeIPAQuery_NoHostsIsNotAnObservation)$$' ./internal/decommission/providers/

identity-noop-test: ## Run the bulk-listing and membership reconciliation regressions with mandatory real Ansible.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 5m -run '^TestRegression_Identity(GroupListingSkipsExistingGroups|GroupMembershipSkipsCurrentMembers|GroupMembershipIgnoresCase|MixedCaseMemberSurvivesTwoRuns|RemovalsIgnoreCaseEverywhere|UserListingSkipsNoOpCalls|UserListingFailsClosed)$$' ./internal/spec/

identity-ssh-cache-test: ## Exercise durable SSH-key propagation, per-user delegation and partial retry with mandatory real Ansible.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 10m -run '^TestRegression_(IdentitySSHCache.*|StageGatesAlwaysRunInTaggedPlays|ApplyPlaysWithConfirmGateHaveCrossCheck|PreTaskGatesRunUnderApplyTags|NoUntaggedChecksInTaggedPlays|TaggedTasksReadOnlyWhatTheirTagsSet|AlwaysTaggedTasksHaveAllPrerequisitesAlways|TaggedIncludeTasksUseApply|RescueRunsWheneverItsBlockDoes|IpaCommandsHaveAKinitForTheirTags)$$' ./internal/spec/

identity-ssh-cache-live-test: ## Require an external private fixture config for real multi-host FreeIPA/SSSD/SSH acceptance.
	PILOT_REQUIRE_SSH_CACHE_LIVE=1 go test -count=1 -v -timeout 20m -run '^TestRegression_IdentitySSHCacheLiveSSH$$' ./internal/spec/

.PHONY: identity-ssh-cache-test identity-ssh-cache-live-test

identity-secret-test: ## Require real Ansible for password transport, failure, cleanup and rerun regressions (issue 118).
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 10m -run '^(TestRegression_(IdentitySecret.*|IdentityPassword.*|IdentityPasswdFailureFailsTheRun|FreeIPAKinitTasksPassPasswordUnchanged|StdinHarnessDetectsAShellSpelling|FreeIPAInstallerArgvPassesPasswordUnchanged|InstallerArgvHarnessDetectsExpansion|KadminCpwOutcomesAreJudgedFromItsOutput|AuditLogDummyWrite.*|AuditFileStatsSkipTheChecksum|HostauthzDemoPasswordDefaultsResolveOnce|NoSecretInCommandText|FreeIPANFSServerAdminPasswordDriftGate|FreeIPANFSServerAdminPasswordGateIsVisible)|TestIdentityDriftSharedNormalizationInAnsible)$$' ./internal/spec/
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 5m -run '^(TestYAML11NonStringMatchesAnsible|TestAnsibleTagsMatchTheClassifier|TestRosterRenderedFieldsMatchAnsible|TestRosterUnsafeScopeMatchesAnsible|TestImplicitVarNamesAreNeverUndefinedInAnsible|TestRosterUserPasswordValuesMatchAnsible|TestRosterUserPasswordValuesInIsolatedRuns)$$' ./internal/inventory/
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 10m -run '^TestRegression_IdentitySecretDriftProbe' ./internal/accessgrants/
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 8m -run '^(TestIdentitySecretDriftCommands|TestPrecheckRosterReferencesFactsMatchAnsible|TestRosterReferencesHonorUnsafeAboveTheValue|TestRosterPasswordReference|TestGolangRunVars)' ./cmd/pilot/cmd/
	python3 -I playbooks/check/files/test_identity_object_observer.py

# ROOT_TESTS are the internal/inventory tests that call requireRoot: what a
# roster write keeps when pilot runs as root (pilot-cli under `docker run`).
# They skip as a normal user; root-test compiles them as this user and runs
# them as root, where PILOT_REQUIRE_ROOT_TESTS=1 turns a skip into a
# failure. TestRootOnlyTestsRunInCI keeps this list complete.
ROOT_TESTS := TestLockRosterFileKeepsTheOwner|TestMigrationBackupKeepsTheRosterOwner|TestRootWritesA0400RosterThroughPrepareAndProbe|TestRosterLockFileSymlinkIsNotChowned|TestRosterSyncThroughASingleFileBindMount|TestRosterWritersRefuseALockedRoster|TestRosterWritersSharingAGroupDoNotLockEachOtherOut|TestSyncRosterAdminPasswordKeepsTheOwnerAsRoot

root-test: ## Run the root-only roster ownership tests as root (needs passwordless sudo; CI job "Root-only ownership tests")
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	go test -c -o "$$tmp/inventory.test" ./internal/inventory/ && \
	cd internal/inventory && \
	sudo -n env PILOT_REQUIRE_ROOT_TESTS=1 "$$tmp/inventory.test" -test.run '^($(ROOT_TESTS))$$' -test.count=1 -test.timeout 5m -test.v

freeipa-server-pool-test: ## Include tasks/freeipa-server-pool.yml twice on one host, as site.yml does for a dns + freeipa-client host (issue 157), with mandatory real Ansible.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 5m -run '^TestRegression_FreeIPAServerPool' ./internal/spec/

.PHONY: freeipa-server-pool-test

container-host-alias-test: ## Run the Prometheus sidecar, pilot-prometheus, Thanos Store/Compactor and Promtail containers against real Docker (issue 506: an alias pinned only in the host /etc/hosts is invisible to a container on a user-defined bridge) with a resolver-independent alias, plus the alias-mode and IP-literal gates in real Ansible, with mandatory Docker and Ansible.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 20m -run '^(TestRegression_ContainerHostAlias|TestRegression_AliasModeFollowsTheEndpointHost$$|TestRegression_S3AliasModeIsOneDefinition$$|TestRegression_S3DestinationGateFollowsTheAliasMode$$|TestRegression_ContainerAlias)' ./internal/spec/

.PHONY: container-host-alias-test

site-day2-roles-test: ## Run the real freeipa-server-replica pre_tasks (G-ip, G-pool and G-resolve gates and its serial: 1, issue 362) and its rsyslog-follows-the-hostname probe and restart (round-32 F3, issue 343), and ask real ansible-playbook which tasks the site.yml tags of the imported day-2 roles (the replica, the dns-client, agent-controller) select and which hosts agent-controller's play runs on, with mandatory real Ansible.
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 10m -run '^TestRegression_SiteDay2Roles' ./internal/spec/
	PILOT_REQUIRE_CONTAINER_TESTS=1 go test -count=1 -v -timeout 10m -run '^(TestSiteYMLDay2RolesTagsSelectTheirTasksInAnsible|TestSiteYMLAgentControllerTagsSelectItsTasksInAnsible|TestSiteYMLAgentControllerPartialLimit)$$' ./cmd/pilot/cmd/

.PHONY: site-day2-roles-test

install-hooks: ## Enable the git pre-commit hook (runs playbook-lint before each commit)
	git config core.hooksPath .githooks
	@echo "✓ git hooksPath set to .githooks — playbook-lint now runs on commit"
	@echo "  bypass a single commit with: git commit --no-verify"

poc-checkmode-test: ## Full ephemeral fresh-host topology test of minimal-poc (L1 syntax, L3 check-mode dry-run, L4 apply, L5 verify, L6 idempotency). Requires VAULT=<path>; pass ROSTER=<path> too if PLAYBOOK touches freeipa-nfs-server. See AGENTS.md §1.4 and §4.0.
	@test -n "$(VAULT)" || (echo "ERROR: VAULT=<path-to-vault-file> is required. e.g. make poc-checkmode-test VAULT=~/.vault/minimal-poc-sandbox.yaml" && exit 2)
	TOPOLOGY="$(TOPOLOGY)" PLAYBOOK="$(PLAYBOOK)" STAGE="$(STAGE)" VAULT="$(VAULT)" ROSTER="$(ROSTER)" ./scripts/topology-checkmode-test.sh

recording-topology-test: ## Ephemeral fresh-host topology test of per-host SSH session recording (FreeIPA, gateway, store, Directory, two targets). Requires VAULT=<path>; KEEP_ON_FAILURE=1 keeps a failed run's VMs. See scripts/per-host-recording-topology-test.sh.
	@test -n "$(VAULT)" || (echo "ERROR: VAULT=<path-to-vault-file> is required. e.g. make recording-topology-test VAULT=~/.vault/per-host-recording-sandbox.yaml" && exit 2)
	VAULT="$(VAULT)" KEEP_ON_FAILURE="$(KEEP_ON_FAILURE)" ./scripts/per-host-recording-topology-test.sh

.PHONY: help build test test-all vet test-race release clean install install-callback-user install-callback-system uninstall-callback test-callback test-prereq playbook-lint install-hooks poc-checkmode-test recording-topology-test thanos-retention-test alert-rules-test identity-noop-test identity-secret-test root-test

# ---------------------------------------------------------------------------
# Ansible playbook 開發迭代（見 docs/ansible-playbook-development.md）
#
# 用法：
#   make pb-init SPEC=docs/verification/bastion.md
#   make pb-iter  SPEC=docs/verification/bastion.md
#   make pb-verify SPEC=docs/verification/bastion.md
#   make pb-idempotent SPEC=docs/verification/bastion.md [RUNS=5]
#   make pb-baseline SPEC=docs/verification/bastion.md
#   make pb-report SPEC=docs/verification/bastion.md
#   make pb-lint SPEC=docs/verification/bastion.md
#   make pb-clean SPEC=docs/verification/bastion.md
#
# 變數：
#   SPEC     — spec 檔案路徑（必填）
#   PLAYBOOK — 覆寫預設 playbook 路徑（預設 playbooks/<host>.yml）
#   INVENTORY— inventory 路徑（預設 inventory/hosts）
#   RUNS     — idempotent 連跑次數（預設 3）
#   VERIF_ROOT — 報告目錄（預設 .verification）
# ---------------------------------------------------------------------------

PB_SPEC ?= $(SPEC)
PB_PLAYBOOK ?= $(PLAYBOOK)
PB_INVENTORY ?= $(INVENTORY)
PB_RUNS ?= $(RUNS)
PB_VERIF_ROOT ?= $(VERIF_ROOT)

PB_ENV = PB_SPEC='$(PB_SPEC)' PB_PLAYBOOK='$(PB_PLAYBOOK)' \
         PB_INVENTORY='$(PB_INVENTORY)' PB_RUNS='$(PB_RUNS)' PB_VERIF_ROOT='$(PB_VERIF_ROOT)'

pb-check-spec: ## Verify SPEC variable is set and file exists (internal helper)
	@test -n "$(PB_SPEC)" || (echo "ERROR: SPEC=<path> is required. e.g. make pb-iter SPEC=docs/verification/bastion.md" && exit 2)
	@test -f "$(PB_SPEC)" || (echo "ERROR: spec file not found: $(PB_SPEC)" && echo "  Tip: cp docs/verification-spec-template.md $(PB_SPEC)" && exit 2)

pb-init: ## Copy verification spec template to SPEC path
	@test -n "$(PB_SPEC)" || (echo "ERROR: SPEC=<path> required" && exit 2)
	@mkdir -p $$(dirname $(PB_SPEC))
	@cp docs/verification-spec-template.md $(PB_SPEC)
	@echo "✓ Copied template -> $(PB_SPEC)"
	@echo "  1. Edit $(PB_SPEC) — fill in the checklist"
	@echo "  2. make pb-lint   SPEC=$(PB_SPEC)"
	@echo "  3. make pb-iter   SPEC=$(PB_SPEC)"

pb-iter: pb-check-spec ## Run full L1..L7 iteration cycle (syntax, lint, dry-run, apply, verify, idempotent, diff)
	$(PB_ENV) ./scripts/pb-iter.sh iter

pb-verify: pb-check-spec ## Run only L5 verify against current state
	$(PB_ENV) ./scripts/pb-iter.sh verify

pb-idempotent: pb-check-spec ## Run playbook N times (RUNS, default 3); expect changed=0 after first
	$(PB_ENV) ./scripts/pb-iter.sh idempotent

pb-baseline: pb-check-spec ## Diff latest report vs previous report
	$(PB_ENV) ./scripts/pb-iter.sh baseline

pb-report: pb-check-spec ## List recent baseline reports for this spec
	$(PB_ENV) ./scripts/pb-iter.sh report

pb-lint: pb-check-spec ## L1 syntax + L2 lint only
	$(PB_ENV) ./scripts/pb-iter.sh lint

pb-clean: pb-check-spec ## Remove baseline reports for this spec (interactive confirm)
	$(PB_ENV) ./scripts/pb-iter.sh clean

.PHONY: pb-check-spec pb-init pb-iter pb-verify pb-idempotent pb-baseline pb-report pb-lint pb-clean release

package spec

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// TestRegression_FreeipaClientSpec locks the structural contract of
// docs/verification/freeipa-client.md: 20 rows C1..C20, lint-clean, and a
// generated verify playbook that covers every row.
//
// Note on inventory alignment: like freeipa-server.md, this spec's §1 Targets
// table declares group `freeipa-client`, but the vm-target reference
// environment puts the single host in group `all` (run/verify with
// `-e target_group=all`). We therefore do NOT compare the §1 group with an
// inventory here (AGENTS.md §3 exception) — the alignment responsibility lives in the `-e target_group=` override
// documented in the spec, not in a fixed group name.
func TestRegression_FreeipaClientSpec(t *testing.T) {
	const specPath = "../../docs/verification/freeipa-client.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}

	// 1. Row count is locked at 20.
	if len(s.Rows) != 20 {
		t.Fatalf("rows=%d want=20 (spec must cover C1..C20 inclusive)", len(s.Rows))
	}

	// 2. IDs are C1..C20 with no gaps and no duplicates.
	wantIDs := []string{"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12",
		"C13", "C14", "C15", "C16", "C17", "C18", "C19", "C20"}
	gotIDs := make([]string, 0, len(s.Rows))
	seen := map[string]bool{}
	for _, r := range s.Rows {
		if seen[r.ID] {
			t.Errorf("duplicate row ID %q", r.ID)
		}
		seen[r.ID] = true
		gotIDs = append(gotIDs, r.ID)
	}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("row IDs = %v, want %v", gotIDs, wantIDs)
	}

	// 3. No vague expected values, no empty fields.
	fs := Lint(s)
	if HasErrors(fs) {
		t.Errorf("Lint produced errors:\n%s", fsToString(fs))
	}
	for _, r := range s.Rows {
		if strings.TrimSpace(r.Expected) == "" {
			t.Errorf("row %s has empty Expected", r.ID)
		}
		if strings.TrimSpace(r.Command) == "" {
			t.Errorf("row %s has empty Command", r.ID)
		}
	}

	// 4. Generated playbook must be runnable YAML AND cover every row.
	pb, err := Generate(s, GenerateOptions{IncludeRaw: true})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	out := pb.RenderYAML()
	var plays []map[string]any
	if err := yaml.Unmarshal([]byte(out), &plays); err != nil {
		t.Fatalf("generated playbook does not parse as YAML: %v\n--- output ---\n%s", err, out)
	}
	if len(plays) != 1 {
		t.Fatalf("generated playbook plays=%d, want 1", len(plays))
	}
	covered := map[string]bool{}
	for _, tk := range pb.Tasks {
		for _, id := range tk.SourceIDs {
			covered[id] = true
		}
	}
	for _, id := range wantIDs {
		if !covered[id] {
			t.Errorf("spec row %s is not covered by any generated task", id)
		}
	}
}

// TestRegression_FreeipaClientSpec_AAACoverage — the spec's reason for
// existing is that FreeIPA supplies this Ubuntu client with Authentication,
// Authorization AND Audit. Lock one concrete, non-substitutable check per leg
// so a future edit can't quietly drop a whole AAA dimension.
func TestRegression_FreeipaClientSpec_AAACoverage(t *testing.T) {
	const specPath = "../../docs/verification/freeipa-client.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}
	cmd := map[string]string{}
	for _, r := range s.Rows {
		cmd[r.ID] = r.Command
	}

	// Authentication: C5 must resolve an IPA identity via SSSD (the id lookup).
	if !strings.HasPrefix(cmd["C5"], "id ") {
		t.Errorf("C5 (authentication) must be an `id <ipa-user>` lookup, got %q", cmd["C5"])
	}
	// Authentication: C4 must inspect the host Kerberos keytab.
	if !strings.Contains(cmd["C4"], "krb5.keytab") {
		t.Errorf("C4 (authentication) must check /etc/krb5.keytab, got %q", cmd["C4"])
	}
	// Authorization: C6 must assert SSSD delegates access control to IPA (HBAC).
	if !strings.Contains(cmd["C6"], "access_provider") || !strings.Contains(cmd["C6"], "ipa") {
		t.Errorf("C6 (authorization/HBAC) must assert access_provider=ipa, got %q", cmd["C6"])
	}
	// Authorization: C8 must query centrally-defined sudo as root without
	// invoking runuser/PAM, because canonical HBAC may intentionally deny the
	// fixture account's login while its sudo policy remains valid.
	if !strings.Contains(cmd["C8"], "sudo -l -U pilotuser") {
		t.Errorf("C8 (authorization/sudo) must use `sudo -l -U <user>`, got %q", cmd["C8"])
	}
	if strings.Contains(cmd["C8"], "runuser") {
		t.Errorf("C8 must not invoke runuser/PAM when isolating central sudo policy, got %q", cmd["C8"])
	}
	// Audit: C9 must check the audit daemon.
	if !strings.Contains(cmd["C9"], "auditd") {
		t.Errorf("C9 (audit) must check auditd, got %q", cmd["C9"])
	}
	// Audit: C10 must inspect kernel auditing state.
	if !strings.Contains(cmd["C10"], "auditctl") {
		t.Errorf("C10 (audit) must use auditctl, got %q", cmd["C10"])
	}
}

// TestRegression_FreeipaClientSpec_PasswordExpiryRowsFollowTheHost locks
// C13-C18 (v1.14), the SSSD ipa_access_order policy for an expired password at
// an SSH key login. Each property below was captured on a real Ubuntu 24.04
// client (SSSD 2.9.4) on 2026-11-05; see the spec's §2 notes and §3 v1.14.
//
//   - The policy is opt-in and contracts select every row for every
//     freeipa-client host, so C13/C14/C15/C17 read the host's own
//     ipa_access_order and C15/C17 keep a "pam_acct_mgmt: Success" branch:
//     a host that never enabled the policy must still pass.
//   - C14 reads SSSD's loaded configuration (confdb), not only the file: a
//     sssd.conf edit without an SSSD restart left confdb unchanged.
//   - sssctl user-checks prints its result on stderr and exits 0 even when
//     access is denied, so C15-C17 fold stderr in and test grep's rc.
//   - C13 accepts only the forms Pilot writes (warn/renew, or expire alone):
//     a hand-written pwd_expire_policy_reject failed it live, on purpose.
//   - C18 reads the effective sshd configuration (sshd -T).
func TestRegression_FreeipaClientSpec_PasswordExpiryRowsFollowTheHost(t *testing.T) {
	const specPath = "../../docs/verification/freeipa-client.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}
	cmd := map[string]string{}
	exp := map[string]string{}
	for _, r := range s.Rows {
		cmd[r.ID] = r.Command
		exp[r.ID] = r.Expected
	}
	for _, id := range []string{"C13", "C14", "C15", "C16", "C17", "C18", "C19", "C20"} {
		if strings.TrimSpace(exp[id]) != "0" {
			t.Errorf("%s Expected = %q, want 0 (rc of the row's own check)", id, exp[id])
		}
	}
	for _, id := range []string{"C13", "C14", "C15", "C17"} {
		if !strings.Contains(cmd[id], "ipa_access_order") {
			t.Errorf("%s must read the host's ipa_access_order (the policy is opt-in), got %q", id, cmd[id])
		}
	}
	// C19 is judged by the host's policy (renew <=> always), C20 reads the PAM
	// section of the running SSSD (confdb), both about pam_initgroups_scheme.
	for _, id := range []string{"C19", "C20"} {
		if !strings.Contains(cmd[id], "pam_initgroups_scheme") {
			t.Errorf("%s must read pam_initgroups_scheme, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C19"], "ipa_access_order") || !strings.Contains(cmd["C19"], "*pwd_expire_policy_renew*") || !strings.Contains(cmd["C19"], "always") {
		t.Errorf("C19 must expect `always` exactly under renew, got %q", cmd["C19"])
	}
	if !strings.Contains(cmd["C20"], "cn=pam,cn=config") || !strings.Contains(cmd["C20"], "/var/lib/sss/db/config.ldb") {
		t.Errorf("C20 must compare against the PAM section of SSSD's loaded config (confdb), got %q", cmd["C20"])
	}
	if !strings.Contains(cmd["C14"], "/var/lib/sss/db/config.ldb") {
		t.Errorf("C14 must compare against SSSD's loaded config (confdb), got %q", cmd["C14"])
	}
	users := map[string]string{"C15": "pilot-pwexpired", "C16": "pilot-pwvalid", "C17": "pilot-nopw"}
	for id, user := range users {
		c := cmd[id]
		if !strings.Contains(c, "sssctl user-checks -a acct -s sshd "+user) {
			t.Errorf("%s must run the sshd PAM account stack for %s, got %q", id, user, c)
		}
		if !strings.Contains(c, "2>&1 | grep -qF") {
			t.Errorf("%s must fold stderr in (sssctl prints its result there and exits 0), got %q", id, c)
		}
	}
	for _, id := range []string{"C15", "C17"} {
		if !strings.Contains(cmd[id], `"pam_acct_mgmt: Success"`) {
			t.Errorf("%s must accept pam_acct_mgmt: Success when the policy is not enabled, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C15"], "*pwd_expire_policy_renew*") || !strings.Contains(cmd["C15"], "new one required") {
		t.Errorf("C15 must expect a new-password demand under renew, got %q", cmd["C15"])
	}
	if !strings.Contains(cmd["C17"], "*pwd_expire_policy_*") || !strings.Contains(cmd["C17"], "pam_acct_mgmt: System error") {
		t.Errorf("C17 must expect the no-password denial under any pwd_expire_policy, got %q", cmd["C17"])
	}
	if !strings.Contains(cmd["C13"], "pwd_expire_policy_(warn|renew)") || strings.Contains(cmd["C13"], "reject") {
		t.Errorf("C13 must accept exactly the forms Pilot writes (warn|renew), got %q", cmd["C13"])
	}
	if !strings.Contains(cmd["C18"], "sshd -T") || !strings.Contains(cmd["C18"], "usepam yes") {
		t.Errorf("C18 must read the effective sshd config, got %q", cmd["C18"])
	}
}

// TestRegression_FreeipaClientSpec_EnrollBeforeAAA — you cannot verify AAA
// before the host is enrolled and SSSD is up. C1 (enrolled) and C2 (sssd
// active) must precede every authn/authz/audit row.
func TestRegression_FreeipaClientSpec_EnrollBeforeAAA(t *testing.T) {
	const specPath = "../../docs/verification/freeipa-client.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}
	lineOf := map[string]int{}
	for _, r := range s.Rows {
		lineOf[r.ID] = r.Line
	}
	for _, base := range []string{"C1", "C2"} {
		if _, ok := lineOf[base]; !ok {
			t.Fatalf("%s row missing", base)
		}
	}
	for _, aaa := range []string{"C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11"} {
		if lineOf["C1"] >= lineOf[aaa] {
			t.Errorf("ordering: C1 (enrolled) at line %d must precede %s at line %d",
				lineOf["C1"], aaa, lineOf[aaa])
		}
		if lineOf["C2"] >= lineOf[aaa] {
			t.Errorf("ordering: C2 (sssd active) at line %d must precede %s at line %d",
				lineOf["C2"], aaa, lineOf[aaa])
		}
	}
}

// TestRegression_FreeipaClientSpec_C11QueriesAuthoritativeDNS locks spec.md
// §17: C11 must directly query authoritative FreeIPA DNS, never fall back to
// getent/ping (which would false-positive off /etc/hosts pins C1/C3 already
// write).
func TestRegression_FreeipaClientSpec_C11QueriesAuthoritativeDNS(t *testing.T) {
	const specPath = "../../docs/verification/freeipa-client.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}
	var c11 string
	for _, r := range s.Rows {
		if r.ID == "C11" {
			c11 = r.Command
		}
	}
	if c11 == "" {
		t.Fatal("C11 row missing")
	}
	if !strings.HasPrefix(strings.TrimSpace(c11), "dig ") {
		t.Errorf("C11 must query DNS directly via `dig`, got %q", c11)
	}
	if !strings.Contains(c11, "@") {
		t.Errorf("C11 must target an explicit DNS server (@server), got %q", c11)
	}
	for _, forbidden := range []string{"getent", "ping "} {
		if strings.Contains(c11, forbidden) {
			t.Errorf("C11 must not use %q — that reads /etc/hosts, not authoritative DNS (spec.md §17), got %q", forbidden, c11)
		}
	}
}

// TestRegression_FreeipaClientApplyPlaybook_FreshFactsNotCached locks a real
// bug found live during the Day-2 spec §19 L2 run: this repo's ansible.cfg
// enables fact_caching (1h TTL). With the implicit `gather_facts: true`
// default, a rerun against a host that had just been migrated to a new IP
// within that TTL window silently reused the STALE pre-migration
// ansible_default_ipv4.address from cache — making "desired" equal the OLD
// address again and reporting a false NOOP instead of detecting the real
// IP change. The playbook must instead disable the implicit gather and run
// an explicit `ansible.builtin.setup` task, which always executes for real
// (unlike gather_facts's cache-aware skip).
func TestRegression_FreeipaClientApplyPlaybook_FreshFactsNotCached(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	// Match only an actual YAML `gather_facts: true` key, not the
	// explanatory comment above it that mentions the string in backticks.
	if regexp.MustCompile(`(?m)^\s*gather_facts:\s*true\s*$`).MatchString(playbook) {
		t.Error("playbook must not use gather_facts: true — this repo's fact_caching can silently reuse a stale pre-migration ansible_default_ipv4.address and mask a real Day-2 IP change as a false NOOP")
	}
	if !strings.Contains(playbook, "gather_facts: false") {
		t.Fatal("expected gather_facts: false (paired with an explicit setup task below)")
	}
	setupIdx := strings.Index(playbook, "ansible.builtin.setup:")
	preTasksIdx := strings.Index(playbook, "pre_tasks:")
	if setupIdx < 0 || preTasksIdx < 0 || setupIdx < preTasksIdx {
		t.Error("expected an explicit `ansible.builtin.setup` task in pre_tasks to gather fresh facts unconditionally")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_HostDNSSafety locks the
// non-negotiable safety rules from spec.md §27/§28 for the host DNS
// registration feature: no --all-ip-addresses, no default dynamic DNS
// updates, and the shared DNS task file is wired in before AND after
// ipa-client-install (plan preflight before mutation, apply+verify after).
func TestRegression_FreeipaClientApplyPlaybook_HostDNSSafety(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	if strings.Contains(playbook, "--all-ip-addresses") {
		t.Error("playbook must never use --all-ip-addresses (spec.md §4.5)")
	}
	if strings.Contains(playbook, "--enable-dns-updates") {
		t.Error("playbook must not default to --enable-dns-updates (spec.md §2.2)")
	}

	planIdx := strings.Index(playbook, "freeipa_client_dns_phase: plan")
	// The enrollment task itself: an sshd -t gate in pre_tasks also names
	// ipa-client-install in its message.
	installIdx := strings.Index(playbook, `- name: "FreeIPA client — run ipa-client-install`)
	applyIdx := strings.Index(playbook, "freeipa_client_dns_phase: apply")
	if planIdx < 0 || installIdx < 0 || applyIdx < 0 {
		t.Fatalf("playbook must include tasks/freeipa-client-host-dns.yml in both plan and apply phases, around ipa-client-install")
	}
	if planIdx >= installIdx || installIdx >= applyIdx {
		t.Errorf("DNS preflight (plan) must run before ipa-client-install, and backfill+verify (apply) must run after it: planIdx=%d installIdx=%d applyIdx=%d", planIdx, installIdx, applyIdx)
	}

	// The plan phase must be reachable from pre_tasks (before ANY mutation,
	// including the /etc/hosts pin) — spec.md §16's "DNS preflight" step.
	preTasksIdx := strings.Index(playbook, "pre_tasks:")
	hostsPinIdx := strings.Index(playbook, "pin this host")
	if preTasksIdx < 0 || hostsPinIdx < 0 || (preTasksIdx >= planIdx || planIdx >= hostsPinIdx) {
		t.Errorf("DNS plan-phase include must sit inside pre_tasks, before the /etc/hosts self-pin task")
	}
}

// TestRegression_FreeipaClientHostDNSTask_NoLog locks spec.md §12: the
// dedicated-ccache kinit task in the DNS backfill path must be no_log, same
// convention as the main enrollment task and freeipa-dns-apply.yml.
func TestRegression_FreeipaClientHostDNSTask_NoLog(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	kinitIdx := strings.Index(task, "kinit admin into the dedicated ccache")
	if kinitIdx < 0 {
		t.Fatal("expected a kinit task for the DNS backfill ccache")
	}
	// Look for no_log: true within a reasonable window after the task name.
	window := task[kinitIdx:]
	if end := strings.Index(window, "\n\n"); end > 0 {
		window = window[:end]
	}
	if !strings.Contains(window, "no_log: true") {
		t.Error("DNS backfill kinit task must be no_log: true — it pipes ipa_enroll_password")
	}

	for _, forbidden := range []string{"--all-ip-addresses", "--enable-dns-updates"} {
		if strings.Contains(task, forbidden) {
			t.Errorf("shared DNS task file must not contain %q", forbidden)
		}
	}
}

// TestRegression_FreeipaClientHostDNSTask_FailClosedAuthoritativeQueries
// prevents DNS transport diagnostics from being mistaken for either a CNAME
// or an existing A/AAAA address.  `dig +short` can emit a UDP timeout message
// on stdout even with rc=0, so the preflight must require a parsed DNS header
// before it decides whether registration is safe.
func TestRegression_FreeipaClientHostDNSTask_FailClosedAuthoritativeQueries(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	if strings.Contains(task, "+short") {
		t.Error("authoritative DNS preflight must not use dig +short: diagnostics can be misclassified as records")
	}
	for _, required := range []string{
		"Gate: authoritative DNS queries must return a usable response",
		"+noall", "+comments", "+answer",
		"(?m)^;; Got answer:$",
		"status:[ ]+(NOERROR|NXDOMAIN),",
		"ipa_client_dns_current_cname_records",
		"select('match', '^\\S+\\s+\\d+\\s+IN\\s+CNAME",
		"select('match', '^\\S+\\s+\\d+\\s+IN\\s+A",
		"select('match', '^\\S+\\s+\\d+\\s+IN\\s+AAAA",
	} {
		if !strings.Contains(task, required) {
			t.Errorf("DNS preflight must contain %q", required)
		}
	}
}

// TestRegression_FreeipaClientHostDNSTask_FailClosedGateSkipsCheckMode locks
// the 2026-08-31 fix: a genuinely fresh FreeIPA host has no DNS service to
// answer this preflight query at all during a `--check` preview, because
// ipa-server-install (a real mutation) is correctly skipped there. The
// fail-closed assert must therefore only apply to a real (non-check) run —
// otherwise every `--check --diff` preview of a fresh clean-room topology
// hard-fails before any host has actually been provisioned.
func TestRegression_FreeipaClientHostDNSTask_FailClosedGateSkipsCheckMode(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	gateIdx := strings.Index(task, "Gate: authoritative DNS queries must return a usable response")
	if gateIdx < 0 {
		t.Fatal("expected the plan-phase authoritative DNS response gate")
	}
	window := task[gateIdx:]
	if end := strings.Index(window, "\n\n"); end > 0 {
		window = window[:end]
	}
	if !strings.Contains(window, "not ansible_check_mode") {
		t.Error("plan-phase fail-closed gate must be skipped in check mode (a fresh host's DNS server isn't running yet during --check)")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_HasCloudInitEtcHostsGuard locks
// the 2026-08-18 fix for cloud-init-freeipa-incident-report.md:
// yk-pro6k-dev-01/02/03 all lost their FreeIPA server /etc/hosts pin on
// reboot because cloud-init's manage_etc_hosts regenerated /etc/hosts from
// its own template. freeipa-client-apply.yml must include the shared
// cloud-init-etc-hosts-guard.yml task BEFORE its own /etc/hosts pin, so the
// pin survives every future reboot instead of only the next apply.
func TestRegression_FreeipaClientApplyPlaybook_HasCloudInitEtcHostsGuard(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	guardIdx := strings.Index(playbook, "tasks/cloud-init-etc-hosts-guard.yml")
	if guardIdx < 0 {
		t.Fatalf("playbook must include tasks/cloud-init-etc-hosts-guard.yml")
	}
	// docs/tmp/now/freeipa-client-ha-spec.md §6 Phase 3: the single-line
	// lineinfile pin was replaced by a pool-aware blockinfile block (see
	// TestRegression_FreeipaClientApplyPlaybook_PoolAwareHostsBlock below)
	// — the guard-before-pin ordering invariant still applies to that task.
	pinIdx := strings.Index(playbook, "PILOT FREEIPA SERVER POOL")
	if pinIdx < 0 {
		t.Fatalf("playbook must still pin the FreeIPA server pool in /etc/hosts")
	}
	if guardIdx > pinIdx {
		t.Errorf("cloud-init-etc-hosts-guard.yml must be included BEFORE the /etc/hosts server-pool pin, else a reboot between guard-install and pin could still wipe an unpinned host")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_PoolAwareHostsBlock locks spec
// §6: the FreeIPA server pool is pinned into /etc/hosts via a managed
// blockinfile block (kept separate from the client's own self-pin line),
// and §6.1's legacy migration removes the OLD single unmarked primary line
// — but ONLY before the pool-aware block exists. Without that gate, the
// anchored legacy-removal regex matches the block's own primary line
// (same "<ip> <fqdn> <shortname>" text, just inside the markers) and
// fights the blockinfile task every single run — confirmed live via
// vm-target: `changed` on every idempotent rerun, never settling to
// changed=0, until the legacy-removal task was gated on the block's
// absence.
func TestRegression_FreeipaClientApplyPlaybook_PoolAwareHostsBlock(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	if !strings.Contains(playbook, "ansible.builtin.blockinfile") {
		t.Errorf("server pool /etc/hosts pin must use blockinfile, not a per-line lineinfile")
	}
	if !strings.Contains(playbook, "freeipa_server_pool_active") {
		t.Errorf("the hosts block must be built from freeipa_server_pool_active (single mode -> 1 entry, ha mode -> full pool)")
	}

	migrationIdx := strings.Index(playbook, "remove legacy unmarked primary pin")
	if migrationIdx == -1 {
		t.Fatalf("could not find the legacy migration task")
	}
	migrationBlock := playbook[migrationIdx:]
	whenIdx := strings.Index(migrationBlock, "when:")
	whenEnd := whenIdx + 100
	if whenEnd > len(migrationBlock) {
		whenEnd = len(migrationBlock)
	}
	if whenIdx == -1 || !strings.Contains(migrationBlock[whenIdx:whenEnd], "freeipa_hosts_pool_block_present.rc != 0") {
		t.Errorf("legacy migration removal must be gated on the pool-aware block not already existing (spec §6.1) — otherwise it fights the blockinfile task's own primary-member line every run")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_DynamicServerArgv locks spec §4:
// ipa-client-install's --server argv is built FROM freeipa_server_fqdns
// (Phase 1's pool computation), not a single hard-coded
// `--server={{ ipa_server_fqdn }}`. Single mode still collapses to exactly
// one --server flag (byte-for-byte the same enrollment argv as before this
// change), verified live in S1 (docs/evidence/freeipa-client-ha/
// 2026-09-17-phase3-client-enrollment/). Also locks that --fixed-primary is
// never passed (spec §4.2 — SSSD must keep _srv_ discovery as a fallback
// alongside the fixed server list).
func TestRegression_FreeipaClientApplyPlaybook_DynamicServerArgv(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	if strings.Contains(playbook, `"--server={{ ipa_server_fqdn }}"`) {
		t.Errorf("ipa-client-install must not hard-code a single --server=<primary> argument — build it from freeipa_server_fqdns instead (spec §4)")
	}
	if !strings.Contains(playbook, "freeipa_server_fqdns | map('regex_replace', '^(.*)$', '--server=\\1')") {
		t.Errorf("ipa-client-install argv must build repeated --server flags from freeipa_server_fqdns")
	}
	if strings.Contains(playbook, "--fixed-primary") {
		t.Errorf("ipa-client-install must never pass --fixed-primary (spec §4.2)")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_ServerPoolWiredIn locks that
// freeipa-server-pool.yml (Phase 1) is actually included by this playbook
// — Phase 1 built the task but deliberately left it unwired; Phase 3 must
// wire it in for real. Also locks the freeipa_domain var-name-collision fix
// (spec-unrelated but load-bearing): passing `vars: {freeipa_domain: "{{
// ipa_domain }}"}` directly on the include_tasks call creates a same-named
// shadow of freeipa_domain inside the included task, and ipa_domain is
// ITSELF defined as `{{ freeipa_domain | default(...) }}` — confirmed live
// this causes "Recursive loop detected in template: maximum recursion depth
// exceeded". The fix routes through an intermediate set_fact under a
// distinct name first.
func TestRegression_FreeipaClientApplyPlaybook_ServerPoolWiredIn(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	if !strings.Contains(playbook, "tasks/freeipa-server-pool.yml") {
		t.Fatalf("playbook must include tasks/freeipa-server-pool.yml (Phase 1 task must be wired in by Phase 3)")
	}
	// The include_tasks call's own `vars:` must map freeipa_domain to the
	// intermediate fact, not directly back to ipa_domain (which would
	// recurse — see the function doc comment for what that looks like).
	includeIdx := strings.Index(playbook, "tasks/freeipa-server-pool.yml")
	includeBlock := playbook[includeIdx:min(includeIdx+400, len(playbook))]
	if !strings.Contains(includeBlock, "freeipa_domain: \"{{ freeipa_server_pool_domain_input }}\"") {
		t.Errorf("include_tasks vars must map freeipa_domain to the intermediate freeipa_server_pool_domain_input fact, not directly to ipa_domain (that recurses — confirmed live)")
	}
	if !strings.Contains(playbook, "freeipa_server_pool_domain_input: \"{{ ipa_domain }}\"") {
		t.Errorf("must resolve the domain input via a set_fact (freeipa_server_pool_domain_input) BEFORE the include_tasks call, to avoid the freeipa_domain/ipa_domain recursion")
	}
}

// TestRegression_FreeipaClientApplyPlaybook_ReachabilityGate locks spec §5:
// a read-only TCP probe of every active pool member, failing closed only
// when NONE are reachable (matching the installer's own tolerance for a
// partially-unreachable pool, confirmed live in Phase 0 — see H4/H5 in the
// acceptance matrix).
func TestRegression_FreeipaClientApplyPlaybook_ReachabilityGate(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	if !strings.Contains(playbook, "freeipa_server_pool_reachable_fqdns") {
		t.Fatalf("playbook must compute the reachable subset of the active pool")
	}
	gateIdx := strings.Index(playbook, "at least one FreeIPA server pool member reachable")
	if gateIdx == -1 {
		t.Fatalf("could not find the reachability gate")
	}
	if !strings.Contains(playbook[gateIdx:gateIdx+400], "(freeipa_server_pool_reachable_fqdns | default([]) | length) > 0") {
		t.Errorf("reachability gate must fail closed only when the reachable subset is empty (>=1 reachable must be enough, per spec §5's HA decision table)")
	}
}

// ─────────────────────────────────────────────────────────────────────────
// Day-2 IP replacement (docs/superpowers/specs/2026-09-02-freeipa-client-
// host-dns-ip-replacement-spec.md). These lock the safety invariants
// (§14 S1-S10) and the §18.1 static-regression checklist. Like the tests
// above, they inspect the generated playbook/task-file TEXT rather than
// executing Ansible — the semantic behavior is proven by the live VM
// matrix (spec §19 L1-L11), not by these structural locks.
// ─────────────────────────────────────────────────────────────────────────

// TestRegression_FreeipaClientContract_DNSReplaceFromAddress locks Day-2
// spec §18.1.1: the new CAS token is registered, optional, string, and
// non-secret — never required, never a boolean allow-flag.
func TestRegression_FreeipaClientContract_DNSReplaceFromAddress(t *testing.T) {
	const contractPath = "../../contracts/freeipa-client.yaml"
	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatalf("read %s: %v", contractPath, err)
	}
	contractYAML := string(raw)

	if !strings.Contains(contractYAML, "freeipa_client_dns_replace_from_address") {
		t.Fatal("contract must register freeipa_client_dns_replace_from_address")
	}
	if !strings.Contains(contractYAML, "{name: freeipa_client_dns_replace_from_address, type: string, required: false, secret: false}") {
		t.Error("freeipa_client_dns_replace_from_address must be declared optional, type string, non-secret (Day-2 spec §4.1) — matching this file's existing inline groupVars style")
	}
}

// TestRegression_FreeipaClientHostDNSTask_NoOwnerWideDelete locks S6: every
// dnsrecord-del call in the shared task file must be scoped to a specific
// record type/value (--a-rec=/--aaaa-rec=), never a bare
// `ipa dnsrecord-del <zone> <owner>` that would remove the whole owner
// (including foreign RRs like TXT — S7).
func TestRegression_FreeipaClientHostDNSTask_NoOwnerWideDelete(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	delRe := regexp.MustCompile(`(?s)dnsrecord-del.{0,400}`)
	matches := delRe.FindAllString(task, -1)
	if len(matches) == 0 {
		t.Fatal("expected at least one dnsrecord-del invocation (cross-family stale removal, Day-2 spec §9.5)")
	}
	for i, m := range matches {
		// Both the flag name and the value are templated (the flag comes
		// from a Jinja ternary/loop var, not a literal "-rec=" substring),
		// so check for the "-rec" flag family rather than a literal
		// "-rec=" adjacency, and additionally require an "=" further in the
		// same window (the value assignment) — together they rule out a
		// bare `[ipa, dnsrecord-del, zone, name]` owner-wide call.
		if !strings.Contains(m, "-rec") || !strings.Contains(m, "=") {
			t.Errorf("dnsrecord-del invocation #%d has no record-type/value scoping within 400 chars — looks owner-wide (spec.md §12/Day-2 spec §9.1/S6): %q", i, m)
		}
	}
}

// TestRegression_FreeipaClientHostDNSTask_ReplaceStateMachine locks Day-2
// spec §5.1's action state machine shape: every action label from the
// table is present, the precedence order in the ternary chain matches the
// table (extra-empty decided before any R-dependent branch; multi-extra
// before CAS-mismatch; CAS-mismatch before identity), and no permanent
// allow-flag (freeipa_client_dns_allow_replace or similar) was introduced.
func TestRegression_FreeipaClientHostDNSTask_ReplaceStateMachine(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	actionIdx := strings.Index(task, "ipa_client_dns_plan_action: >-")
	if actionIdx < 0 {
		t.Fatal("expected an ipa_client_dns_plan_action set_fact block")
	}
	block := task[actionIdx:]
	if end := strings.Index(block, "\n  when:"); end > 0 {
		block = block[:end]
	}

	for _, label := range []string{
		"'NOOP_STALE_ACK'", "'NOOP'", "'ADD'", "'CONFLICT_UNAUTHORIZED'",
		"'CONFLICT_MULTI_EXTRA'", "'CONFLICT_CAS_MISMATCH'",
		"'CONFLICT_IDENTITY_UNPROVEN'", "'REPLACE'",
	} {
		if !strings.Contains(block, label) {
			t.Errorf("plan-action state machine must produce %s (Day-2 spec §5.1 table)", label)
		}
	}

	// Precedence: the extra-empty branch (NOOP/NOOP_STALE_ACK/ADD) must be
	// decided before any R-dependent CONFLICT_* branch, and each CONFLICT_*
	// must appear in the table's own precedence order.
	order := []string{
		"(ipa_client_dns_extra | default([]) | length) == 0 and (ipa_client_dns_missing | default([]) | length) == 0",
		"(ipa_client_dns_extra | default([]) | length) == 0",
		"'CONFLICT_UNAUTHORIZED'",
		"'CONFLICT_MULTI_EXTRA'",
		"'CONFLICT_CAS_MISMATCH'",
		"'REPLACE'",
	}
	pos := 0
	for _, needle := range order {
		// Search strictly AFTER the previous match's end (not merely at a
		// later start index) — several needles here are literal prefixes
		// of an earlier, longer condition (e.g. the ADD branch's bare
		// "extra == 0" is a textual prefix of the NOOP branch's combined
		// "extra == 0 and missing == 0"), so a plain re-search from offset
		// 0 would "find" the shorter needle inside the longer one's own
		// match and falsely appear out of order.
		i := strings.Index(block[pos:], needle)
		if i < 0 {
			t.Fatalf("expected %q within the plan-action block after offset %d", needle, pos)
		}
		pos += i + len(needle)
	}

	for _, forbidden := range []string{"freeipa_client_dns_allow_replace", "allow_replace", "--all-ip-addresses", "--enable-dns-updates"} {
		if strings.Contains(task, forbidden) {
			t.Errorf("shared DNS task file must not contain %q — Day-2 spec §3.2 forbids a permanent allow-flag", forbidden)
		}
	}
}

// TestRegression_FreeipaClientHostDNSTask_IdentityProof locks S4/Day-2 spec
// §6: a replacement candidate's identity proof must combine an existing
// enrollment config, an existing keytab, a config host/realm match, AND a
// successful `kinit -k -t` of the exact host principal — not any single one
// of those in isolation — and the kinit must be no_log.
func TestRegression_FreeipaClientHostDNSTask_IdentityProof(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	kinitIdx := strings.Index(task, "kinit the exact host keytab principal")
	if kinitIdx < 0 {
		t.Fatal("expected a dedicated identity-proof kinit task")
	}
	if !strings.Contains(task, "kinit, -k, -t, /etc/krb5.keytab") {
		t.Error(`identity proof must use "kinit -k -t /etc/krb5.keytab host/<fqdn>@<realm>" — not a password-based kinit (Day-2 spec §6.4)`)
	}
	window := task[kinitIdx:]
	if end := strings.Index(window, "\n\n"); end > 0 {
		window = window[:end]
	}
	if !strings.Contains(window, "no_log: true") {
		t.Error("identity-proof kinit task must be no_log: true (spec S9)")
	}

	provenIdx := strings.Index(task, "ipa_client_dns_identity_proven: >-")
	if provenIdx < 0 {
		t.Fatal("expected an ipa_client_dns_identity_proven set_fact")
	}
	provenBlock := task[provenIdx:]
	if end := strings.Index(provenBlock, "\n  when:"); end > 0 {
		provenBlock = provenBlock[:end]
	}
	for _, must := range []string{
		"ipa_cfg.stat.exists",
		"ipa_client_dns_keytab_stat.stat.exists",
		"ipa_client_dns_identity_config_check.rc",
		"ipa_client_dns_identity_kinit.rc",
	} {
		if !strings.Contains(provenBlock, must) {
			t.Errorf("identity_proven must require %q (all four independent checks, Day-2 spec §6)", must)
		}
	}
}

// TestRegression_FreeipaClientApplyPlaybook_EnrollmentProbeBeforeDNSPlan
// locks Day-2 spec §6.2: the enrollment (/etc/ipa/default.conf) and keytab
// (/etc/krb5.keytab) stats must be registered in pre_tasks BEFORE the DNS
// plan-phase include, and reused (not re-probed) by the installer gate
// later in tasks — a single canonical enrollment check, not two.
func TestRegression_FreeipaClientApplyPlaybook_EnrollmentProbeBeforeDNSPlan(t *testing.T) {
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	playbook := string(raw)

	preTasksIdx := strings.Index(playbook, "pre_tasks:")
	cfgStatIdx := strings.Index(playbook, `path: "{{ ipa_config_marker }}"`)
	keytabStatIdx := strings.Index(playbook, "path: /etc/krb5.keytab")
	planIdx := strings.Index(playbook, "freeipa_client_dns_phase: plan")
	tasksIdx := strings.Index(playbook, "\n  tasks:\n")

	if preTasksIdx < 0 || cfgStatIdx < 0 || keytabStatIdx < 0 || planIdx < 0 || tasksIdx < 0 {
		t.Fatal("expected pre_tasks, both stat probes, the DNS plan include, and a tasks: section")
	}
	if preTasksIdx >= cfgStatIdx || cfgStatIdx >= planIdx {
		t.Errorf("enrollment-config stat must sit inside pre_tasks, before the DNS plan include: preTasksIdx=%d cfgStatIdx=%d planIdx=%d", preTasksIdx, cfgStatIdx, planIdx)
	}
	if preTasksIdx >= keytabStatIdx || keytabStatIdx >= planIdx {
		t.Errorf("keytab stat must sit inside pre_tasks, before the DNS plan include: preTasksIdx=%d keytabStatIdx=%d planIdx=%d", preTasksIdx, keytabStatIdx, planIdx)
	}
	// Only ONE stat of ipa_config_marker in the whole playbook — the
	// installer gate must reuse the pre_tasks result, not re-probe.
	if n := strings.Count(playbook, `path: "{{ ipa_config_marker }}"`); n != 1 {
		t.Errorf("expected exactly one stat of ipa_config_marker (reused by both DNS plan and the installer gate), got %d", n)
	}
	if idx := strings.Index(playbook, "register: ipa_cfg"); idx < 0 || idx > tasksIdx {
		t.Error("ipa_cfg must still be registered in pre_tasks (reused, not moved into tasks:)")
	}
}

// TestRegression_FreeipaClientHostDNSTask_ApplyTimeCASRecheck locks S5/Day-2
// spec §8: a REPLACE action must re-query authoritative DNS live at apply
// time (never trust the plan snapshot) and re-verify CNAME-absent,
// single-extra, CAS-match, and identity_proven before the first write.
func TestRegression_FreeipaClientHostDNSTask_ApplyTimeCASRecheck(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	replaceBlockIdx := strings.Index(task, "Day-2 replacement: re-check + mutate")
	if replaceBlockIdx < 0 {
		t.Fatal("expected a dedicated apply-phase REPLACE block")
	}
	block := task[replaceBlockIdx:]

	for _, must := range []string{
		"apply-time CAS re-read",
		"FAIL CLOSED — authoritative state changed after planning",
		"ipa_client_dns_apply_extra[0] == ipa_client_dns_replace_from_effective",
		"(ipa_client_dns_apply_cname_records | default([]) | length) == 0",
		"(ipa_client_dns_identity_proven | default(false) | bool)",
	} {
		if !strings.Contains(block, must) {
			t.Errorf("REPLACE apply block must contain %q (apply-time CAS re-check, Day-2 spec §8.1/S5)", must)
		}
	}

	// The re-query tasks (A/AAAA/CNAME) must appear before the first
	// mutating dnsrecord-mod/dnsrecord-del in this block.
	reQueryIdx := strings.Index(block, "re-query authoritative DNS: A records")
	firstMutationIdx := strings.Index(block, "dnsrecord-mod")
	if reQueryIdx < 0 || firstMutationIdx < 0 || reQueryIdx >= firstMutationIdx {
		t.Errorf("apply-time DNS re-query must precede the first mutating command: reQueryIdx=%d firstMutationIdx=%d", reQueryIdx, firstMutationIdx)
	}
}

// TestRegression_FreeipaClientHostDNSTask_PostApplyExactVerification locks
// Day-2 spec §10.1/S8: the post-apply "exact" gate must check BOTH
// directions of the set difference, not just desired-minus-post
// (missing-only) — the pre-existing bug this feature is required to fix.
// Applies to every DNS-write path (ADD and REPLACE share this one gate).
func TestRegression_FreeipaClientHostDNSTask_PostApplyExactVerification(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	gateIdx := strings.Index(task, "matches desired addresses EXACTLY after apply")
	if gateIdx < 0 {
		t.Fatal("expected the post-apply exact-match gate")
	}
	window := task[gateIdx:]
	if end := strings.Index(window, "\n\n    - name:"); end > 0 {
		window = window[:end]
	}
	if !strings.Contains(window, "ipa_client_dns_addresses_effective | difference(ipa_client_dns_verify_current)") {
		t.Error("exact-match gate must check desired - post == ∅ (missing)")
	}
	if !strings.Contains(window, "ipa_client_dns_verify_current | difference(ipa_client_dns_addresses_effective)") {
		t.Error("exact-match gate must ALSO check post - desired == ∅ (extra) — this is the fix for the pre-existing missing-only gap (Day-2 spec §10.1)")
	}
}

// TestRegression_FreeipaClientHostDNSTask_DeleteUsesRawStoredValue locks a
// bug found via live testing (Day-2 spec §19 L11): FreeIPA/LDAP stores a
// record's value exactly as entered — it does not normalize an IPv6
// literal to compressed form the way `dig` display output does — so
// `dnsrecord-del --aaaa-rec=<value>` matches by exact string. Passing our
// own canonicalized (compressed) value fails with "AAAA record does not
// contain ..." whenever the stale record happens to be stored in expanded
// form. The cross-family delete must resolve the record's actual raw
// stored value (via --all --raw, same convention as
// freeipa-dns-apply.yml) before deleting, not delete by the canonicalized
// comparison value directly.
func TestRegression_FreeipaClientHostDNSTask_DeleteUsesRawStoredValue(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/freeipa-client-host-dns.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	if !strings.Contains(task, "dnsrecord-show") || !strings.Contains(task, "--all, --raw") {
		t.Error("REPLACE apply block must read the record's raw stored values (ipa dnsrecord-show ... --all --raw) before a value-scoped delete")
	}
	if !strings.Contains(task, "ipa_client_dns_apply_stale_raw_value") {
		t.Fatal("expected a resolved as-stored raw value fact for the stale delete")
	}

	delIdx := strings.Index(task, `name: "FreeIPA client DNS replace — value-scoped removal of the authorized stale address (cross-family only)"`)
	if delIdx < 0 {
		t.Fatal("expected the cross-family stale-removal delete task")
	}
	window := task[delIdx:]
	if end := strings.Index(window, "\n    - name:"); end > 0 {
		window = window[:end]
	}
	if !strings.Contains(window, "ipa_client_dns_apply_stale_raw_value") {
		t.Error("the dnsrecord-del argv must use the resolved as-stored raw value, not the canonicalized comparison value directly")
	}
}

// TestRegression_CloudInitEtcHostsGuardTask locks the shared task file's
// core behavior: disable cloud-init's manage_etc_hosts via a new,
// pilot-owned cloud.cfg.d drop-in, gated on cloud-init actually being
// present (no-op elsewhere).
func TestRegression_CloudInitEtcHostsGuardTask(t *testing.T) {
	const taskPath = "../../playbooks/apply/tasks/cloud-init-etc-hosts-guard.yml"
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		t.Fatalf("read %s: %v", taskPath, err)
	}
	task := string(raw)

	for _, required := range []string{
		"/etc/cloud/cloud.cfg.d/99-pilot-disable-manage-etc-hosts.cfg",
		"manage_etc_hosts: false",
		"path: /etc/cloud/cloud.cfg",
	} {
		if !strings.Contains(task, required) {
			t.Errorf("cloud-init-etc-hosts-guard.yml must contain %q", required)
		}
	}
}

// pwexpiryTask is one task (or block) of the freeipa-client apply play, keeping
// only what the password-expiry regression below needs.
type pwexpiryTask struct {
	Name   string
	Tags   []string
	Raw    map[string]any
	Parent *pwexpiryTask
}

func (p pwexpiryTask) hasTag(tag string) bool {
	for _, x := range p.Tags {
		if x == tag {
			return true
		}
	}
	return false
}

// flattenPwexpiryTasks walks a task list, descending into block/rescue/always.
func flattenPwexpiryTasks(list []any, parent *pwexpiryTask, out *[]pwexpiryTask, inRescue bool) {
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		t := pwexpiryTask{Raw: m, Parent: parent}
		t.Name, _ = m["name"].(string)
		if tags, ok := m["tags"].([]any); ok {
			for _, x := range tags {
				if s, ok := x.(string); ok {
					t.Tags = append(t.Tags, s)
				}
			}
		}
		*out = append(*out, t)
		self := &(*out)[len(*out)-1]
		for _, key := range []string{"block", "rescue", "always"} {
			if sub, ok := m[key].([]any); ok {
				flattenPwexpiryTasks(sub, self, out, inRescue || key != "block")
			}
		}
	}
}

func loadPwexpiryPlay(t *testing.T) (pre, tasks []pwexpiryTask) {
	t.Helper()
	const playbookPath = "../../playbooks/apply/freeipa-client-apply.yml"
	raw, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("read %s: %v", playbookPath, err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatalf("parse %s: %v", playbookPath, err)
	}
	for _, play := range plays {
		if n, _ := play["name"].(string); n != "FreeIPA client enroll" {
			continue
		}
		if l, ok := play["pre_tasks"].([]any); ok {
			flattenPwexpiryTasks(l, nil, &pre, false)
		}
		if l, ok := play["tasks"].([]any); ok {
			flattenPwexpiryTasks(l, nil, &tasks, false)
		}
		return pre, tasks
	}
	t.Fatal("play 'FreeIPA client enroll' not found")
	return nil, nil
}

func pwexpiryFind(list []pwexpiryTask, prefix string) *pwexpiryTask {
	for i := range list {
		if strings.HasPrefix(list[i].Name, prefix) {
			return &list[i]
		}
	}
	return nil
}

// TestRegression_FreeipaClientApplyPlaybook_PasswordExpiryPolicy locks the
// apply side of spec rows C13/C14 (docs/verification/freeipa-client.md v1.14):
//   - every input check is an `always` pre_task, before any mutation;
//   - the SSSD restart carries C13/C14/sssd_hardening, so `--tags sssd_hardening`
//     (which already edited sssd.conf) restarts SSSD, and it reads every other
//     register through default() because those are set under other tags;
//   - the restart is also triggered by confdb drift, not only by `changed`;
//   - the rescue of both blocks is `always` and only restores a snapshot that
//     exists, so a `--tags` run that skipped the snapshot cannot rewrite
//     sssd.conf from an undefined variable.
//
// The restart/start/verify block is locked in more detail by
// TestRegression_FreeipaClientApplyPlaybook_SSSDRestartIsInsideThePolicyRescue
// and TestRegression_FreeipaClientPolicyRescueRuns.
func TestRegression_FreeipaClientApplyPlaybook_PasswordExpiryPolicy(t *testing.T) {
	pre, tasks := loadPwexpiryPlay(t)

	gate := pwexpiryFind(pre, "Gate: SSSD password-expiry policy inputs")
	if gate == nil || !gate.hasTag("always") {
		t.Fatal("the password-expiry input gate must be an `always` pre_task")
	}
	that := strings.Join(toStrings(gate.Raw["ansible.builtin.assert"].(map[string]any)["that"]), "\n")
	for _, want := range []string{"'warn', 'renew', 'off'", "'24.04'", "<= 30"} {
		if !strings.Contains(that, want) {
			t.Errorf("input gate must check %q:\n%s", want, that)
		}
	}
	facts := pwexpiryFind(pre, "FreeIPA client — resolve the SSSD password-expiry policy inputs")
	if facts == nil || !facts.hasTag("always") {
		t.Error("the policy input facts must be set by an `always` pre_task (they gate tagged tasks)")
	}

	restart := pwexpiryFind(tasks, "FreeIPA client — restart SSSD after wiring responders")
	if restart == nil {
		t.Fatal("restart SSSD task not found")
	}
	for _, tag := range []string{"C8", "C13", "C14", "C19", "C20", "sssd_hardening"} {
		if !restart.hasTag(tag) {
			t.Errorf("SSSD restart task must carry tag %q (the lineinfile tasks edit sssd.conf under it; SSSD reads the file only at start)", tag)
		}
	}
	cond := strings.Join(toStrings(restart.Raw["when"]), "\n")
	for _, reg := range []string{"ipa_sssd_services", "ipa_sssd_sudo_provider", "ipa_pwexpiry_access_order", "ipa_pwexpiry_warning", "ipa_pwexpiry_scheme_set", "ipa_pwexpiry_scheme_unset", "ipa_pwexpiry_confdb"} {
		if !strings.Contains(cond, reg) {
			t.Errorf("restart condition must read %s", reg)
		}
	}
	for _, reg := range []string{"ipa_sssd_services", "ipa_sssd_sudo_provider"} {
		if regexp.MustCompile(`(^|[^(\w])` + reg + ` is changed`).MatchString(cond) {
			t.Errorf("restart reads %s without default({}); it is set under tag C8 only, so `--tags sssd_hardening` would fail with undefined", reg)
		}
	}
	if !strings.Contains(cond, "rc") || !strings.Contains(cond, "== 1") {
		t.Error("restart must also fire when the confdb drift check reports a mismatch (rc 1)")
	}

	blocks := 0
	for i := range tasks {
		tk := tasks[i]
		if tk.Raw["rescue"] == nil || !strings.Contains(tk.Name, "password-expiry") {
			continue
		}
		blocks++
		if strings.HasPrefix(tk.Name, pwexpiryApplyBlockPrefix) {
			// The restart/verify block carries no tags and no `when:` of its
			// own: each task keeps its own (see
			// TestRegression_FreeipaClientApplyPlaybook_SSSDRestartIsInsideThePolicyRescue).
			if len(tk.Tags) != 0 || tk.Raw["when"] != nil {
				t.Errorf("block %q must not carry tags or a block-level when: (tags %v, when %v)", tk.Name, tk.Tags, tk.Raw["when"])
			}
		} else {
			for _, tag := range []string{"C13", "C19", "sssd_hardening"} {
				if !tk.hasTag(tag) {
					t.Errorf("block %q must carry %s", tk.Name, tag)
				}
			}
		}
		for _, r := range tasks {
			if r.Parent == nil || r.Parent.Name != tk.Name {
				continue
			}
			if _, isRescue := findInList(tk.Raw["rescue"], r.Name); !isRescue {
				continue
			}
			if !r.hasTag("always") {
				t.Errorf("rescue task %q must be tagged always (a --tags run filters rescue too)", r.Name)
			}
			if strings.Contains(r.Name, "put back") && !strings.Contains(strings.Join(toStrings(r.Raw["when"]), " "), "ipa_pwexpiry_conf_before is defined") {
				t.Errorf("rescue task %q must only restore a snapshot that exists", r.Name)
			}
		}
	}
	if blocks != 2 {
		t.Errorf("expected 2 password-expiry blocks with a rescue (write+config-check, drift check+restart+start+verify), got %d", blocks)
	}

	write := pwexpiryFind(tasks, "FreeIPA client — set SSSD ipa_access_order")
	if write == nil {
		t.Fatal("ipa_access_order write task not found")
	}
	lif := write.Raw["ansible.builtin.lineinfile"].(map[string]any)
	if lif["regexp"] != `^ipa_access_order\s*=` || lif["insertafter"] != `^ipa_domain\s*=` {
		t.Errorf("ipa_access_order must be replaced as a whole line (regexp+insertafter), got %v", lif)
	}
}

// pwexpiryApplyBlockPrefix is the name of the block that holds everything that
// makes SSSD take the policy file: the confdb drift check, the restart, the
// enable + start and the three post-restart checks.
const pwexpiryApplyBlockPrefix = "FreeIPA client — SSSD takes the password-expiry policy"

func pwexpiryRawTags(m map[string]any) []string {
	var out []string
	if tags, ok := m["tags"].([]any); ok {
		for _, x := range tags {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func pwexpiryRawString(t *testing.T, v any) string {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pwexpiryByPrefix returns the task of list whose name starts with prefix.
func pwexpiryByPrefix(list any, prefix string) (map[string]any, bool) {
	l, _ := list.([]any)
	for _, it := range l {
		if m, ok := it.(map[string]any); ok {
			if n, _ := m["name"].(string); strings.HasPrefix(n, prefix) {
				return m, true
			}
		}
	}
	return nil, false
}

// pwexpiryChangesSSSDState reports whether a task starts, restarts or reloads
// the sssd service, through the systemd/service module or a systemctl command.
func pwexpiryChangesSSSDState(raw map[string]any) bool {
	for _, mod := range []string{"ansible.builtin.systemd", "ansible.builtin.service", "ansible.builtin.systemd_service"} {
		if args, ok := raw[mod].(map[string]any); ok {
			if name, _ := args["name"].(string); name == "sssd" {
				switch args["state"] {
				case "restarted", "started", "reloaded":
					return true
				}
			}
		}
	}
	for _, mod := range []string{"ansible.builtin.command", "ansible.builtin.shell"} {
		text := strings.Join(toStrings(raw[mod]), " ")
		if args, ok := raw[mod].(map[string]any); ok {
			text = strings.Join(toStrings(args["argv"]), " ") + " " + strings.Join(toStrings(args["cmd"]), " ")
		}
		if regexp.MustCompile(`systemctl\s+(restart|start|reload)\s+sssd\b`).MatchString(text) {
			return true
		}
	}
	return false
}

func pwexpiryHasString(list []string, want string) bool {
	for _, x := range list {
		if x == want {
			return true
		}
	}
	return false
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// TestRegression_FreeipaClientApplyPlaybook_SSSDRestartIsInsideThePolicyRescue
// locks the rescue boundary of the SSSD password-expiry policy (spec section 5,
// AGENTS.md section 4.0: snapshot -> mutate -> verify is one rescue boundary).
// A `systemctl restart sssd` that fails, an enable + start that fails or a
// post-restart check that fails must all reach the rescue that puts the
// snapshot back; before, the restart and the start sat between the two blocks
// and a failing restart left the new policy in sssd.conf with SSSD down.
//
// Tag semantics stay exactly as they were: the block carries no tags and no
// `when:`, each task keeps its own, so `--tags C8`/`C2`/`C13`/`C14`/
// `sssd_hardening` select the same tasks, and the restart and the start still
// run when no policy is set.
func TestRegression_FreeipaClientApplyPlaybook_SSSDRestartIsInsideThePolicyRescue(t *testing.T) {
	_, tasks := loadPwexpiryPlay(t)
	blk := pwexpiryFind(tasks, pwexpiryApplyBlockPrefix)
	if blk == nil {
		t.Fatalf("block %q not found", pwexpiryApplyBlockPrefix)
	}
	inBlock, _ := blk.Raw["block"].([]any)
	rescue, _ := blk.Raw["rescue"].([]any)
	if len(inBlock) == 0 || len(rescue) == 0 {
		t.Fatalf("%q must have a block and a rescue (block %d tasks, rescue %d tasks)", blk.Name, len(inBlock), len(rescue))
	}
	if len(blk.Tags) != 0 || blk.Raw["when"] != nil {
		t.Errorf("the block must carry no tags and no block-level when: each task keeps its own (tags %v, when %v)", blk.Tags, blk.Raw["when"])
	}

	// 1. No start/restart/reload of sssd anywhere in the play outside this
	// block (or its rescue): that is the shape that left a failed restart
	// outside every rescue.
	seen := 0
	for _, tk := range tasks {
		if !pwexpiryChangesSSSDState(tk.Raw) {
			continue
		}
		_, inB := findInList(blk.Raw["block"], tk.Name)
		_, inR := findInList(blk.Raw["rescue"], tk.Name)
		if !inB && !inR {
			t.Errorf("task %q starts/restarts sssd outside the rescue of %q: a failure there rolls nothing back", tk.Name, blk.Name)
		}
		seen++
	}
	if seen < 3 {
		t.Errorf("expected the restart, the enable + start and the rescue's restart, found %d tasks that change sssd's state", seen)
	}

	policyGuard := "freeipa_client_pwexpiry_policy != ''"
	want := []struct {
		prefix     string
		tags       []string
		needPolicy bool
	}{
		{"FreeIPA client — does the running SSSD hold the file's ipa_access_order and pam_initgroups_scheme?", []string{"freeipa-client", "C13", "C14", "C19", "C20", "sssd_hardening"}, true},
		{"FreeIPA client — restart SSSD after wiring responders", []string{"freeipa-client", "C8", "C13", "C14", "C19", "C20", "sssd_hardening"}, false},
		{"FreeIPA client — enable + start SSSD", []string{"freeipa-client", "C2"}, false},
		{"FreeIPA client — SSSD is active after the password-expiry policy", []string{"freeipa-client", "C13", "C14", "C19", "C20", "sssd_hardening"}, true},
		{"FreeIPA client — sssctl config-check once SSSD runs the policy", []string{"freeipa-client", "C13", "C14", "C19", "C20", "sssd_hardening"}, true},
		{"FreeIPA client — running SSSD now holds the file's ipa_access_order and pam_initgroups_scheme", []string{"freeipa-client", "C13", "C14", "C19", "C20", "sssd_hardening"}, true},
	}
	for _, w := range want {
		task, ok := pwexpiryByPrefix(blk.Raw["block"], w.prefix)
		if !ok {
			t.Errorf("task %q must be inside the block of %q", w.prefix, blk.Name)
			continue
		}
		if got := sortedCopy(pwexpiryRawTags(task)); strings.Join(got, ",") != strings.Join(sortedCopy(w.tags), ",") {
			t.Errorf("task %q keeps its own tags %v, got %v", w.prefix, sortedCopy(w.tags), got)
		}
		when := strings.Join(toStrings(task["when"]), "\n")
		if !strings.Contains(when, "not ansible_check_mode") {
			t.Errorf("task %q must not run in --check", w.prefix)
		}
		if w.needPolicy && !strings.Contains(when, policyGuard) {
			t.Errorf("task %q must run only when a policy is set (%s), got when: %s", w.prefix, policyGuard, when)
		}
		if !w.needPolicy && strings.Contains(when, "freeipa_client_pwexpiry_policy") {
			t.Errorf("task %q serves C8/C2 and must keep running with no policy set, got when: %s", w.prefix, when)
		}
	}

	// 2. The rescue: put the snapshot back, restart on it without hiding the
	// outcome, then fail with a message that reads that outcome.
	if len(rescue) != 3 {
		t.Fatalf("the rescue must be restore, restart, fail (3 tasks), got %d", len(rescue))
	}
	var restore, restart, fail map[string]any
	for i, it := range rescue {
		m, _ := it.(map[string]any)
		name, _ := m["name"].(string)
		if !pwexpiryHasString(pwexpiryRawTags(m), "always") {
			t.Errorf("rescue task %q must be tagged always (a --tags run filters rescue too)", name)
		}
		switch i {
		case 0:
			restore = m
		case 1:
			restart = m
		case 2:
			fail = m
		}
	}
	// restore
	cp, _ := restore["ansible.builtin.copy"].(map[string]any)
	if cp == nil || cp["dest"] != "/etc/sssd/sssd.conf" || !strings.Contains(strings.Join(toStrings(cp["content"]), ""), "ipa_pwexpiry_conf_before.content | b64decode") {
		t.Errorf("rescue task 1 must copy the snapshot back to /etc/sssd/sssd.conf, got %v", restore)
	}
	if cp != nil && (cp["owner"] != "root" || cp["group"] != "root" || cp["mode"] != "0600") {
		t.Errorf("the restored sssd.conf must be root:root 0600, got owner=%v group=%v mode=%v", cp["owner"], cp["group"], cp["mode"])
	}
	guard := strings.Join(toStrings(restore["when"]), "\n")
	for _, w := range []string{"ipa_pwexpiry_conf_before is defined", policyGuard} {
		if !strings.Contains(guard, w) {
			t.Errorf("the restore must only run with %q (a skipped snapshot task is still registered, so `is defined` alone is not enough), got when: %s", w, guard)
		}
	}
	// restart on the restored file: registered, never failing the rescue itself
	cmd, _ := restart["ansible.builtin.command"].(map[string]any)
	if cmd == nil || strings.Join(toStrings(cmd["argv"]), " ") != "systemctl restart sssd" {
		t.Errorf("rescue task 2 must run `systemctl restart sssd`, got %v", restart)
	}
	if restart["failed_when"] != false {
		t.Errorf("the restart on the restored file must be failed_when: false so the final message can say what happened, got %v", restart["failed_when"])
	}
	reg, _ := restart["register"].(string)
	if reg == "" {
		t.Fatal("the restart on the restored file must register its result")
	}
	if got := strings.Join(toStrings(restart["when"]), "\n"); got != guard {
		t.Errorf("restart and restore must share one condition, got %q vs %q", got, guard)
	}
	// fail: reads that register and does not claim "restored" unconditionally
	if _, ok := fail["ansible.builtin.fail"]; !ok {
		t.Fatalf("rescue task 3 must be ansible.builtin.fail, got %v", fail)
	}
	failText := pwexpiryRawString(t, fail)
	for _, w := range []string{reg, "ipa_pwexpiry_conf_before is defined", "did NOT"} {
		if !strings.Contains(failText, w) {
			t.Errorf("the fail message must read %q so it states the real outcome:\n%s", w, failText)
		}
	}
}

// TestRegression_FreeipaClientPolicyRescueRuns runs the REAL rescue tasks of the
// restart/start/verify block under ansible with a failing task in the block
// and a fake `systemctl`, both with a plain run and with `--tags
// sssd_hardening` (rescue is filtered by tags like any other task). It checks
// the file really is put back, SSSD really is restarted on it, and the failure
// message states exactly what happened: restored and restarted, restored but
// SSSD did NOT restart, or nothing restored because no snapshot exists in this
// run (including the case where the snapshot task was skipped: a skipped task
// is still registered, so `is defined` alone would wrongly restore).
func TestRegression_FreeipaClientPolicyRescueRuns(t *testing.T) {
	ansible, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook unavailable")
	}
	_, tasks := loadPwexpiryPlay(t)
	blk := pwexpiryFind(tasks, pwexpiryApplyBlockPrefix)
	if blk == nil {
		t.Fatalf("block %q not found", pwexpiryApplyBlockPrefix)
	}
	rescueYAML, err := yaml.Marshal(blk.Raw["rescue"])
	if err != nil {
		t.Fatal(err)
	}

	const original = "[sssd]\nservices = nss, pam\n\n[domain/ipa.example.test]\naccess_provider = ipa\n"
	const withPolicy = original + "ipa_access_order = expire, pwd_expire_policy_renew\n"
	const (
		snapNone    = "no snapshot task ran (a --tags run that skipped C13)"
		snapSkipped = "snapshot task skipped by its when: (registered as skipped)"
		snapTaken   = "snapshot taken"
	)
	cases := []struct {
		name      string
		policy    string
		snapshot  string
		restartRC string
		tags      string
		restored  bool
		wantMsg   []string
		notMsg    []string
	}{
		{name: "restored-and-restarted", policy: "renew", snapshot: snapTaken, restartRC: "0", restored: true,
			wantMsg: []string{"and SSSD restarted on it"}, notMsg: []string{"did NOT", "No snapshot exists"}},
		{name: "restored-but-sssd-did-not-restart", policy: "renew", snapshot: snapTaken, restartRC: "5", restored: true,
			wantMsg: []string{"SSSD did NOT restart on it (systemctl restart rc=5)", "journalctl -u sssd"}, notMsg: []string{"and SSSD restarted on it", "No snapshot exists"}},
		{name: "restored-and-restarted-under-tags", policy: "renew", snapshot: snapTaken, restartRC: "0", tags: "sssd_hardening", restored: true,
			wantMsg: []string{"and SSSD restarted on it"}, notMsg: []string{"did NOT"}},
		{name: "restore-did-not-restart-under-tags", policy: "renew", snapshot: snapTaken, restartRC: "5", tags: "sssd_hardening", restored: true,
			wantMsg: []string{"SSSD did NOT restart on it (systemctl restart rc=5)"}, notMsg: []string{"and SSSD restarted on it"}},
		{name: "no-snapshot-in-this-run", policy: "renew", snapshot: snapNone, restartRC: "0",
			wantMsg: []string{"No snapshot exists in this run", "nothing was restored", "journalctl -u sssd"}, notMsg: []string{"put back", "and SSSD restarted on it"}},
		{name: "no-policy-set", policy: "", snapshot: snapSkipped, restartRC: "0",
			wantMsg: []string{"No snapshot exists in this run", "nothing was restored"}, notMsg: []string{"put back", "and SSSD restarted on it"}},
		{name: "no-policy-set-under-tags", policy: "", snapshot: snapNone, restartRC: "0", tags: "sssd_hardening",
			wantMsg: []string{"No snapshot exists in this run", "nothing was restored"}, notMsg: []string{"put back"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conf := filepath.Join(dir, "sssd.conf")
			if err := os.WriteFile(conf, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			fakeBin := filepath.Join(dir, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(dir, "systemctl.log")
			if err := os.WriteFile(filepath.Join(fakeBin, "systemctl"), []byte("#!/bin/sh\necho \"$@\" >> \"$FAKE_SYSTEMCTL_LOG\"\nexit \"${FAKE_SYSTEMCTL_RC:-0}\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			var rescue []any
			if err := yaml.Unmarshal(rescueYAML, &rescue); err != nil {
				t.Fatal(err)
			}
			for _, it := range rescue {
				if cp, ok := it.(map[string]any)["ansible.builtin.copy"].(map[string]any); ok {
					// The only changes to the real task: where the file lives and
					// that the test user cannot chown to root (the structure test
					// locks owner/group root and mode 0600 on the real task).
					cp["dest"] = conf
					delete(cp, "owner")
					delete(cp, "group")
				}
			}
			pre := []any{}
			switch tc.snapshot {
			case snapTaken, snapSkipped:
				snap := map[string]any{"name": "snapshot", "ansible.builtin.slurp": map[string]any{"src": conf},
					"register": "ipa_pwexpiry_conf_before", "tags": []any{"sssd_hardening"}}
				if tc.snapshot == snapSkipped {
					snap["when"] = false
				}
				pre = append(pre, snap)
			}
			pre = append(pre, map[string]any{"name": "write policy", "ansible.builtin.copy": map[string]any{"dest": conf, "content": withPolicy},
				"tags": []any{"sssd_hardening"}})
			play := map[string]any{
				"hosts": "localhost", "connection": "local", "gather_facts": false,
				"tasks": append(pre, map[string]any{
					"name": "restart-block",
					"block": []any{map[string]any{
						"name":                 "FreeIPA client — restart SSSD after wiring responders (simulated failure)",
						"ansible.builtin.fail": map[string]any{"msg": "simulated restart failure"},
						"tags":                 []any{"sssd_hardening"},
					}},
					"rescue": rescue,
				}),
			}
			data, err := yaml.Marshal([]any{play})
			if err != nil {
				t.Fatal(err)
			}
			pb := filepath.Join(dir, "play.yml")
			if err := os.WriteFile(pb, data, 0600); err != nil {
				t.Fatal(err)
			}
			vars, _ := json.Marshal(map[string]any{"freeipa_client_pwexpiry_policy": tc.policy})
			args := []string{"-i", "localhost,", pb, "-e", string(vars)}
			if tc.tags != "" {
				args = append(args, "--tags", tc.tags)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, ansible, args...)
			cmd.Env = append(os.Environ(), "PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"FAKE_SYSTEMCTL_LOG="+log, "FAKE_SYSTEMCTL_RC="+tc.restartRC,
				"ANSIBLE_LOCAL_TEMP="+dir, "ANSIBLE_REMOTE_TEMP="+dir, "ANSIBLE_CACHE_PLUGIN=memory", "ANSIBLE_RETRY_FILES_ENABLED=0")
			raw, runErr := cmd.CombinedOutput()
			out := strings.Join(strings.Fields(string(raw)), " ")
			if i := strings.Index(out, "TASK [FreeIPA client — restart SSSD after wiring"); i > 0 {
				out = out[i:] // drop the interpreter-discovery warning and the setup tasks
			}
			if runErr == nil {
				t.Fatalf("the run must fail (the block's task failed and the rescue ends in fail):\n%s", out)
			}
			after, _ := os.ReadFile(conf)
			wantFile := withPolicy
			if tc.restored {
				wantFile = original
			}
			if string(after) != wantFile {
				t.Errorf("sssd.conf after the failed run = %q, want %q", after, wantFile)
			}
			logged, _ := os.ReadFile(log)
			if tc.restored && strings.TrimSpace(string(logged)) != "restart sssd" {
				t.Errorf("SSSD must be restarted exactly once, on the restored file; fake systemctl saw %q", logged)
			}
			if !tc.restored && len(logged) != 0 {
				t.Errorf("with no snapshot the rescue must not restart SSSD; fake systemctl saw %q", logged)
			}
			if !strings.Contains(out, "simulated restart failure") || !strings.Contains(out, "restart SSSD after wiring responders (simulated failure)") {
				t.Errorf("the message must name the task that failed:\n%s", out)
			}
			for _, w := range tc.wantMsg {
				if !strings.Contains(out, w) {
					t.Errorf("the failure message must say %q:\n%s", w, out)
				}
			}
			for _, w := range tc.notMsg {
				if i := strings.Index(out, "SSSD did not take the password-expiry policy"); i < 0 || strings.Contains(out[i:], w) {
					t.Errorf("the failure message must not claim %q:\n%s", w, out)
				}
			}
		})
	}
}

// TestRegression_FreeipaClientPamInitgroupsSchemeRuns runs the real policy
// tasks (the input fact, the preflight and the lineinfile writes) with
// ansible on a temporary sssd.conf. `renew` writes `pam_initgroups_scheme =
// always` right after [pam], `warn`/`off` remove only a line whose value is
// `always`, a second run changes nothing, and a conf the playbook cannot edit
// safely is refused before any change (spec C19, AGENTS.md section 5.12: both
// the passing and the refusing cases). A refusing case leaves sssd.conf
// byte-identical; the cases for the preflight lines that share one fail_msg
// (more than one [domain/] section, access_provider other than ipa, more than
// one pwd_expiration_warning line) also check which assertion fired.
func TestRegression_FreeipaClientPamInitgroupsSchemeRuns(t *testing.T) {
	ansible, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook unavailable")
	}
	pre, tasks := loadPwexpiryPlay(t)
	compute := pwexpiryFind(pre, "FreeIPA client — compute the SSSD ipa_access_order value for the policy")
	preflight := pwexpiryFind(tasks, "FreeIPA client — preflight sssd.conf shape for the password-expiry policy")
	setOrder := pwexpiryFind(tasks, "FreeIPA client — set SSSD ipa_access_order")
	setWarn := pwexpiryFind(tasks, "FreeIPA client — set SSSD pwd_expiration_warning")
	setScheme := pwexpiryFind(tasks, "FreeIPA client — set SSSD [pam] pam_initgroups_scheme = always")
	unsetScheme := pwexpiryFind(tasks, "FreeIPA client — remove the pam_initgroups_scheme = always line")
	for name, tk := range map[string]*pwexpiryTask{"compute": compute, "preflight": preflight, "order": setOrder,
		"warning": setWarn, "set scheme": setScheme, "unset scheme": unsetScheme} {
		if tk == nil {
			t.Fatalf("policy task %q not found", name)
		}
	}

	const base = "[sssd]\nservices = nss, pam, ssh\n\n[domain/ipa.example.test]\nid_provider = ipa\nipa_domain = ipa.example.test\naccess_provider = ipa\n\n[nss]\n\n"
	const pamEmpty = "[pam]\n\n[sudo]\n"
	cases := []struct {
		name, policy, conf string
		wantFail           bool
		wantAssertion      string   // fragment of the failing assert condition (refusal cases that name the line that must fire)
		wantScheme         []string // pam_initgroups_scheme lines expected afterwards
	}{
		{name: "renew-adds-always", policy: "renew", conf: base + pamEmpty, wantScheme: []string{"pam_initgroups_scheme = always"}},
		{name: "renew-replaces-no_session", policy: "renew", conf: base + "[pam]\npam_initgroups_scheme = no_session\n\n[sudo]\n", wantScheme: []string{"pam_initgroups_scheme = always"}},
		{name: "renew-keeps-always", policy: "renew", conf: base + "[pam]\npam_initgroups_scheme = always\n\n[sudo]\n", wantScheme: []string{"pam_initgroups_scheme = always"}},
		{name: "warn-removes-always", policy: "warn", conf: base + "[pam]\npam_initgroups_scheme = always\n\n[sudo]\n"},
		{name: "off-removes-always", policy: "off", conf: base + "[pam]\npam_initgroups_scheme = always\n\n[sudo]\n"},
		{name: "off-keeps-no_session", policy: "off", conf: base + "[pam]\npam_initgroups_scheme = no_session\n\n[sudo]\n", wantScheme: []string{"pam_initgroups_scheme = no_session"}},
		{name: "off-without-line", policy: "off", conf: base + pamEmpty},
		{name: "refuse-operator-never", policy: "renew", conf: base + "[pam]\npam_initgroups_scheme = never\n\n[sudo]\n", wantFail: true, wantScheme: []string{"pam_initgroups_scheme = never"}},
		{name: "refuse-two-lines", policy: "renew", conf: base + "[pam]\npam_initgroups_scheme = always\npam_initgroups_scheme = no_session\n\n[sudo]\n", wantFail: true, wantScheme: []string{"pam_initgroups_scheme = always", "pam_initgroups_scheme = no_session"}},
		{name: "refuse-renew-without-pam-section", policy: "renew", conf: base + "[sudo]\n", wantFail: true},
		{name: "refuse-two-pam-sections", policy: "renew", conf: base + pamEmpty + "[pam]\n", wantFail: true},
		// The three preflight lines the cases above do not reach. Each conf is
		// otherwise valid for `renew` (one [pam], no other violation), so the
		// named assertion is the only line that can refuse it.
		{name: "refuse-two-domains", policy: "renew", conf: base + "[domain/second.example.test]\nid_provider = ipa\nipa_domain = second.example.test\naccess_provider = ipa\n\n" + pamEmpty, wantFail: true,
			wantAssertion: `regex_findall('(?m)^\\[domain/')`},
		{name: "refuse-access-provider-not-ipa", policy: "renew", conf: strings.Replace(base, "access_provider = ipa", "access_provider = permit", 1) + pamEmpty, wantFail: true,
			wantAssertion: `search('(?m)^access_provider`},
		{name: "refuse-two-warning-lines", policy: "renew", conf: strings.Replace(base, "access_provider = ipa\n", "access_provider = ipa\npwd_expiration_warning = 7\npwd_expiration_warning = 14\n", 1) + pamEmpty, wantFail: true,
			wantAssertion: `regex_findall('(?m)^pwd_expiration_warning`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conf := filepath.Join(dir, "sssd.conf")
			if err := os.WriteFile(conf, []byte(tc.conf), 0600); err != nil {
				t.Fatal(err)
			}
			withPath := func(tk *pwexpiryTask) map[string]any {
				cp := map[string]any{}
				for k, v := range tk.Raw {
					cp[k] = v
				}
				delete(cp, "tags")
				if m, ok := cp["ansible.builtin.lineinfile"].(map[string]any); ok {
					m2 := map[string]any{}
					for k, v := range m {
						m2[k] = v
					}
					m2["path"] = conf
					cp["ansible.builtin.lineinfile"] = m2
				}
				return cp
			}
			plain := func(tk *pwexpiryTask) map[string]any {
				cp := map[string]any{}
				for k, v := range tk.Raw {
					cp[k] = v
				}
				delete(cp, "tags")
				return cp
			}
			// the real preflight reads the slurp register; it is not in the
			// block's own task list as a separate dependency, so build it here
			snapshot := map[string]any{
				"name":                  "snapshot",
				"ansible.builtin.slurp": map[string]any{"src": conf},
				"register":              "ipa_pwexpiry_conf_before",
			}
			play := map[string]any{
				"hosts": "localhost", "connection": "local", "gather_facts": false,
				"tasks": []any{plain(compute), snapshot, plain(preflight), withPath(setOrder), withPath(setWarn), withPath(setScheme), withPath(unsetScheme)},
			}
			data, err := yaml.Marshal([]any{play})
			if err != nil {
				t.Fatal(err)
			}
			pb := filepath.Join(dir, "play.yml")
			if err := os.WriteFile(pb, data, 0600); err != nil {
				t.Fatal(err)
			}
			vars, _ := json.Marshal(map[string]any{"freeipa_client_pwexpiry_policy": tc.policy, "freeipa_client_pwexpiry_warning_days_raw": "14"})
			run := func() (string, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, ansible, "-i", "localhost,", pb, "-e", string(vars))
				cmd.Env = append(os.Environ(), "ANSIBLE_LOCAL_TEMP="+dir, "ANSIBLE_REMOTE_TEMP="+dir, "ANSIBLE_CACHE_PLUGIN=memory", "ANSIBLE_RETRY_FILES_ENABLED=0")
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			out, err := run()
			after, rerr := os.ReadFile(conf)
			if rerr != nil {
				t.Fatal(rerr)
			}
			var got []string
			for _, l := range strings.Split(string(after), "\n") {
				if strings.HasPrefix(l, "pam_initgroups_scheme") {
					got = append(got, l)
				}
			}
			if tc.wantFail {
				if err == nil || !strings.Contains(out, "not in a shape this playbook edits safely") {
					t.Fatalf("the preflight must refuse this conf before any change: err=%v\n%s", err, out)
				}
				if string(after) != tc.conf {
					t.Errorf("a refused run changed sssd.conf:\n%s", after)
				}
				if tc.wantAssertion != "" {
					// ansible prints the condition that evaluated false on one
					// `"assertion": "..."` line; the shared fail_msg cannot tell
					// the preflight lines apart, so check which one fired.
					var line string
					for _, l := range strings.Split(out, "\n") {
						if strings.Contains(l, `"assertion":`) {
							line = l
							break
						}
					}
					if !strings.Contains(line, tc.wantAssertion) {
						t.Errorf("the refusal must come from the preflight line containing %s, got %q\n%s", tc.wantAssertion, line, out)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("policy tasks failed: %v\n%s", err, out)
			}
			if strings.Join(got, "|") != strings.Join(tc.wantScheme, "|") {
				t.Errorf("pam_initgroups_scheme lines = %q, want %q\n%s", got, tc.wantScheme, after)
			}
			if tc.policy == "renew" {
				// directly after [pam], inside that section
				pam := regexp.MustCompile(`(?m)^\[pam\]\npam_initgroups_scheme = always\n`)
				if !pam.Match(after) {
					t.Errorf("the line must sit right after [pam]:\n%s", after)
				}
			}
			// a second run must change nothing
			first := string(after)
			out2, err := run()
			if err != nil {
				t.Fatalf("second run failed: %v\n%s", err, out2)
			}
			if !strings.Contains(out2, "changed=0") {
				t.Errorf("second run must report changed=0:\n%s", out2)
			}
			again, _ := os.ReadFile(conf)
			if string(again) != first {
				t.Errorf("second run changed sssd.conf:\n%s", again)
			}
		})
	}
}

// A12: the HA evidence chain needs the primary, then the replica, then the
// fixture accounts, then the client; the topology must use the production
// role-group names (the client reads its server pool from them) and the chain
// must not pin the SSSD policy.
func TestRegression_FreeipaClientPwexpiryHAChain(t *testing.T) {
	topo, err := os.ReadFile("../../docs/topologies/freeipa-client-pwexpiry-ha-topology.yaml")
	if err != nil {
		t.Fatalf("read topology: %v", err)
	}
	for _, g := range []string{"[freeipa-server]", "[freeipa-server-replica]", "[freeipa-client]"} {
		if !strings.Contains(string(topo), g) {
			t.Errorf("topology must declare groups: %s", g)
		}
	}
	raw, err := os.ReadFile("../../playbooks/test/freeipa-client-pwexpiry-ha-chain.yml")
	if err != nil {
		t.Fatalf("read chain: %v", err)
	}
	src := string(raw)
	last := -1
	for _, want := range []string{
		"../apply/freeipa-server-apply.yml",
		"../apply/freeipa-server-replica-apply.yml",
		"fixtures/freeipa-client-fixtures.yml",
		"fixtures/freeipa-client-pwexpiry-fixtures.yml",
		"../apply/freeipa-client-apply.yml",
	} {
		i := strings.Index(src, "import_playbook: "+want)
		if i < 0 {
			t.Fatalf("chain must import %s", want)
		}
		if i < last {
			t.Errorf("%s is imported out of order", want)
		}
		last = i
	}
	if strings.Contains(src, "password_expiry_policy:") {
		t.Error("the chain must not pin the SSSD policy")
	}
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func findInList(list any, name string) (map[string]any, bool) {
	l, _ := list.([]any)
	for _, it := range l {
		if m, ok := it.(map[string]any); ok {
			if n, _ := m["name"].(string); n == name {
				return m, true
			}
		}
	}
	return nil, false
}

// TestRegression_FreeipaClientPwexpiryFixtures locks the C15-C17 fixture
// playbook: accounts are created only by the canonical user fixture (AGENTS.md
// §4.1), the states are made on FreeIPA directly (no roster), the admin
// password goes in on stdin, and the changed signal is an exact match -
// 'UNCHANGED' contains 'CHANGED', which made every re-run report changed.
func TestRegression_FreeipaClientPwexpiryFixtures(t *testing.T) {
	const path = "../../playbooks/test/fixtures/freeipa-client-pwexpiry-fixtures.yml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	for _, user := range []string{"pilot-pwexpired", "pilot-pwvalid", "pilot-pwnear", "pilot-nopw", "pilot-pwchange", "pilot-pwrefuse", "pilot-pwdisabled", "pilot-pwprincexp", "pilot-pwhbacdeny"} {
		if strings.Count(src, "ipa_fixture_user: "+user) != 1 {
			t.Errorf("%s must be created by exactly one import of freeipa-client-fixtures.yml", user)
		}
	}
	if got := strings.Count(src, "import_playbook: freeipa-client-fixtures.yml"); got != 9 {
		t.Errorf("want 9 imports of the canonical user fixture, got %d", got)
	}
	// Only pilot-pwchange (A04, checks sudo after the change) keeps the pilot-all
	// rule; the pilot-all rule is !authenticate, so no other account may get it.
	if got := strings.Count(src, "ipa_fixture_manage_sudorule: false"); got != 8 {
		t.Errorf("eight imports must set ipa_fixture_manage_sudorule: false (all but pilot-pwchange), got %d", got)
	}
	if got := strings.Count(src, "ipa_fixture_user_ssh_public_key: \"{{ pwexpiry_probe_ssh_public_key | default('') }}\""); got != 9 {
		t.Errorf("every import must take its SSH public key from pwexpiry_probe_ssh_public_key, got %d", got)
	}
	// The live-test accounts must stay out of the password-state loop: C15-C17
	// pin the four state accounts, and A04/A05 own their accounts' passwords.
	for _, user := range []string{"pilot-pwchange", "pilot-pwrefuse"} {
		if strings.Contains(src, "{name: "+user) {
			t.Errorf("%s must not be in pwexpiry_fixture_users", user)
		}
	}
	if strings.Contains(src, "ipa user-add") {
		t.Error("do not hand-roll `ipa user-add`; go through freeipa-client-fixtures.yml")
	}
	for _, want := range []string{"user-mod \"$u\" --random", "--password-expiration=", "changed=$(stamp krbLastPwdChange)", "[ \"$expires\" -gt \"$changed\" ]", "stdin: \"{{ ipa_admin_password }}\"", "== 'CHANGED'"} {
		if !strings.Contains(src, want) {
			t.Errorf("fixture playbook must contain %q", want)
		}
	}
	if strings.Contains(src, "'CHANGED' in") {
		t.Error("changed_when must compare for equality: 'UNCHANGED' contains 'CHANGED'")
	}
	if strings.Contains(src, "freeipa-identity-apply") {
		t.Error("the fixture states are made directly on FreeIPA, not through the roster apply")
	}
}

// The evidence-run chain for C13-C18: the server first (the client enrolls into
// it), then the fixture accounts, then the client. The accounts must exist
// before the client first asks SSSD about them, otherwise SSSD's cached
// "no rules / no key" answer outlives the test.
func TestRegression_FreeipaClientPwexpiryChainOrder(t *testing.T) {
	const path = "../../playbooks/test/freeipa-client-pwexpiry-chain.yml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	order := []string{
		"../apply/freeipa-server-apply.yml",
		"fixtures/freeipa-client-fixtures.yml",
		"fixtures/freeipa-client-pwexpiry-fixtures.yml",
		"../apply/freeipa-client-apply.yml",
		"../apply/host-monitoring-apply.yml",
		"../apply/login-probe-apply.yml",
		"fixtures/login-probe-fixtures.yml",
		"fixtures/freeipa-client-pwexpiry-canary.yml",
	}
	last := -1
	for _, want := range order {
		i := strings.Index(src, "import_playbook: "+want)
		if i < 0 {
			t.Fatalf("chain must import %s", want)
		}
		if i < last {
			t.Errorf("%s is imported out of order", want)
		}
		last = i
	}
	if strings.Contains(src, "password_expiry_policy:") {
		t.Error("the policy is chosen by the caller with -e; the chain must not pin it")
	}
}

// A07: under warn/renew an account that never had a password is refused (C17),
// so the login-probe canary needs a throwaway password whose expiry is far in
// the future. The password is random, never printed, and set only when absent.
func TestRegression_FreeipaClientPwexpiryCanaryFixture(t *testing.T) {
	const path = "../../playbooks/test/fixtures/freeipa-client-pwexpiry-canary.yml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	for _, want := range []string{"user-mod \"$u\" --random", "--password-expiration=", "changed=$(stamp krbLastPwdChange)", "[ \"$expires\" -gt \"$changed\" ]", "stdin: \"{{ ipa_admin_password }}\"", "== 'CHANGED'", "login_probe_user | default('pilot-login-canary')", "freeipa-private-ccache-open.yml", "freeipa-private-ccache-close.yml"} {
		if !strings.Contains(src, want) {
			t.Errorf("canary fixture must contain %q", want)
		}
	}
	if strings.Contains(src, "'CHANGED' in") || strings.Contains(src, "ipa user-add") || strings.Contains(src, "sudorule") {
		t.Error("canary fixture must not create users, grant sudo, or use a substring changed check")
	}
}

// A10: the live test of the password-expiry policy on gateway, directory and
// transport-target hosts needs one topology with all three plus the session
// store and the isolated workstation. The chain must import the transport chain
// before the directory (the directory needs the gateway scope hostgroups). The
// chain must not pin the SSSD policy, so the control without it uses the same
// chain; the topology's documented command passes `renew` with the hosts in
// their real groups, which the freeipa-client gate must accept
// (TestRegression_FreeipaClientPwexpiryInputGateRuns).
func TestRegression_FreeipaClientPwexpiryA10Chain(t *testing.T) {
	topo, err := os.ReadFile("../../docs/topologies/freeipa-client-pwexpiry-a10-topology.yaml")
	if err != nil {
		t.Fatalf("read topology: %v", err)
	}
	for _, g := range []string{
		"freeipa-server", "freeipa-client", "pilot-access-gateway", "pilot-access-directory",
		"pilot-access-target-policy", "pilot-session-store", "pilot-transport-workstation",
	} {
		if !strings.Contains(string(topo), g) {
			t.Errorf("topology must declare the group %s", g)
		}
	}
	raw, err := os.ReadFile("../../playbooks/test/freeipa-client-pwexpiry-a10-chain.yml")
	if err != nil {
		t.Fatalf("read chain: %v", err)
	}
	src := string(raw)
	first := strings.Index(src, "import_playbook: pilot-access-transport-e2e.yml")
	second := strings.Index(src, "import_playbook: ../apply/pilot-access-directory-apply.yml")
	if first < 0 || second < 0 || first > second {
		t.Errorf("chain must import the transport chain, then the directory (got %d, %d)", first, second)
	}
	if strings.Contains(src, "password_expiry_policy:") {
		t.Error("the chain must not pin the SSSD policy")
	}
	for _, want := range []string{
		"-e freeipa_client_sssd_password_expiry_policy=renew",
		"--verify docs/verification/freeipa-client.md=freeipa-client",
	} {
		if !strings.Contains(string(topo), want) {
			t.Errorf("the topology's documented run must contain %q", want)
		}
	}
}

// The input gate of the password-expiry policy, run for real: the values it
// accepts, the values it refuses, and the policy-to-sssd.conf mapping. The
// structural test above only sees that substrings occur in `that:` (#285).
func TestRegression_FreeipaClientPwexpiryInputGateRuns(t *testing.T) {
	ansible, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook unavailable")
	}
	pre, _ := loadPwexpiryPlay(t)
	var tasks []any
	for _, name := range []string{
		"FreeIPA client — resolve the SSSD password-expiry policy inputs",
		"Gate: SSSD password-expiry policy inputs",
		"FreeIPA client — compute the SSSD ipa_access_order value for the policy",
	} {
		tk := pwexpiryFind(pre, name)
		if tk == nil {
			t.Fatalf("pre_task %q not found", name)
		}
		tasks = append(tasks, tk.Raw)
	}
	tasks = append(tasks, map[string]any{
		"name": "report",
		"ansible.builtin.debug": map[string]any{
			"msg": "RESULT[{{ freeipa_client_pwexpiry_access_order | default('') }}|{{ freeipa_client_pwexpiry_warning_days | default('') }}|{{ freeipa_client_pwexpiry_initgr_scheme | default('') }}]",
		},
		"tags": []any{"always"},
	})

	const (
		renew = "RESULT[expire, pwd_expire_policy_renew|14|always]"
		warn  = "RESULT[expire, pwd_expire_policy_warn|14|]"
	)
	cases := []struct {
		name, group, policy, days, distro, version string
		want                                       string // "" = the gate must refuse
	}{
		{name: "unset", want: "RESULT[||]"},
		{name: "unset-on-22.04", version: "22.04", want: "RESULT[||]"},
		{name: "renew-plain-client", policy: "renew", want: renew},
		{name: "renew-gateway", group: "pilot-access-gateway", policy: "renew", want: renew},
		{name: "renew-directory", group: "pilot-access-directory", policy: "renew", want: renew},
		{name: "renew-target-policy", group: "pilot-access-target-policy", policy: "renew", want: renew},
		{name: "warn", policy: "warn", want: warn},
		{name: "off", policy: "off", want: "RESULT[expire|14|]"},
		{name: "days-30", policy: "renew", days: "30", want: "RESULT[expire, pwd_expire_policy_renew|30|always]"},
		{name: "refuse-days-31", policy: "renew", days: "31"},
		{name: "refuse-days-0", policy: "renew", days: "0"},
		{name: "refuse-unknown-value", policy: "reject"},
		{name: "refuse-22.04", policy: "renew", version: "22.04"},
		{name: "refuse-22.04-gateway", group: "pilot-access-gateway", policy: "renew", version: "22.04"},
		{name: "refuse-el9", policy: "warn", distro: "AlmaLinux", version: "24.04"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			data, err := yaml.Marshal([]any{map[string]any{
				"hosts": "freeipa-client", "connection": "local", "gather_facts": false, "tasks": tasks,
			}})
			if err != nil {
				t.Fatal(err)
			}
			pb := filepath.Join(dir, "play.yml")
			if err := os.WriteFile(pb, data, 0o600); err != nil {
				t.Fatal(err)
			}
			inv := "[freeipa-client]\nh1\n"
			if tc.group != "" {
				inv += "[" + tc.group + "]\nh1\n"
			}
			invPath := filepath.Join(dir, "hosts.ini")
			if err := os.WriteFile(invPath, []byte(inv), 0o600); err != nil {
				t.Fatal(err)
			}
			vars := map[string]any{"ansible_distribution": "Ubuntu", "ansible_distribution_version": "24.04"}
			if tc.distro != "" {
				vars["ansible_distribution"] = tc.distro
			}
			if tc.version != "" {
				vars["ansible_distribution_version"] = tc.version
			}
			if tc.policy != "" {
				vars["freeipa_client_sssd_password_expiry_policy"] = tc.policy
			}
			if tc.days != "" {
				vars["freeipa_client_sssd_password_expiry_warning_days"] = tc.days
			}
			extra, err := json.Marshal(vars)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, ansible, "-i", invPath, pb, "-e", string(extra))
			cmd.Env = append(os.Environ(), "ANSIBLE_LOCAL_TEMP="+dir, "ANSIBLE_REMOTE_TEMP="+dir, "ANSIBLE_CACHE_PLUGIN=memory", "ANSIBLE_RETRY_FILES_ENABLED=0")
			raw, err := cmd.CombinedOutput()
			out := string(raw)
			if tc.want == "" {
				if err == nil || !strings.Contains(out, "freeipa_client_sssd_password_expiry_policy") || strings.Contains(out, "RESULT[") {
					t.Fatalf("the gate must refuse this input: err=%v\n%s", err, out)
				}
				return
			}
			if err != nil || !strings.Contains(out, tc.want) {
				t.Fatalf("want %s, err=%v\n%s", tc.want, err, out)
			}
		})
	}
}

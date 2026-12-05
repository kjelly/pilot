// drift.go implements spec.md v3.1 §12's one-shot drift inspection. It
// probes live FreeIPA state via playbooks/check/freeipa-access-drift-probe.yml
// (read-only, never mutates) and diffs it against the same desired state
// internal/inventory's compilers already produce for apply (§18).
//
// Scope (see that playbook's header comment): this covers existence/
// orphan drift for compiled HBAC/sudo grants (§12.2/§12.3's orphan
// bullet), and native-attribute value drift for account expiration
// (§12.5) and authentication indicators (§12.4) — the two axes v3.1
// phases 1/3 built desired-state compilers for. Full subject/target/
// service attribute drift for HBAC/sudo rules (§12.1, and §12.2/§12.3's
// "subject/target mutation" bullets) is NOT covered here — it would need
// a full FreeIPA CLI `--raw` attribute parse whose exact field format
// this delivery had no live FreeIPA target to confirm; see that
// playbook's header comment for the reasoning. That remains open
// follow-up work, not a silently-dropped requirement. IncludeIdentityObjects
// additionally probes canonical users/groups through the shared apply
// normalization and a credential-free RPC projection (identity_objects.go).
package accessgrants

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/identitylock"
	"github.com/kjelly/pilot/internal/inventory"
)

// DriftProbePlaybook is the read-only check playbook DriftProbe invokes.
const DriftProbePlaybook = "playbooks/check/freeipa-access-drift-probe.yml"

// DefaultDriftTargetGroup is the inventory group DriftProbe targets when the
// operator gives no TargetGroup. It equals the probe playbook's own
// `hosts: "{{ target_group | default('freeipa-server') }}"` default
// (TestDriftTargetGroupDefaultMatchesPlaybook locks the two together). Pilot
// passes it explicitly instead of relying on the playbook default: the vault
// vars file is a whole `-e @file`, and a target_group key in it (valid for
// other playbooks) would otherwise decide which hosts the probe contacts.
const DefaultDriftTargetGroup = "freeipa-server"

// pilotGrantHBACPrefix/pilotGrantSudoPrefix identify Pilot's own compiled-
// rule namespace (internal/inventory's CompiledLoginRuleName/
// CompiledSudoRuleName) — the only live rules an orphan check may ever
// flag, per §13.1's ownership boundary. A hand-authored static rule never
// starts with these prefixes and is never touched here.
const (
	pilotGrantHBACPrefix = inventory.CompiledLoginRulePrefix
	pilotGrantSudoPrefix = "pilot-grant-sudo-"
)

// LivePasswordPolicy is one group's live `ipa pwpolicy-show --raw` state,
// in the same units CompiledPasswordPolicy already compiles to (spec.md
// v3.2 §7/§12). Exists is false when the group has no password policy at
// all live — every other field is then meaningless and callers must not
// read them.
type LivePasswordPolicy struct {
	Exists                     bool `json:"exists"`
	Priority                   *int `json:"priority,omitempty"`
	MinLength                  *int `json:"min_length,omitempty"`
	HistorySize                *int `json:"history_size,omitempty"`
	MaxLifeDays                *int `json:"max_life_days,omitempty"`
	MinLifeHours               *int `json:"min_life_hours,omitempty"`
	LockoutMaxFailures         *int `json:"lockout_max_failures,omitempty"`
	LockoutFailureResetSeconds *int `json:"lockout_failure_reset_seconds,omitempty"`
	LockoutDurationSeconds     *int `json:"lockout_duration_seconds,omitempty"`
}

// LiveState is freeipa-access-drift-probe.yml's parsed result — real
// FreeIPA state at probe time, for internal/inventory's desired state to
// be diffed against.
type LiveState struct {
	IdentityObjects *IdentityObjects              `json:"identity_objects"`
	SchemaVersion   int                           `json:"schema_version"`
	LiveHBACNames   []string                      `json:"live_hbac_names"`
	LiveSudoNames   []string                      `json:"live_sudo_names"`
	HBACExists      map[string]bool               `json:"hbac_exists"`
	SudoExists      map[string]bool               `json:"sudo_exists"`
	UserExpiration  map[string]string             `json:"user_expiration"`
	HostAuthInd     map[string][]string           `json:"host_auth_ind"`
	UserAuthType    map[string][]string           `json:"user_auth_type"`
	PasswordPolicy  map[string]LivePasswordPolicy `json:"password_policy"`
}

// DriftProbeOptions configures a single live-state probe.
type DriftProbeOptions struct {
	// IncludeIdentityObjects enables the staged users/groups observer.
	IncludeIdentityObjects bool
	// RosterFile and Inventory are required. RosterFile MUST have already
	// passed inventory.ValidateRosterFile.
	RosterFile string
	Inventory  string

	// Playbook overrides DriftProbePlaybook.
	Playbook string
	// VaultPasswordFile is required when RosterFile or VarsFile is
	// ansible-vault encrypted.
	VaultPasswordFile string
	// VarsFile is the operator's vault vars file (conventionally
	// <inventory dir>/.vault/main.yaml). It is handed to ansible-playbook
	// only as `-e @<file>`, never read here, so the probe sees
	// ipa_admin_password the way freeipa-identity-apply.yml does: vault
	// first, roster fallback. Empty passes nothing and the probe falls back
	// to the roster's freeipa.admin.password alone.
	VarsFile string
	// TargetGroup overrides the host-targeting group; empty means
	// DefaultDriftTargetGroup ("freeipa-server"), always passed to the probe
	// so a vault vars file cannot decide it.
	TargetGroup string

	// HBACNames/SudoNames/Users/Hosts/PasswordPolicyGroups are the
	// desired-state identifiers to probe existence/value for — the
	// caller (DriftOnce) derives these from internal/inventory's
	// compilers before calling DriftProbe.
	HBACNames            []string
	SudoNames            []string
	Users                []string
	PasswordPolicyGroups []string
	Hosts                []string

	// Now is the injected clock DriftOnce evaluates grant lifecycle
	// against when building the desired plan. Zero selects time.Now().
	Now time.Time

	// StateDir enables audit-event recording (§15). Empty skips it
	// entirely, same convention as ReconcileOptions.StateDir.
	StateDir string

	// Runner overrides the ansible.Runner used to run the probe. nil
	// selects a production ansible.NewRunner().
	Runner playbookRunner
}

// driftProbeEnv pins the output format the failure extraction
// (summarizeAnsibleFailure) was written against: the default stdout callback,
// JSON result payloads and no colour codes. Environment variables outrank
// ansible.cfg, and exec.Cmd keeps the LAST value of a repeated variable, so
// these override whatever the operator's shell or ansible.cfg selected
// (ANSIBLE_STDOUT_CALLBACK=minimal|json|oneline..., ANSIBLE_FORCE_COLOR=1,
// callback result_format=yaml), any of which hid the gate message (issue #179).
var driftProbeEnv = []string{
	"ANSIBLE_STDOUT_CALLBACK=default",
	"ANSIBLE_CALLBACK_RESULT_FORMAT=json",
	"ANSIBLE_NOCOLOR=1",
	"ANSIBLE_FORCE_COLOR=0",
}

// extraEnvRunner is the optional capability of a playbookRunner (satisfied by
// *ansible.Runner) to run once with extra environment variables.
type extraEnvRunner interface {
	RunWithExtraEnv(ctx context.Context, extraEnv []string, args ...string) (*ansible.Result, error)
}

// runProbe runs the probe playbook under driftProbeEnv when the runner can
// take per-call environment, and plainly otherwise (test fakes).
func runProbe(ctx context.Context, runner playbookRunner, args []string) (*ansible.Result, error) {
	if r, ok := runner.(extraEnvRunner); ok {
		return r.RunWithExtraEnv(ctx, driftProbeEnv, args...)
	}
	return runner.Run(ctx, args...)
}

// DriftProbe runs DriftProbePlaybook and returns the parsed live state. It
// never mutates FreeIPA.
func DriftProbe(ctx context.Context, opts DriftProbeOptions) (LiveState, error) {
	if opts.RosterFile == "" {
		return LiveState{}, fmt.Errorf("accessgrants: roster file is required")
	}
	if opts.Inventory == "" {
		return LiveState{}, fmt.Errorf("accessgrants: inventory is required")
	}
	playbook := opts.Playbook
	if playbook == "" {
		playbook = DriftProbePlaybook
	}

	absRosterFile, err := filepath.Abs(opts.RosterFile)
	if err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: resolve roster file path: %w", err)
	}

	outputFile, err := os.CreateTemp("", "pilot-access-drift-output-*.json")
	if err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: create drift-probe output file: %w", err)
	}
	outputPath := outputFile.Name()
	_ = outputFile.Close()
	defer os.Remove(outputPath)

	extraVars := map[string]any{
		"pilot_drift_identity_objects":       opts.IncludeIdentityObjects,
		"freeipa_roster_file":                absRosterFile,
		"pilot_drift_output":                 outputPath,
		"pilot_drift_hbac_names":             emptyOr(opts.HBACNames),
		"pilot_drift_sudo_names":             emptyOr(opts.SudoNames),
		"pilot_drift_users":                  emptyOr(opts.Users),
		"pilot_drift_hosts":                  emptyOr(opts.Hosts),
		"pilot_drift_password_policy_groups": emptyOr(opts.PasswordPolicyGroups),
	}
	// Always emitted, never left to the playbook default: the vault vars file
	// precedes this file, but a key this file does not set is not overridden,
	// so an omitted target_group would be the vault's value.
	extraVars["target_group"] = DefaultDriftTargetGroup
	if opts.TargetGroup != "" {
		extraVars["target_group"] = opts.TargetGroup
	}
	extraVarsFile, err := os.CreateTemp("", "pilot-access-drift-vars-*.json")
	if err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: create drift-probe extra-vars file: %w", err)
	}
	extraVarsPath := extraVarsFile.Name()
	defer os.Remove(extraVarsPath)
	if err := json.NewEncoder(extraVarsFile).Encode(extraVars); err != nil {
		_ = extraVarsFile.Close()
		return LiveState{}, fmt.Errorf("accessgrants: encode drift-probe extra-vars: %w", err)
	}
	if err := extraVarsFile.Close(); err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: write drift-probe extra-vars: %w", err)
	}

	// The vault vars file comes first: Ansible gives the last -e precedence,
	// and freeipa_roster_file/pilot_drift_*/target_group are Pilot's own
	// decisions, which a key in the vault file must not replace.
	args := []string{playbook, "-i", opts.Inventory}
	if opts.VarsFile != "" {
		absVarsFile, err := filepath.Abs(opts.VarsFile)
		if err != nil {
			return LiveState{}, fmt.Errorf("accessgrants: resolve vars file path: %w", err)
		}
		args = append(args, "-e", "@"+absVarsFile)
	}
	args = append(args, "-e", "@"+extraVarsPath)
	if opts.VaultPasswordFile != "" {
		args = append(args, "--vault-password-file", opts.VaultPasswordFile)
	}

	runner := opts.Runner
	if runner == nil {
		runner = ansible.NewRunner()
	}
	result, err := runProbe(ctx, runner, args)
	if err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: drift-probe playbook did not run: %w", err)
	}
	if result.ExitCode != 0 {
		// Never embed ansible's output or message text: with a vault vars
		// file in play it can quote or expand the file (issue #179, see
		// probe_failure.go); only pilot's own fixed wording is returned.
		detail := summarizeAnsibleFailure(result.Stdout, result.Stderr, opts.VarsFile)
		if detail == "" {
			detail = "no recognisable failure message in ansible's output; run the probe playbook directly for detail"
		}
		return LiveState{}, fmt.Errorf("accessgrants: drift-probe playbook exited %d: %s", result.ExitCode, detail)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: read drift-probe result: %w", err)
	}
	var live LiveState
	if err := json.Unmarshal(data, &live); err != nil {
		return LiveState{}, fmt.Errorf("accessgrants: malformed drift-probe result JSON: %w", err)
	}
	if live.SchemaVersion != 1 {
		return LiveState{}, fmt.Errorf("accessgrants: unsupported drift-probe schema_version %d", live.SchemaVersion)
	}
	return live, nil
}

// DriftItem is one detected mismatch between desired and live state.
type DriftItem struct {
	// Action distinguishes mutation from report-only unmanaged objects.
	Action string `json:",omitempty"`
	// Category is one of: hbac_orphan, sudo_orphan, hbac_missing,
	// sudo_missing, hbac_should_be_absent, account_expiration,
	// auth_indicator.
	Category string
	// Name is the compiled rule name, username, or hostname the drift
	// concerns.
	Name string
	// Detail is a human-readable description of the mismatch.
	Detail string
}

// DriftReport is every DriftItem a single drift pass found.
type DriftReport struct {
	Items []DriftItem
}

// Empty reports whether no drift was found.
func (r DriftReport) Empty() bool { return len(r.Items) == 0 }

// CountByCategory returns how many DriftItems fall in each category —
// spec.md §16.1's per-category drift counts for `pilot access health`.
func (r DriftReport) CountByCategory() map[string]int {
	out := map[string]int{}
	for _, item := range r.Items {
		out[item.Category]++
	}
	return out
}

// ComputeDrift diffs desired compiled state against live, per this file's
// documented scope. desiredHBAC/desiredSudo are Present==true entries a
// caller wants to exist; desiredAbsentStaticHBAC is spec.md's HBAC-
// deletion-lifecycle §14 addition — hand-authored roster hbac.rules[]
// entries with state: absent, which the reconciler should have deleted
// live via `ipa hbacrule-del` — flagged as hbac_should_be_absent if a
// probed name still exists. live is DriftProbe's result for the SAME set
// of names/users/hosts the caller asked DriftProbeOptions to probe — a
// name this function was never asked to probe is invisible to it except
// via the orphan check, which uses live.LiveHBACNames/LiveSudoNames
// independently of what was probed.
func ComputeDrift(desiredHBAC []inventory.CompiledHBACRule, desiredSudo []inventory.CompiledSudoRule, desiredAuth []inventory.CompiledAuthPolicyHost, desiredAccounts []inventory.CompiledAccountExpiration, desiredPasswordPolicies []inventory.CompiledPasswordPolicy, desiredUserAuthTypes []inventory.CompiledUserAuthType, desiredAbsentStaticHBAC []string, live LiveState) DriftReport {
	var items []DriftItem

	desiredHBACNames := map[string]bool{}
	for _, r := range desiredHBAC {
		if r.Present {
			desiredHBACNames[r.Name] = true
			if !live.HBACExists[r.Name] {
				items = append(items, DriftItem{Category: "hbac_missing", Name: r.Name, Detail: "desired compiled HBAC rule does not exist live"})
			}
		}
	}
	for _, name := range live.LiveHBACNames {
		if strings.HasPrefix(name, pilotGrantHBACPrefix) && !desiredHBACNames[name] {
			items = append(items, DriftItem{Category: "hbac_orphan", Name: name, Detail: "Pilot-managed HBAC rule exists live but no current grant compiles to it"})
		}
	}
	// hbac_should_be_absent covers a different object than hbac_orphan
	// above: a hand-authored static hbac.rules[] entry the roster itself
	// declares state: absent (never an unmanaged rule Pilot has no
	// opinion on — see §4.2's "never prune unknown rules" principle,
	// which is why this only ever checks names the roster explicitly
	// listed, not every live.LiveHBACNames entry).
	for _, name := range desiredAbsentStaticHBAC {
		if live.HBACExists[name] {
			items = append(items, DriftItem{Category: "hbac_should_be_absent", Name: name, Detail: "static roster HBAC rule is declared absent but still exists in FreeIPA"})
		}
	}

	desiredSudoNames := map[string]bool{}
	for _, r := range desiredSudo {
		if r.Present {
			desiredSudoNames[r.Name] = true
			if !live.SudoExists[r.Name] {
				items = append(items, DriftItem{Category: "sudo_missing", Name: r.Name, Detail: "desired compiled sudo rule does not exist live"})
			}
		}
	}
	for _, name := range live.LiveSudoNames {
		if strings.HasPrefix(name, pilotGrantSudoPrefix) && !desiredSudoNames[name] {
			items = append(items, DriftItem{Category: "sudo_orphan", Name: name, Detail: "Pilot-managed sudo rule exists live but no current grant compiles to it"})
		}
	}

	for _, a := range desiredAccounts {
		want := ""
		if a.Present {
			want = a.Expiration
		}
		got := live.UserExpiration[a.User]
		if want != got {
			items = append(items, DriftItem{Category: "account_expiration", Name: a.User, Detail: fmt.Sprintf("desired krbPrincipalExpiration %q, live %q", orEmptyLabel(want), orEmptyLabel(got))})
		}
	}

	for _, h := range desiredAuth {
		want := append([]string{}, h.Indicators...)
		sort.Strings(want)
		got := append([]string{}, live.HostAuthInd[h.Host]...)
		sort.Strings(got)
		if !stringSlicesEqual(want, got) {
			items = append(items, DriftItem{Category: "auth_indicator", Name: h.Host, Detail: fmt.Sprintf("desired krbPrincipalAuthInd %v, live %v", want, got)})
		}
	}

	for _, a := range desiredUserAuthTypes {
		want := append([]string{}, a.Allowed...)
		sort.Strings(want)
		got := append([]string{}, live.UserAuthType[a.User]...)
		sort.Strings(got)
		if !stringSlicesEqual(want, got) {
			items = append(items, DriftItem{Category: "user_auth_type", Name: a.User, Detail: fmt.Sprintf("desired ipaUserAuthType %v, live %v", want, got)})
		}
	}

	for _, p := range desiredPasswordPolicies {
		got := live.PasswordPolicy[p.Group]
		if p.State == "absent" {
			if got.Exists {
				items = append(items, DriftItem{Category: "password_policy_orphan", Name: p.Group, Detail: "password_policy is state: absent but a live group password policy still exists"})
			}
			continue
		}
		if !got.Exists {
			items = append(items, DriftItem{Category: "password_policy_missing", Name: p.Group, Detail: "desired group password policy does not exist live"})
			continue
		}
		for _, mismatch := range comparePasswordPolicyFields(p, got) {
			items = append(items, DriftItem{Category: "password_policy_field", Name: p.Group, Detail: mismatch})
		}
	}

	return DriftReport{Items: items}
}

// comparePasswordPolicyFields compares only the fields desired actually
// configures — a field desired leaves unset carries no Pilot opinion, so
// its live value (whatever it is) is never reported as drift.
func comparePasswordPolicyFields(desired inventory.CompiledPasswordPolicy, got LivePasswordPolicy) []string {
	var out []string
	check := func(field string, want, have *int) {
		if want == nil {
			return
		}
		if have == nil || *want != *have {
			out = append(out, fmt.Sprintf("%s: desired %s, live %s", field, intPtrLabel(want), intPtrLabel(have)))
		}
	}
	check("priority", desired.Priority, got.Priority)
	check("min_length", desired.MinLength, got.MinLength)
	check("history_size", desired.HistorySize, got.HistorySize)
	check("max_life_days", desired.MaxLifeDays, got.MaxLifeDays)
	check("min_life_hours", desired.MinLifeHours, got.MinLifeHours)
	check("lockout_max_failures", desired.LockoutMaxFailures, got.LockoutMaxFailures)
	check("lockout_failure_reset_seconds", desired.LockoutFailureResetSeconds, got.LockoutFailureResetSeconds)
	check("lockout_duration_seconds", desired.LockoutDurationSeconds, got.LockoutDurationSeconds)
	return out
}

func intPtrLabel(p *int) string {
	if p == nil {
		return "(unset)"
	}
	return fmt.Sprintf("%d", *p)
}

func orEmptyLabel(s string) string {
	if s == "" {
		return "(unset)"
	}
	return s
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// staticAbsentHBACRuleNames reads roster hbac.rules[] entries whose state
// is absent — spec.md's HBAC-deletion-lifecycle §6.1's ipa_hbac_rules_absent
// normalize, mirrored here for drift's read-only purposes. allow_all can
// never legitimately reach this list (roster_validate.go's checkHBAC
// rejects it at the Go-validator layer before a roster with it ever
// passes ValidateRosterFile), so no special-case exclusion is needed.
func staticAbsentHBACRuleNames(rosterFile string) ([]string, error) {
	names, err := inventory.RosterHBACRuleNames(rosterFile)
	if err != nil {
		return nil, err
	}
	var absent []string
	for _, name := range names {
		rule, found, err := inventory.RosterHBACRule(rosterFile, name)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		state, _ := rule["state"].(string)
		if state == "absent" {
			absent = append(absent, name)
		}
	}
	return absent, nil
}

// DriftOnce is the top-level entry point `pilot access drift` uses: build
// the desired plan (same compilers §18's apply path uses), probe live
// state for exactly those names/users/hosts, and diff.
func DriftOnce(ctx context.Context, opts DriftProbeOptions) (DriftReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	plan, err := BuildPlan(opts.RosterFile, now)
	if err != nil {
		return DriftReport{}, err
	}

	probeOpts := opts
	for _, r := range plan.HBACRules {
		if r.Present {
			probeOpts.HBACNames = append(probeOpts.HBACNames, r.Name)
		}
	}
	for _, r := range plan.SudoRules {
		if r.Present {
			probeOpts.SudoNames = append(probeOpts.SudoNames, r.Name)
		}
	}
	for _, a := range plan.AccountExpirations {
		probeOpts.Users = append(probeOpts.Users, a.User)
	}
	for _, h := range plan.AuthPolicyHosts {
		probeOpts.Hosts = append(probeOpts.Hosts, h.Host)
	}
	for _, a := range plan.UserAuthTypes {
		probeOpts.Users = append(probeOpts.Users, a.User)
	}
	for _, p := range plan.PasswordPolicies {
		probeOpts.PasswordPolicyGroups = append(probeOpts.PasswordPolicyGroups, p.Group)
	}

	// BuildPlan's HBACRules are grant-COMPILED rules only (CompileGrantsFile)
	// — hand-authored roster hbac.rules[] static entries are a separate
	// object this package never compiles, so their state: absent lifecycle
	// (spec.md's HBAC-deletion-lifecycle §14) has to be read directly.
	staticAbsentHBAC, err := staticAbsentHBACRuleNames(opts.RosterFile)
	if err != nil {
		return DriftReport{}, err
	}
	probeOpts.HBACNames = append(probeOpts.HBACNames, staticAbsentHBAC...)

	live, err := DriftProbe(ctx, probeOpts)
	if err != nil {
		return DriftReport{}, err
	}
	report := ComputeDrift(plan.HBACRules, plan.SudoRules, plan.AuthPolicyHosts, plan.AccountExpirations, plan.PasswordPolicies, plan.UserAuthTypes, staticAbsentHBAC, live)
	if opts.IncludeIdentityObjects {
		if live.IdentityObjects == nil {
			return DriftReport{}, fmt.Errorf("accessgrants: identity object observation is missing")
		}
		objects, err := ComputeIdentityObjectDrift(*live.IdentityObjects)
		if err != nil {
			return DriftReport{}, err
		}
		report.Items = append(report.Items, objects...)
	}
	sortDriftItems(report.Items)

	if opts.StateDir != "" {
		if auditErr := AppendAuditEvent(opts.StateDir, AccessAuditEvent{
			Action:     AuditActionAccessDriftDetected,
			SourceKind: "static_hbac,temporary_grant,sudo_grant,auth_policy,account_policy",
			Resource:   opts.RosterFile,
			Outcome:    "success",
			Reason:     fmt.Sprintf("%d drift item(s) found", len(report.Items)),
		}); auditErr != nil {
			return report, fmt.Errorf("accessgrants: drift computed but recording the audit event failed: %w", auditErr)
		}
	}
	return report, nil
}

// RepairManaged detects drift via DriftOnce, and — only when drift was
// found — invokes ReconcileOnce to reconcile it away. §13: "repair" is
// just `pilot access reconcile`'s own convergent apply; ReconcileOnce
// already only ever touches Pilot-owned managed constructs (compiled
// grants via their pilot-grant-* namespace, and per-user/per-host roster-
// declared auth_policies/account_policies — §13.1's ownership boundary),
// so no separate narrower apply path is needed. It returns the drift
// found BEFORE repair (empty Plan/nil Result when there was none to
// repair) alongside ReconcileOnce's own result.
func RepairManaged(ctx context.Context, driftOpts DriftProbeOptions, reconcileOpts ReconcileOptions) (DriftReport, Plan, *ansible.Result, error) {
	// Before the probe, not when drift is found: a repair that could never take
	// the lock must not look like it was about to work.
	if reconcileOpts.Lock == nil {
		return DriftReport{}, Plan{}, nil, fmt.Errorf("accessgrants: %w", identitylock.ErrNoLock)
	}
	before, err := DriftOnce(ctx, driftOpts)
	if err != nil {
		return DriftReport{}, Plan{}, nil, err
	}
	if before.Empty() {
		return before, Plan{}, nil, nil
	}

	plan, result, reconcileErr := ReconcileOnce(ctx, reconcileOpts)

	if driftOpts.StateDir != "" {
		outcome := "success"
		if reconcileErr != nil {
			outcome = "failure"
		}
		auditErr := AppendAuditEvent(driftOpts.StateDir, AccessAuditEvent{
			Action:     AuditActionAccessDriftRepaired,
			SourceKind: "static_hbac,temporary_grant,sudo_grant,auth_policy,account_policy",
			Resource:   driftOpts.RosterFile,
			Outcome:    outcome,
			Reason:     fmt.Sprintf("%d drift item(s) detected before repair", len(before.Items)),
		})
		if auditErr != nil && reconcileErr == nil {
			return before, plan, result, fmt.Errorf("accessgrants: repair applied but recording the audit event failed: %w", auditErr)
		}
	}
	return before, plan, result, reconcileErr
}

// Package hotfix holds the deterministic, testable parts of `pilot hotfix`
// subcommands: parsing what a hotfix playbook reports and deciding whether a
// run really did what it was asked to. The cobra wiring and every prompt live
// in cmd/pilot/cmd; nothing here runs a process or asks a question.
//
// The first subcommand is wazuh-agent-skew (spec
// docs/verification/wazuh-fim-agent-skew-hotfix.md): remove Wazuh agents whose
// release is newer than their manager's so `pilot deploy` can reinstall the
// right one. Whether a host is "newer" is decided exactly once, by
// playbooks/apply/files/wazuh-agent-hotfix.py inspect; this package only reads
// that verdict from the playbook's marker lines and never compares versions.
package hotfix

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
)

// WazuhSkewPlaybook is the internal entry playbook `pilot hotfix wazuh-agent-skew`
// runs (AGENTS.md §4.0: no contract, no catalog entry, not in site.yml).
const WazuhSkewPlaybook = "playbooks/apply/wazuh-fim-agent-skew-hotfix.yml"

// ObserveModeVar is the extra var that makes the playbook run only its
// read-only play, which is how the plan is produced before anything is asked.
const ObserveModeVar = "pilot_hotfix_mode=observe"

// ConfirmedHostsVar is the playbook variable that restricts an apply run to the hosts the operator
// confirmed. It travels as a JSON object value (`-e '{"pilot_hotfix_confirmed_hosts": [...]}'`): an
// extra var written key=[...] reaches Ansible as a string, not a list.
const ConfirmedHostsVar = "pilot_hotfix_confirmed_hosts"

// ConfirmedHostsExtraVar renders the `-e` value for the hosts the operator confirmed. The playbook refuses
// before it changes anything when a host it would change is not in the list.
func ConfirmedHostsExtraVar(hosts []string) (string, error) {
	if hosts == nil {
		hosts = []string{}
	}
	data, err := json.Marshal(map[string][]string{ConfirmedHostsVar: hosts})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ConfirmedPlanVar is the playbook variable that binds an apply run to the plan the operator confirmed (issue
// #522). Where ConfirmedHostsVar only says WHICH hosts may be changed, this says in what STATE: the manager
// release the plan was made against and, per host, its kind, its installed version and its enrollment. The playbook
// hands those to the helper, which compares them with what it finds under the writer claim before it stops,
// deregisters or removes anything and refuses with RefuseAgentChanged or RefuseManagerChanged when they differ. It
// travels as a JSON object value, like ConfirmedHostsVar, and pilot passes it AFTER the operator's vars file so that
// the file cannot replace it.
const ConfirmedPlanVar = "pilot_hotfix_confirmed_plan"

// The typed refusals of a run whose state changed after the plan was confirmed. They are the helper's refusal texts
// (playbooks/apply/files/wazuh-agent-hotfix.py) and the start of the playbook's own gates' messages, so one grep finds
// the same reason wherever it was refused; the runbook documents them. The helper adds a parenthesis naming the field
// (release, kind, installed version, enrollment).
const (
	RefuseAgentChanged   = "agent state changed since it was confirmed"
	RefuseManagerChanged = "manager release changed since it was confirmed"
)

// Kinds of host the plan can confirm. They are the helper's own words.
const (
	KindSkewed  = "skewed"
	KindResidue = "residue"
)

// ConfirmedRegistration is the enrollment a host's client.keys recorded when the plan was made.
type ConfirmedRegistration struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ConfirmedHost is one host of the confirmed plan. Installed is "" for a residue host (no package); Registration is
// nil for a host with no enrollment.
type ConfirmedHost struct {
	Kind         string                 `json:"kind"`
	Installed    string                 `json:"installed"`
	Registration *ConfirmedRegistration `json:"registration"`
}

// ConfirmedManager is the manager the plan was made against.
type ConfirmedManager struct {
	Host    string `json:"host"`
	Version string `json:"version"`
}

// ConfirmedPlan is the state the operator confirmed: the manager, and every host the hotfix would change, keyed by the
// LOWERCASE inventory name (the playbook looks a host up by inventory_hostname | lower, AGENTS.md section 5.13). A host
// that is not listed is a host the operator did not confirm.
type ConfirmedPlan struct {
	Manager ConfirmedManager         `json:"manager"`
	Hosts   map[string]ConfirmedHost `json:"hosts"`
}

// ConfirmedPlan turns the observation the operator confirmed into the state the apply run is bound to. It refuses
// an observation it cannot bind exactly: no manager, two hosts whose names differ only by case, or a registration
// that is not "<id>:<name>".
func (o Observation) ConfirmedPlan() (ConfirmedPlan, error) {
	if o.ManagerHost == "" || o.ManagerVersion == "" {
		return ConfirmedPlan{}, fmt.Errorf("the plan has no manager to bind the run to")
	}
	plan := ConfirmedPlan{Manager: ConfirmedManager{Host: o.ManagerHost, Version: o.ManagerVersion}, Hosts: map[string]ConfirmedHost{}}
	for _, h := range o.Hosts {
		if !h.Actionable() {
			continue
		}
		key := strings.ToLower(h.Host)
		if _, dup := plan.Hosts[key]; dup {
			return ConfirmedPlan{}, fmt.Errorf("hosts %s differ only by case; the confirmed plan names hosts in lowercase and cannot tell them apart", h.Host)
		}
		entry := ConfirmedHost{Kind: KindSkewed, Installed: h.Installed}
		if h.Residue {
			entry.Kind = KindResidue
		}
		if h.Registration != "" {
			id, name, ok := strings.Cut(h.Registration, ":")
			if !ok || id == "" || name == "" {
				return ConfirmedPlan{}, fmt.Errorf("host %s has a registration %q that is not <id>:<name>", h.Host, h.Registration)
			}
			entry.Registration = &ConfirmedRegistration{ID: id, Name: name}
		}
		plan.Hosts[key] = entry
	}
	return plan, nil
}

// ConfirmedPlanExtraVar renders the `-e` value that carries the plan: a JSON object, because an extra var written
// key=value reaches Ansible as a string.
func ConfirmedPlanExtraVar(plan ConfirmedPlan) (string, error) {
	if plan.Hosts == nil {
		plan.Hosts = map[string]ConfirmedHost{}
	}
	data, err := json.Marshal(map[string]ConfirmedPlan{ConfirmedPlanVar: plan})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Outcome values the playbook reports for a host's removal.
const (
	OutcomeRemoved     = "removed"
	OutcomeWouldRemove = "would-remove"
)

// NoneToken is how the playbook spells "nothing" in a marker line.
const NoneToken = "none"

var (
	ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	// The marker lines are printed by ansible.builtin.debug, so each sits inside a JSON
	// string: the value tokens never contain a quote, and the character class stops at one.
	managerMarker = regexp.MustCompile(`PILOT_HOTFIX_MANAGER host=([^\s"]+) version=([^\s"]+)`)
	stateMarker   = regexp.MustCompile(`PILOT_HOTFIX_STATE host=([^\s"]+) installed=([^\s"]+) skewed=(true|false) residue=(true|false) registration=([^\s"]+)`)
	// stateLine finds every state marker, well formed or not, so a line that lacks a field (a playbook
	// that does not report residue) is refused by name instead of being read as "no such host".
	stateLine = regexp.MustCompile(`PILOT_HOTFIX_STATE host=([^\s"]+)`)
	// The result marker is built from what the helper reported under the writer claim (what the removal found and
	// changed), not from the read-only play's snapshot: kind, source (the installed version) and the manager release
	// are the state at the moment of the mutation.
	resultMarker = regexp.MustCompile(`PILOT_HOTFIX_RESULT host=([^\s"]+) outcome=([^\s"]+) kind=(skewed|residue|none) source=([^\s"]+) manager=([^\s"]+) registration=([^\s"]+)`)
	resultLine   = regexp.MustCompile(`PILOT_HOTFIX_RESULT host=([^\s"]+)`)
)

// HostState is what the read-only play observed on one agent host.
type HostState struct {
	Host      string
	Installed string // installed wazuh-agent package version; "" when none
	Skewed    bool   // true when the installed release is newer than the manager's
	// Residue is true when no agent package is installed but the audit plugin an earlier removal left is
	// still running. It is never true together with Skewed: a skewed host has a package.
	Residue bool
	// Registration is "<id>:<name>" from the host's client.keys, "" when it has none.
	Registration string
}

// Actionable is whether the hotfix would change this host: it is newer than the manager, or it is the
// residue of an earlier removal.
func (h HostState) Actionable() bool { return h.Skewed || h.Residue }

// Observation is the whole read-only play: the one manager and every host it judged.
type Observation struct {
	ManagerHost    string
	ManagerVersion string
	Hosts          []HostState
}

// Result is what the removal play reported for one host, from the helper's own report of the removal.
type Result struct {
	Host    string
	Outcome string
	// Kind is what the helper found the host to be when it removed it: KindSkewed, KindResidue, or "none" when the
	// removal did not run for the host in this play.
	Kind string
	// Source is the agent version the host had when it was removed; "" for a residue host or when nothing ran.
	Source string
	// Manager is the manager release the removal was made against; "" when nothing ran.
	Manager string
	// Registration is "<id>:<name>" of the enrollment the removal acted on, "" when it had none.
	Registration string
}

func clean(s string) string { return ansiEscape.ReplaceAllString(s, "") }

// maskedMarkerError refuses a run whose marker lines Ansible masked (issue #455). The markers are
// printed by ansible.builtin.debug, which is DISPLAYED output: ansible-core 2.22 and later replace
// every vault-decrypted value in it, in whole or in part, so a host name that holds one reads as
// `h<placeholder>` and a version as `4.1<placeholder>.<placeholder>`. The plan the operator
// confirms, the hosts the apply run is restricted to and the removal outcomes are all read from
// these lines, so a line that holds the placeholder is not a reading of the run: it is an error
// that says why, never a host or a version. Nothing of the line is echoed (a masked value is
// partly real). A placeholder in any other line (a task name, a timing line) does not matter.
func maskedMarkerError(text string) error {
	if markerLineMasked(text, "PILOT_HOTFIX_") {
		return fmt.Errorf("a PILOT_HOTFIX marker line holds %s, so a host name, a version or an outcome in it is not the real one: %s; this hotfix reads its plan and results from what ansible-playbook prints, so run it where Ansible does not mask that output (ansible-core 2.19, the pilot-cli image's pin) or keep vault values that can appear in a host name or a version (a short word or a number) out of the run's vault", ansible.MaskPlaceholder, ansible.MaskedDisplayCause)
	}
	return nil
}

// markerLineMasked reports whether a line of text that is a marker line holds the placeholder. A line is a marker
// line when it holds prefix (a marker name, or the start of one) or, for a marker whose name itself can be what a
// vault value masked (a value "PILOT" prints "PILOT_WAZUH_CENTRAL" as "<placeholder>_WAZUH_CENTRAL"), when it holds
// every one of fields, the key= names of the marker's value tokens. A placeholder in any other line does not matter.
func markerLineMasked(text, prefix string, fields ...string) bool {
	for _, line := range strings.Split(text, "\n") {
		if !ansible.Masked(line) {
			continue
		}
		if strings.Contains(line, prefix) {
			return true
		}
		if len(fields) == 0 {
			continue
		}
		all := true
		for _, f := range fields {
			if !strings.Contains(line, f) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func noneIsEmpty(s string) string {
	if s == NoneToken {
		return ""
	}
	return s
}

// ParseObservation reads the marker lines of a playbook run. It refuses anything
// ambiguous: no manager, two different managers, no hosts, or one host reported
// twice with different answers. A run that judged nobody must not read as "all fine".
func ParseObservation(stdout string) (Observation, error) {
	text := clean(stdout)
	if err := maskedMarkerError(text); err != nil {
		return Observation{}, err
	}
	var obs Observation
	for _, m := range managerMarker.FindAllStringSubmatch(text, -1) {
		switch {
		case obs.ManagerHost == "":
			obs.ManagerHost, obs.ManagerVersion = m[1], m[2]
		case obs.ManagerHost != m[1] || obs.ManagerVersion != m[2]:
			return Observation{}, fmt.Errorf("the playbook reported two different managers (%s %s and %s %s)", obs.ManagerHost, obs.ManagerVersion, m[1], m[2])
		}
	}
	if obs.ManagerHost == "" {
		return Observation{}, fmt.Errorf("the playbook did not report the manager version (no PILOT_HOTFIX_MANAGER line)")
	}
	wellFormed := map[string]int{}
	for _, m := range stateMarker.FindAllStringSubmatch(text, -1) {
		wellFormed[m[1]]++
	}
	for _, m := range stateLine.FindAllStringSubmatch(text, -1) {
		if wellFormed[m[1]] == 0 {
			return Observation{}, fmt.Errorf("the state line of host %s is malformed or lacks a field (expected installed, skewed, residue and registration)", m[1])
		}
		wellFormed[m[1]]--
	}
	seen := map[string]HostState{}
	for _, m := range stateMarker.FindAllStringSubmatch(text, -1) {
		state := HostState{Host: m[1], Installed: noneIsEmpty(m[2]), Skewed: m[3] == "true", Residue: m[4] == "true", Registration: noneIsEmpty(m[5])}
		if prev, dup := seen[state.Host]; dup {
			if prev != state {
				return Observation{}, fmt.Errorf("host %s was reported twice with different states", state.Host)
			}
			continue
		}
		seen[state.Host] = state
		obs.Hosts = append(obs.Hosts, state)
	}
	if len(obs.Hosts) == 0 {
		return Observation{}, fmt.Errorf("the playbook judged no agent host (no PILOT_HOTFIX_STATE line); check --limit and the wazuh-fim group")
	}
	for _, h := range obs.Hosts {
		switch {
		case h.Skewed && h.Residue:
			return Observation{}, fmt.Errorf("host %s is reported both newer than the manager and as residue; a skewed host has a package and a residue host has none", h.Host)
		case h.Skewed && h.Installed == "":
			return Observation{}, fmt.Errorf("host %s is reported newer than the manager but with no installed agent", h.Host)
		case h.Residue && h.Installed != "":
			return Observation{}, fmt.Errorf("host %s is reported as residue but has an installed agent (%s)", h.Host, h.Installed)
		}
	}
	return obs, nil
}

// Skewed returns the hosts judged newer than the manager, sorted by name.
func (o Observation) Skewed() []HostState {
	var out []HostState
	for _, h := range o.Hosts {
		if h.Skewed {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// SkewedHosts returns just the names of Skewed.
func (o Observation) SkewedHosts() []string {
	var names []string
	for _, h := range o.Skewed() {
		names = append(names, h.Host)
	}
	return names
}

// ResidueHosts returns the names of the hosts that have no agent package but still run the audit plugin
// an earlier removal left, sorted. They are not "skewed" and are never described as such.
func (o Observation) ResidueHosts() []string {
	var names []string
	for _, h := range o.Hosts {
		if h.Residue {
			names = append(names, h.Host)
		}
	}
	sort.Strings(names)
	return names
}

// ActionableHosts returns the names of every host the hotfix would change (skewed or residue), sorted.
// It is the list the operator confirms and the one the apply run is restricted to.
func (o Observation) ActionableHosts() []string {
	var names []string
	for _, h := range o.Hosts {
		if h.Actionable() {
			names = append(names, h.Host)
		}
	}
	sort.Strings(names)
	return names
}

// RenderPlan prints the host table of the plan the operator is asked to confirm.
func (o Observation) RenderPlan(w io.Writer) {
	fmt.Fprintf(w, "manager %s 的 Wazuh 版本：%s\n\n", o.ManagerHost, o.ManagerVersion)
	hosts := append([]HostState(nil), o.Hosts...)
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	width := len("主機")
	for _, h := range hosts {
		if len(h.Host) > width {
			width = len(h.Host)
		}
	}
	fmt.Fprintf(w, "%-*s  %-14s  %s\n", width, "主機", "agent 版本", "動作")
	for _, h := range hosts {
		version := h.Installed
		action := "不動（版本相容）"
		switch {
		case h.Skewed:
			action = "移除 agent 並在 manager 取消登記"
			if h.Registration == "" {
				action = "移除 agent（沒有 enrollment，manager 不需動）"
			}
		case h.Residue:
			version = "（未安裝）"
			action = "清除遺留的 audit plugin（套件已不在）"
		case h.Installed == "":
			version = "（未安裝）"
			action = "不動"
		}
		fmt.Fprintf(w, "%-*s  %-14s  %s\n", width, h.Host, version, action)
	}
}

// refusalMarker finds the typed refusal files/wazuh-agent-hotfix.py prints as JSON. Inside a failed
// task's result it sits in an escaped JSON string, so the quotes around it are backslash-escaped.
var refusalMarker = regexp.MustCompile(`\\"error\\": \\"((?:[^"\\]|\\.)*?)\\", \\"error_kind\\": \\"(?:refused|native)\\"`)

// ConfirmedStateChanged is whether a failed run's output says it was refused because the manager or a host was no
// longer in the state the operator confirmed (RefuseAgentChanged, RefuseManagerChanged): from the helper's typed
// refusal or the playbook's own gate. It only decides which hint to print after a failure the run already reported;
// nothing is decided from it.
func ConfirmedStateChanged(output string) bool {
	text := clean(output)
	return strings.Contains(text, RefuseAgentChanged) || strings.Contains(text, RefuseManagerChanged)
}

// RemovalPlayName is the name of the playbook's second play, the one that changes hosts one at a time
// (playbooks/apply/wazuh-fim-agent-skew-hotfix.yml; a test keeps the two equal). Play A is read-only and refuses
// before any change; this play stops and disables the agent, deregisters it from the manager and then removes it.
const RemovalPlayName = "Wazuh agent skew hotfix \u2014 remove the actionable agents, one at a time"

// ObservePlayName is the name of the playbook's first play, the read-only one that refuses before any change
// (playbooks/apply/wazuh-fim-agent-skew-hotfix.yml; a test keeps the two equal).
const ObservePlayName = "Wazuh agent skew hotfix \u2014 observe which agents are newer than the manager, and refuse before any change (read-only)"

// RefusedBeforeRemovalPlay is POSITIVE evidence that a failed apply run was refused by the read-only play and never
// started the play that changes hosts: it is true only when the default-callback output of ansible-playbook shows
// all of
//
//   - no masked text anywhere (ansible-core 2.22 replaces a vault value, AGENTS.md section 4.5 point 21, so a
//     banner or a recap that holds the placeholder is not a reading);
//   - exactly one `PLAY [` banner line, and it is the read-only play's (ObservePlayName): a second banner, the
//     removal play's or one that is not known, means the run went further or is not the output this reads;
//   - an unmasked `PLAY RECAP` after it, so the run reached its end and the output was not cut short (a killed or
//     truncated run may have stopped anywhere);
//   - a typed refusal of a changed state (RefuseAgentChanged, RefuseManagerChanged) between that banner and the
//     recap.
//
// Everything else is false: another callback (json, minimal and oneline print no `PLAY [` line at all), empty or
// truncated output, a refusal that is only on stderr. The caller must read false as "assume a host may have been
// stopped or deregistered"; it is never evidence that the removal play ran. An earlier version took the ABSENCE of
// the removal play's banner as proof that nothing was touched and was wrong for every output that has no banners
// (kjelly/pilot#522 merge-gate round 2). It only decides which hint to print after a failure the run already
// reported; nothing is decided from it.
func RefusedBeforeRemovalPlay(stdout string) bool {
	text := clean(stdout)
	if ansible.Masked(text) {
		return false
	}
	banners := 0
	bannerAt := -1
	offset := 0
	for _, line := range strings.SplitAfter(text, "\n") {
		if strings.HasPrefix(line, "PLAY [") {
			banners++
			if !strings.HasPrefix(line, "PLAY ["+ObservePlayName+"]") {
				return false
			}
			bannerAt = offset
		}
		offset += len(line)
	}
	if banners != 1 {
		return false
	}
	recap, found, err := ansible.LocateRecap(text)
	if err != nil || !found {
		return false
	}
	recapAt := len(text) - len(recap)
	if recapAt <= bannerAt {
		return false
	}
	between := text[bannerAt:recapAt]
	return strings.Contains(between, RefuseAgentChanged) || strings.Contains(between, RefuseManagerChanged)
}

// Refusals returns the typed reasons the helper refused with, in order and without repeats, so a
// failed run can say why: ansible's own failure line only says "non-zero return code". It only
// describes a failure the run already reported (nothing is decided from it), so a reason that holds
// the placeholder is shown as Ansible printed it.
func Refusals(output string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range refusalMarker.FindAllStringSubmatch(clean(output), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// ParseResults reads the per-host removal outcomes of the apply run. A result line that lacks a field is
// refused by name (a playbook that does not report the kind, the source or the manager must not be read as "removed").
func ParseResults(stdout string) ([]Result, error) {
	text := clean(stdout)
	if err := maskedMarkerError(text); err != nil {
		return nil, err
	}
	wellFormed := map[string]int{}
	for _, m := range resultMarker.FindAllStringSubmatch(text, -1) {
		wellFormed[m[1]]++
	}
	for _, m := range resultLine.FindAllStringSubmatch(text, -1) {
		if wellFormed[m[1]] == 0 {
			return nil, fmt.Errorf("the result line of host %s is malformed or lacks a field (expected outcome, kind, source, manager and registration)", m[1])
		}
		wellFormed[m[1]]--
	}
	var out []Result
	seen := map[string]Result{}
	for _, m := range resultMarker.FindAllStringSubmatch(text, -1) {
		result := Result{Host: m[1], Outcome: m[2], Kind: m[3], Source: noneIsEmpty(m[4]), Manager: noneIsEmpty(m[5]), Registration: noneIsEmpty(m[6])}
		if prev, dup := seen[result.Host]; dup {
			if prev != result {
				return nil, fmt.Errorf("host %s was reported twice with different results", result.Host)
			}
			continue
		}
		seen[result.Host] = result
		out = append(out, result)
	}
	return out, nil
}

// Summary is what an apply run really did, built only from the markers the run printed.
type Summary struct {
	Removed    []string // skewed hosts that reported outcome=removed
	Cleaned    []string // residue hosts (no package) whose leftover audit plugin was retired
	Compatible []string // hosts the run judged neither newer than the manager nor residue (left untouched)
	Incomplete []string // judged actionable, but the run never reported them done
	// Mismatched lists what the run reported that contradicts the plan the operator confirmed: another manager, a host
	// that is no longer what was confirmed (it became compatible, changed kind, version or enrollment), a host changed
	// that the plan did not list, or a result that is not an outcome at all. Each entry is "<subject>: <why>". The
	// caller turns any entry into a failure, exactly like Incomplete.
	Mismatched []string
}

// Failed is whether the run did not do exactly what the operator confirmed.
func (s Summary) Failed() bool { return len(s.Incomplete) > 0 || len(s.Mismatched) > 0 }

// Summarize judges an apply run against the plan that was confirmed (issue #522). Success is only ever derived from
// what was reported, and only when what was reported is the state the operator confirmed:
//
//   - a host the confirmed plan listed and the run did not report done is Incomplete;
//   - a run against another manager (host or release) than the plan's, a host the plan listed that the run judged
//     compatible or in another state, a host changed that the plan did not list, and a result whose kind, installed
//     version, manager release or enrollment differs from the plan's, are Mismatched.
//
// The playbook and the helper already refuse before changing a host whose state moved (they compare under the writer
// claim); this is the second check, on what the run printed, so a playbook that stopped refusing can never read as a
// success.
func Summarize(plan Observation, apply Observation, results []Result) Summary {
	var s Summary
	mismatch := func(subject, why string) { s.Mismatched = append(s.Mismatched, subject+": "+why) }

	if !strings.EqualFold(apply.ManagerHost, plan.ManagerHost) {
		mismatch("manager", fmt.Sprintf("the run used manager %s, the plan was made against %s", apply.ManagerHost, plan.ManagerHost))
	}
	if apply.ManagerVersion != plan.ManagerVersion {
		mismatch("manager", fmt.Sprintf("the run saw release %s, the plan was made against %s", apply.ManagerVersion, plan.ManagerVersion))
	}

	planned := map[string]HostState{}
	for _, h := range plan.Hosts {
		if h.Actionable() {
			planned[strings.ToLower(h.Host)] = h
		}
	}
	reported := map[string]Result{}
	for _, r := range results {
		reported[strings.ToLower(r.Host)] = r
	}
	judged := map[string]HostState{}
	for _, h := range apply.Hosts {
		judged[strings.ToLower(h.Host)] = h
	}

	// what the helper reported it removed, against what was confirmed
	done := map[string]bool{}
	for _, r := range results {
		switch r.Outcome {
		case OutcomeRemoved:
		case OutcomeWouldRemove:
			continue
		default:
			mismatch(r.Host, fmt.Sprintf("the run reported the outcome %q, which is neither %s nor %s", r.Outcome, OutcomeRemoved, OutcomeWouldRemove))
			continue
		}
		want, ok := planned[strings.ToLower(r.Host)]
		if !ok {
			mismatch(r.Host, "the run changed this host but the confirmed plan did not list it")
			continue
		}
		if why := resultDiffersFromPlan(r, want, plan.ManagerVersion); why != "" {
			mismatch(r.Host, why)
			continue
		}
		done[strings.ToLower(r.Host)] = true
		if want.Skewed {
			s.Removed = append(s.Removed, r.Host)
		} else {
			s.Cleaned = append(s.Cleaned, r.Host)
		}
	}

	for _, h := range apply.Hosts {
		key := strings.ToLower(h.Host)
		want, isPlanned := planned[key]
		switch {
		case isPlanned:
			// reported above when it was changed; otherwise it must still be exactly what was confirmed
			if !done[key] {
				if _, hasResult := reported[key]; !hasResult || reported[key].Outcome == OutcomeWouldRemove {
					if why := stateDiffersFromPlan(h, want); why != "" {
						mismatch(h.Host, why)
					} else {
						s.Incomplete = append(s.Incomplete, h.Host)
					}
				}
			}
		case h.Actionable():
			mismatch(h.Host, "this host needs the hotfix now but the confirmed plan did not list it")
		default:
			s.Compatible = append(s.Compatible, h.Host)
		}
	}
	// a planned host the apply run never judged at all
	for _, h := range plan.ActionableHosts() {
		key := strings.ToLower(h)
		if _, seen := judged[key]; !seen && !done[key] {
			if _, hasResult := reported[key]; !hasResult || reported[key].Outcome == OutcomeWouldRemove {
				s.Incomplete = append(s.Incomplete, h)
			}
		}
	}
	sort.Strings(s.Removed)
	sort.Strings(s.Cleaned)
	sort.Strings(s.Compatible)
	sort.Strings(s.Incomplete)
	sort.Strings(s.Mismatched)
	return s
}

// resultDiffersFromPlan says why a removal the helper reported is not the one the plan confirmed ("" when it is).
func resultDiffersFromPlan(r Result, want HostState, manager string) string {
	kind := KindSkewed
	if want.Residue {
		kind = KindResidue
	}
	switch {
	case r.Kind != kind:
		return fmt.Sprintf("the removal found a %s host, the plan confirmed a %s host", kindWord(r.Kind), kindWord(kind))
	case r.Source != want.Installed:
		return fmt.Sprintf("the removal found agent version %s, the plan confirmed %s", orNone(r.Source), orNone(want.Installed))
	case r.Manager != manager:
		return fmt.Sprintf("the removal was made against manager release %s, the plan confirmed %s", orNone(r.Manager), manager)
	case !strings.EqualFold(r.Registration, want.Registration):
		return fmt.Sprintf("the removal acted on enrollment %s, the plan confirmed %s", orNone(r.Registration), orNone(want.Registration))
	}
	return ""
}

// stateDiffersFromPlan says why what the apply run's read-only play saw of a planned host is not what was confirmed.
func stateDiffersFromPlan(h, want HostState) string {
	switch {
	case !h.Actionable():
		return "the host is compatible with the manager now (or has no agent), it was confirmed for the hotfix"
	case h.Skewed != want.Skewed || h.Residue != want.Residue:
		return fmt.Sprintf("the host is a %s host now, the plan confirmed a %s host", kindWord(kindOfState(h)), kindWord(kindOfState(want)))
	case h.Installed != want.Installed:
		return fmt.Sprintf("the host has agent version %s now, the plan confirmed %s", orNone(h.Installed), orNone(want.Installed))
	case !strings.EqualFold(h.Registration, want.Registration):
		return fmt.Sprintf("the host's enrollment is %s now, the plan confirmed %s", orNone(h.Registration), orNone(want.Registration))
	}
	return ""
}

func kindOfState(h HostState) string {
	switch {
	case h.Skewed:
		return KindSkewed
	case h.Residue:
		return KindResidue
	}
	return NoneToken
}

func kindWord(kind string) string {
	if kind == "" {
		return NoneToken
	}
	return kind
}

func orNone(s string) string {
	if s == "" {
		return NoneToken
	}
	return s
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// Render prints the final per-host outcome.
func (s Summary) Render(w io.Writer) {
	if len(s.Removed) > 0 {
		fmt.Fprintf(w, "✅ 已移除 agent：%s\n", strings.Join(s.Removed, ", "))
	}
	if len(s.Cleaned) > 0 {
		fmt.Fprintf(w, "✅ 已清除遺留的 audit plugin（套件先前已移除）：%s\n", strings.Join(s.Cleaned, ", "))
	}
	if len(s.Compatible) > 0 {
		fmt.Fprintf(w, "↪ 版本相容或未安裝，沒有動：%s\n", strings.Join(s.Compatible, ", "))
	}
	if len(s.Incomplete) > 0 {
		fmt.Fprintf(w, "❌ 計畫要處理、但這次沒有回報完成：%s\n", strings.Join(s.Incomplete, ", "))
	}
	for _, m := range s.Mismatched {
		fmt.Fprintf(w, "❌ 這次回報的狀態與你確認過的計畫不符：%s\n", m)
	}
}

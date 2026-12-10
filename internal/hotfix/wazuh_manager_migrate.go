package hotfix

// The deterministic parts of `pilot hotfix wazuh-manager-migrate` (spec
// docs/verification/wazuh-manager-migrate-hotfix.md): the fixed Ansible input,
// what the playbook's marker lines say, what the plan refuses, and whether a
// finished run really did what it was asked to. Nothing here runs a process or
// asks a question.
//
// Which host holds what, whether the target is fresh, whether the source has a
// host rsyslog reader and which release the manager runs are all observed by the
// playbook (playbooks/apply/wazuh-manager-migrate-hotfix.yml and its helper); this
// package only reads those verdicts from the marker lines and never re-derives them.

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
)

// WazuhManagerMigratePlaybook is the internal entry playbook `pilot hotfix wazuh-manager-migrate`
// runs (AGENTS.md §4.0: no contract, no catalog entry, not in site.yml). Its hosts come from
// pilot_migrate_source and pilot_migrate_target, so the command never passes --limit to it.
const WazuhManagerMigratePlaybook = "playbooks/apply/wazuh-manager-migrate-hotfix.yml"

// WazuhManagerMigrateSpec is the verification spec the hotfix runs after the migration.
const WazuhManagerMigrateSpec = "docs/verification/wazuh-manager-migrate-hotfix.md"

// MigrateTargetRows are the spec rows that must PASS on the target (B): the three containers, the release,
// the central verification, the integrity of the data, the writer and key cleanup, the agent ports and the
// agents' return to Active.
func MigrateTargetRows() []string {
	return []string{"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C11", "C12", "C13"}
}

// MigrateSourceRows are the spec rows that must PASS on the source (A): stopped, data retained, the
// split-brain guard in place and the writer and key cleanup.
func MigrateSourceRows() []string { return []string{"C8", "C9", "C10", "C11"} }

// Extra-var names the command passes. They are the playbook's own variables.
const (
	// MigrateSourceVar and MigrateTargetVar name the two inventory hosts (-e only).
	MigrateSourceVar = "pilot_migrate_source"
	MigrateTargetVar = "pilot_migrate_target"
	// MigrateModeVar is observe (read-only detection, the plan) or apply.
	MigrateModeVar = "pilot_migrate_mode"
	// MigrateConfirmedVersionVar is the manager release the plan showed and the operator confirmed; the
	// playbook compares it with what it observes again before it changes anything.
	MigrateConfirmedVersionVar = "pilot_migrate_confirmed_version"
)

// Modes of the playbook.
const (
	MigrateModeObserve = "observe"
	MigrateModeApply   = "apply"
)

// Values of the playbook's outcome markers.
const (
	// MigrateOutcomeMigrated: the manager now runs on the target and the source is stopped with its data kept.
	MigrateOutcomeMigrated = "migrated"
	// MigrateOutcomeWouldMigrate: a read-only run judged that the migration would proceed.
	MigrateOutcomeWouldMigrate = "would-migrate"

	// MigrateAgentSwitched: the agent now points at the target. Skipped: it was left alone (it was not
	// connected before the migration). Failed: the switch failed. WouldSwitch: what a read-only run reports.
	MigrateAgentSwitched    = "switched"
	MigrateAgentSkipped     = "skipped"
	MigrateAgentFailed      = "failed"
	MigrateAgentWouldSwitch = "would-switch"
	// MigrateAgentUnknown: the playbook could not tell what became of the agent (it never proved a switch). It is
	// never a success.
	MigrateAgentUnknown = "unknown"
)

// hostNamePattern is what an inventory host name must look like for the command to put it in a -e value:
// no Ansible pattern characters (commas, colons, wildcards, negation) and no whitespace.
var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidateMigrateHost refuses a host name that could not safely name exactly one inventory host.
func ValidateMigrateHost(name string) error {
	if !hostNamePattern.MatchString(name) {
		return fmt.Errorf("主機名稱 %q 不是單一的 inventory 主機名稱（只接受英數字、底線、點與連字號，且不能以符號開頭）", name)
	}
	return nil
}

// MigrateExtraVars is the whole fixed Ansible input of one run, as `-e key=value` values (without the stage
// decision, which the caller appends). Observe takes no version; apply requires the confirmed one, which must
// be a stable 4.14.x release. An input the command would not pass is an error, so no caller can build one.
func MigrateExtraVars(source, target, mode, version string) ([]string, error) {
	if err := ValidateMigrateHost(source); err != nil {
		return nil, err
	}
	if err := ValidateMigrateHost(target); err != nil {
		return nil, err
	}
	if source == target {
		return nil, fmt.Errorf("--from 與 --to 不能是同一台主機（%s）", source)
	}
	out := []string{MigrateSourceVar + "=" + source, MigrateTargetVar + "=" + target}
	switch mode {
	case MigrateModeObserve:
		if version != "" {
			return nil, fmt.Errorf("唯讀偵測不帶版本確認")
		}
		return append(out, MigrateModeVar+"="+MigrateModeObserve), nil
	case MigrateModeApply:
		if !managerReleasePattern.MatchString(version) {
			return nil, fmt.Errorf("套用必須帶偵測到並確認過的 manager 版本（4.14.x），收到 %q", version)
		}
		return append(out, MigrateModeVar+"="+MigrateModeApply, MigrateConfirmedVersionVar+"="+version), nil
	}
	return nil, fmt.Errorf("未知的 mode %q", mode)
}

// Marker lines. The playbook prints them with ansible.builtin.debug, so each sits inside a JSON string: the
// value tokens never contain a quote, and the class stops at one. The *Line patterns find a marker of a kind
// whether or not it is well formed, so one that lacks a field is refused by name instead of read as "absent".
var (
	migrateSourceMarker  = regexp.MustCompile(`PILOT_MIGRATE_SOURCE host=([^\s"]+) version=([^\s"]+) agents=([0-9]+) active=([0-9]+) bytes=([0-9]+) volumes=([0-9]+) reader=(true|false)(?:["\s]|$)`)
	migrateSourceLine    = regexp.MustCompile(`PILOT_MIGRATE_SOURCE\b`)
	migrateTargetMarker  = regexp.MustCompile(`PILOT_MIGRATE_TARGET host=([^\s"]+) fresh=(true|false) free_bytes=([0-9]+)(?:["\s]|$)`)
	migrateTargetLine    = regexp.MustCompile(`PILOT_MIGRATE_TARGET\b`)
	migrateAgentMarker   = regexp.MustCompile(`PILOT_MIGRATE_AGENT host=([^\s"]+) outcome=([a-z][a-z-]*)(?:["\s]|$)`)
	migrateAgentLine     = regexp.MustCompile(`PILOT_MIGRATE_AGENT\b`)
	migrateResultMarker  = regexp.MustCompile(`PILOT_MIGRATE_RESULT outcome=([a-z][a-z-]*) source=([^\s"]+) target=([^\s"]+) version=([^\s"]+) agents_switched=([0-9]+) agents_pending=([0-9]+)(?:["\s]|$)`)
	migrateResultLine    = regexp.MustCompile(`PILOT_MIGRATE_RESULT\b`)
	migrateRescueMarker  = regexp.MustCompile(`PILOT_MIGRATE_RESCUE cutover=(yes|no|unknown) target_stopped=(yes|no|na) source_resumed=(yes|no|na) target_cleaned=(yes|no|na) claims_kept=(yes|no)(?:["\s]|$)`)
	migrateRescueLine    = regexp.MustCompile(`PILOT_MIGRATE_RESCUE\b`)
	migrateCleanupMarker = regexp.MustCompile(`PILOT_MIGRATE_CLEANUP source_key=(removed|left|na) target_key=(removed|left|na) source_claim=(released|kept|left|na) target_claim=(released|kept|left|na) source_journal=(cleared|kept|left|na) target_journal=(cleared|kept|left|na)(?:["\s]|$)`)
	migrateCleanupLine   = regexp.MustCompile(`PILOT_MIGRATE_CLEANUP\b`)
)

// migrateMarkerFields are, for each marker the playbook prints, the key= names of its value tokens that together
// identify it (host= is on three of the four markers, so alone it identifies none; with outcome= it is the agent's).
var migrateMarkerFields = [][]string{
	{" version=", " bytes=", " volumes=", " reader="}, // PILOT_MIGRATE_SOURCE
	{" fresh=", " free_bytes="},                       // PILOT_MIGRATE_TARGET
	{" host=", " outcome="},                           // PILOT_MIGRATE_AGENT
	{" agents_switched=", " agents_pending="},         // PILOT_MIGRATE_RESULT
	{" cutover=", " target_stopped=", " source_resumed=", " target_cleaned=", " claims_kept="},                   // PILOT_MIGRATE_RESCUE
	{" source_key=", " target_key=", " source_claim=", " target_claim=", " source_journal=", " target_journal="}, // PILOT_MIGRATE_CLEANUP
}

// migrateMarkersMasked refuses a run whose PILOT_MIGRATE_* marker lines Ansible masked (issue #455). The markers
// are printed by ansible.builtin.debug, which is DISPLAYED output: ansible-core 2.22 and later replace every
// vault-decrypted value in it, in whole or in part. A host name, a version, a count or an outcome that holds the
// placeholder is not the real one, and a vault value that is a part of a marker's name or of one of its field names
// (AGENT, PILOT, MIGRATE, host) makes the line print as `PILOT_MIGRATE_<placeholder> host=...`, which the marker
// patterns below do not match at all: an agent line read as "no agent" would be a migration that switched nobody
// and still looked complete. The prefix is "_MIGRATE_", not "PILOT_MIGRATE_", so a masked "PILOT" is found as well;
// a line whose "MIGRATE" is the masked part is found by its own field names. A refusal echoes nothing of the text
// (a masked value is partly real). A placeholder in any other line (a task name, a recap) does not matter here.
// Known limit: two vault values that mask the marker's name AND its field names in the same line escape this check
// (ParseCentralOutcome, which reads a marker the same way, has the same one).
func migrateMarkersMasked(text string) error {
	for _, fields := range migrateMarkerFields {
		if markerLineMasked(text, "_MIGRATE_", fields...) {
			return maskedOutputError("PILOT_MIGRATE_* 的回報行（來源、目標、agent 與結果的 host、版本、數量與 outcome）")
		}
	}
	return nil
}

// MigrateSource is what the read-only observation found on the host that runs the manager today.
type MigrateSource struct {
	Host    string
	Version string
	// Agents is the number of registered agents, Active how many of them were Active when observed.
	Agents, Active int
	// Bytes is the size of the data that would move.
	Bytes   int64
	Volumes int
	// Reader is true when the host has a host rsyslog reader; v1 refuses to move such a manager.
	Reader bool
}

// MigrateTarget is what the read-only observation found on the host that would receive the manager.
type MigrateTarget struct {
	Host string
	// Fresh is true when the host holds no trace of a Wazuh central stack.
	Fresh     bool
	FreeBytes int64
}

// MigrateAgent is what the playbook reports for one wazuh-fim host's switch to the new manager.
type MigrateAgent struct {
	Host    string
	Outcome string
}

// MigrateObservation is the whole read-only observation: both hosts and every agent host it judged.
type MigrateObservation struct {
	Source MigrateSource
	Target MigrateTarget
	Agents []MigrateAgent
}

// MigrateResult is the playbook's closing report of an apply (or of a read-only run).
type MigrateResult struct {
	Outcome string
	Source  string
	Target  string
	Version string
	// AgentsSwitched and AgentsPending count the agents that now point at the target and the ones that do not.
	AgentsSwitched, AgentsPending int
}

// ParseMigrateObservation reads the marker lines of a playbook run. It refuses anything ambiguous: a missing or
// malformed source or target line, two different reports of either, a version that is not one stable 4.14.x
// release, an agent reported twice with different answers or with an undefined outcome. A run that observed
// nobody must not read as "all fine".
func ParseMigrateObservation(stdout string) (MigrateObservation, error) {
	text := clean(stdout)
	// A masked marker is asked about before anything is counted or compared: it is not "malformed" and not "absent".
	if err := migrateMarkersMasked(text); err != nil {
		return MigrateObservation{}, err
	}
	var obs MigrateObservation
	if len(migrateSourceLine.FindAllString(text, -1)) != len(migrateSourceMarker.FindAllString(text, -1)) {
		return MigrateObservation{}, fmt.Errorf("PILOT_MIGRATE_SOURCE 行格式不完整（需要 host、version、agents、active、bytes、volumes、reader）")
	}
	var sources []MigrateSource
	for _, m := range migrateSourceMarker.FindAllStringSubmatch(text, -1) {
		if !managerReleasePattern.MatchString(m[2]) {
			return MigrateObservation{}, fmt.Errorf("來源 %s 回報的版本 %q 不是 4.14.x 的正式版本", m[1], m[2])
		}
		bytes, err := strconv.ParseInt(m[5], 10, 64)
		if err != nil {
			return MigrateObservation{}, fmt.Errorf("來源的資料量 %q 不是整數", m[5])
		}
		agents, _ := strconv.Atoi(m[3])
		active, _ := strconv.Atoi(m[4])
		volumes, _ := strconv.Atoi(m[6])
		sources = append(sources, MigrateSource{Host: m[1], Version: m[2], Agents: agents, Active: active, Bytes: bytes, Volumes: volumes, Reader: m[7] == "true"})
	}
	if len(sources) == 0 {
		return MigrateObservation{}, fmt.Errorf("playbook 沒有回報來源主機的狀態（沒有 PILOT_MIGRATE_SOURCE 行）")
	}
	for _, s := range sources[1:] {
		if s != sources[0] {
			return MigrateObservation{}, fmt.Errorf("playbook 回報了兩份不同的來源狀態（%+v 與 %+v），無法判定", sources[0], s)
		}
	}
	obs.Source = sources[0]

	if len(migrateTargetLine.FindAllString(text, -1)) != len(migrateTargetMarker.FindAllString(text, -1)) {
		return MigrateObservation{}, fmt.Errorf("PILOT_MIGRATE_TARGET 行格式不完整（需要 host、fresh、free_bytes）")
	}
	var targets []MigrateTarget
	for _, m := range migrateTargetMarker.FindAllStringSubmatch(text, -1) {
		free, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return MigrateObservation{}, fmt.Errorf("目標的可用空間 %q 不是整數", m[3])
		}
		targets = append(targets, MigrateTarget{Host: m[1], Fresh: m[2] == "true", FreeBytes: free})
	}
	if len(targets) == 0 {
		return MigrateObservation{}, fmt.Errorf("playbook 沒有回報目標主機的狀態（沒有 PILOT_MIGRATE_TARGET 行）")
	}
	for _, t := range targets[1:] {
		if t != targets[0] {
			return MigrateObservation{}, fmt.Errorf("playbook 回報了兩份不同的目標狀態（%+v 與 %+v），無法判定", targets[0], t)
		}
	}
	obs.Target = targets[0]

	agents, err := parseMigrateAgents(text)
	if err != nil {
		return MigrateObservation{}, err
	}
	obs.Agents = agents
	return obs, nil
}

// parseMigrateAgents reads every agent marker, in the order first seen. The same host reported again with the
// same outcome is one agent (several plays may print it); with a different outcome it is refused.
func parseMigrateAgents(text string) ([]MigrateAgent, error) {
	// A vault value "AGENT" prints the line as `PILOT_MIGRATE_<placeholder> host=...`: no agent line at all, which
	// would read as an observation of nobody (zero agents, no error). It is refused here by name.
	if err := migrateMarkersMasked(text); err != nil {
		return nil, err
	}
	if len(migrateAgentLine.FindAllString(text, -1)) != len(migrateAgentMarker.FindAllString(text, -1)) {
		return nil, fmt.Errorf("PILOT_MIGRATE_AGENT 行格式不完整（需要 host 與 outcome）")
	}
	seen := map[string]string{}
	var out []MigrateAgent
	for _, m := range migrateAgentMarker.FindAllStringSubmatch(text, -1) {
		switch m[2] {
		case MigrateAgentSwitched, MigrateAgentSkipped, MigrateAgentFailed, MigrateAgentWouldSwitch, MigrateAgentUnknown:
		default:
			return nil, fmt.Errorf("agent %s 的 outcome %q 不是 playbook 定義的值", m[1], m[2])
		}
		if prior, ok := seen[m[1]]; ok {
			if prior != m[2] {
				return nil, fmt.Errorf("agent %s 被回報了兩個不同的結果（%s 與 %s），無法判定", m[1], prior, m[2])
			}
			continue
		}
		seen[m[1]] = m[2]
		out = append(out, MigrateAgent{Host: m[1], Outcome: m[2]})
	}
	return out, nil
}

// ParseMigrateAgents reads the agent lines of a run that may not have printed its closing report (a failed one):
// the hosts the output shows and the outcome of each. A masked or conflicting line is an error, never "no agent".
func ParseMigrateAgents(output string) ([]MigrateAgent, error) {
	return parseMigrateAgents(clean(output))
}

// ParseMigrateResult reads the closing report of a run. Exactly one report is accepted (identical repeats are
// the same report); none, a malformed one, an outcome the playbook does not define or two different reports are
// errors. A run that exited 0 without it did not reach the end of the playbook.
func ParseMigrateResult(stdout string) (MigrateResult, []MigrateAgent, error) {
	result, agents, found, err := ReadMigrateResult(stdout)
	if err != nil {
		return MigrateResult{}, nil, err
	}
	if !found {
		return MigrateResult{}, nil, fmt.Errorf("playbook 的輸出沒有結果回報（PILOT_MIGRATE_RESULT）：沒有走到 playbook 的最後，不當作成功")
	}
	return result, agents, nil
}

// ReadMigrateResult is ParseMigrateResult for a caller that must tell "the run printed no report" (found false, no
// error) from a report it cannot read (an error): a failed run that reached the closing report moved the stack, and
// the command says so; one that did not has said nothing. Masked, malformed and conflicting reports are errors,
// never "absent".
func ReadMigrateResult(stdout string) (result MigrateResult, agents []MigrateAgent, found bool, err error) {
	text := clean(stdout)
	if err := migrateMarkersMasked(text); err != nil {
		return MigrateResult{}, nil, false, err
	}
	if len(migrateResultLine.FindAllString(text, -1)) != len(migrateResultMarker.FindAllString(text, -1)) {
		return MigrateResult{}, nil, false, fmt.Errorf("PILOT_MIGRATE_RESULT 行格式不完整（需要 outcome、source、target、version、agents_switched、agents_pending）")
	}
	var results []MigrateResult
	for _, m := range migrateResultMarker.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case MigrateOutcomeMigrated, MigrateOutcomeWouldMigrate:
		default:
			return MigrateResult{}, nil, false, fmt.Errorf("playbook 回報了未定義的 outcome %q", m[1])
		}
		if !managerReleasePattern.MatchString(m[4]) {
			return MigrateResult{}, nil, false, fmt.Errorf("playbook 回報的版本 %q 不是 4.14.x 的正式版本", m[4])
		}
		switched, _ := strconv.Atoi(m[5])
		pending, _ := strconv.Atoi(m[6])
		results = append(results, MigrateResult{Outcome: m[1], Source: m[2], Target: m[3], Version: m[4], AgentsSwitched: switched, AgentsPending: pending})
	}
	if len(results) == 0 {
		return MigrateResult{}, nil, false, nil
	}
	for _, r := range results[1:] {
		if r != results[0] {
			return MigrateResult{}, nil, false, fmt.Errorf("playbook 輸出了兩份不同的結果回報（%+v 與 %+v），無法判定", results[0], r)
		}
	}
	agents, err = parseMigrateAgents(text)
	if err != nil {
		return MigrateResult{}, nil, false, err
	}
	return results[0], agents, true, nil
}

// MigrateRescue is what the playbook's rescue reports it did after a failed move, one line, each field from a real
// return code and the helper's own answer. Cutover is "yes" (the source's migrated-away marker exists: the target
// owns the data), "no" (it does not) or "unknown" (it could not be read). The three step fields are "yes" (proven),
// "no" (not done or not proven) or "na" (did not apply). ClaimsKept says the writer claims and journals were left
// on purpose because a step was not proven.
type MigrateRescue struct {
	Cutover, TargetStopped, SourceResumed, TargetCleaned string
	ClaimsKept                                           bool
}

// ParseMigrateRescue reads the rescue's report out of a failed apply run. found is false when the run printed none:
// the rescue never ran, or died before it reported. Nothing is inferred from that; the caller must say "unknown".
// A masked line (ansible-core 2.22 and later), a line of a shape the playbook does not print and two different
// reports are errors, never a state: the caller treats them as unknown too, and says why.
func ParseMigrateRescue(output string) (rescue MigrateRescue, found bool, err error) {
	text := clean(output)
	if err := migrateMarkersMasked(text); err != nil {
		return MigrateRescue{}, false, err
	}
	lines := migrateRescueLine.FindAllString(text, -1)
	matches := migrateRescueMarker.FindAllStringSubmatch(text, -1)
	if len(lines) != len(matches) {
		return MigrateRescue{}, false, fmt.Errorf("PILOT_MIGRATE_RESCUE 行格式不完整（需要 cutover、target_stopped、source_resumed、target_cleaned、claims_kept）")
	}
	var reports []MigrateRescue
	for _, m := range matches {
		reports = append(reports, MigrateRescue{Cutover: m[1], TargetStopped: m[2], SourceResumed: m[3], TargetCleaned: m[4], ClaimsKept: m[5] == "yes"})
	}
	if len(reports) == 0 {
		return MigrateRescue{}, false, nil
	}
	for _, r := range reports[1:] {
		if r != reports[0] {
			return MigrateRescue{}, false, fmt.Errorf("playbook 輸出了兩份不同的 rescue 回報，無法判定")
		}
	}
	return reports[0], true, nil
}

// Recovered is true only when the rescue proved the whole pre-cutover recovery: the cutover did not happen, B's
// containers are gone (or never existed), A is back and answering, and B's leftovers are removed.
func (r MigrateRescue) Recovered() bool {
	ok := func(v string) bool { return v == "yes" || v == "na" }
	return r.Cutover == "no" && ok(r.TargetStopped) && ok(r.SourceResumed) && ok(r.TargetCleaned) && !r.ClaimsKept
}

// migrateSourceBackStep names what resume-source proves of A: its three containers run and the manager and the
// indexer answer, and its restart policies are the recorded ones. It is true whether or not the run ever stopped A
// (a refusal under the writer claim, before the first change, sends the rescue through resume-source for a stack that
// never stopped), so it must not say "restarted".
const migrateSourceBackStep = "A 的三個容器在跑、manager 與 indexer 回應"

// migrateStep words one rescue step's result: only what the report proves, "not done or not proven" otherwise.
func migrateStep(name, value string) string {
	switch value {
	case "yes":
		return name + "：已證實"
	case "na":
		return name + "：不適用"
	}
	return name + "：沒有做完或沒有證實"
}

// Describe says, from the report alone, what state the two hosts were left in. It never claims a step the report
// does not prove, and tells the operator what to check when one is not.
func (r MigrateRescue) Describe(source, target string) string {
	switch {
	case r.Cutover == "yes":
		return fmt.Sprintf("切換已經發生（%s 的 migrated-away 標記存在）：%s 維持停止、%s 持有資料，不要啟動 %s；agent 的切換依 runbook 處理。", source, source, target, source)
	case r.Cutover == "unknown":
		text := fmt.Sprintf("讀不到 %s 的 migrated-away 標記，不知道切換有沒有發生；rescue 沒有啟動或移除任何東西。先依 runbook 檢查 %s 與 %s；%s 與 %s 不可同時執行 manager。", source, source, target, source, target)
		if r.ClaimsKept {
			text += "rescue 決定不釋放 writer claim；journal 與 claim 的實況看 PILOT_MIGRATE_CLEANUP。"
		}
		return text
	case r.Recovered():
		return fmt.Sprintf("切換沒有發生，已回復（%s；%s；%s）。writer claim、暫時金鑰與 journal 有沒有收乾淨，只看 PILOT_MIGRATE_CLEANUP 的回報（claims_kept 只是 rescue 的決定，不是釋放的結果）。",
			migrateStep("B 的容器移除", r.TargetStopped), migrateStep(migrateSourceBackStep, r.SourceResumed), migrateStep("B 上本次建立的東西的清理", r.TargetCleaned))
	}
	text := fmt.Sprintf("切換沒有發生，但回復沒有全部證實（%s；%s；%s）。", migrateStep("B 的容器移除", r.TargetStopped), migrateStep(migrateSourceBackStep, r.SourceResumed), migrateStep("B 上本次建立的東西的清理", r.TargetCleaned))
	if r.ClaimsKept {
		text += "沒有證實的步驟之後的動作都沒有做，rescue 決定不釋放 writer claim；journal 只在對應的步驟被證實時才會被刪，哪些 journal 還在看 PILOT_MIGRATE_CLEANUP；先依 runbook 檢查兩台主機，不要重跑。"
	}
	return text
}

// MigrateCleanup is what the playbook's closing bookkeeping reports: for each of the two hosts (by role, never by
// name), whether the temporary transfer key was removed, the Wazuh writer claim released and this run's journal
// cleared. Every field is a result judged from a return code, in one place in the playbook: "removed", "released"
// and "cleared" only from rc 0 (a journal also from a proven rescue step that deletes it); "kept" is a claim or a
// journal the recovery deliberately did not release or delete (the source's journal holds the original restart
// policies, so "kept" is never "nothing left"); "na" is nothing to do; "left" is anything else (an unreachable
// host, a failure, no result, a journal that nothing deleted). It is the result; the rescue's claims_kept is only a
// decision.
type MigrateCleanup struct {
	SourceKey, TargetKey         string
	SourceClaim, TargetClaim     string
	SourceJournal, TargetJournal string
}

// ParseMigrateCleanup reads the bookkeeping report out of an apply run. found is false when the run printed none:
// the always section never ran or died before it reported; nothing is inferred from that and the caller says
// "unknown". A masked line (ansible-core 2.22 and later), a value the playbook does not define and two different
// reports are errors, never a state.
func ParseMigrateCleanup(output string) (cleanup MigrateCleanup, found bool, err error) {
	text := clean(output)
	if err := migrateMarkersMasked(text); err != nil {
		return MigrateCleanup{}, false, err
	}
	lines := migrateCleanupLine.FindAllString(text, -1)
	matches := migrateCleanupMarker.FindAllStringSubmatch(text, -1)
	if len(lines) != len(matches) {
		return MigrateCleanup{}, false, fmt.Errorf("PILOT_MIGRATE_CLEANUP 行格式不完整（需要 source_key、target_key、source_claim、target_claim、source_journal、target_journal，且值只能是 playbook 定義的）")
	}
	var reports []MigrateCleanup
	for _, m := range matches {
		reports = append(reports, MigrateCleanup{SourceKey: m[1], TargetKey: m[2], SourceClaim: m[3], TargetClaim: m[4], SourceJournal: m[5], TargetJournal: m[6]})
	}
	if len(reports) == 0 {
		return MigrateCleanup{}, false, nil
	}
	for _, r := range reports[1:] {
		if r != reports[0] {
			return MigrateCleanup{}, false, fmt.Errorf("playbook 輸出了兩份不同的 CLEANUP 回報，無法判定")
		}
	}
	return reports[0], true, nil
}

// Left names, by host, what the bookkeeping left behind: the temporary key still authorized, the writer claim still
// held, the journal still there. Empty when nothing was left.
func (c MigrateCleanup) Left(source, target string) []string {
	var out []string
	add := func(host, what, value string) {
		if value == "left" {
			out = append(out, host+" 的 "+what)
		}
	}
	add(source, "暫時金鑰沒有移除", c.SourceKey)
	add(target, "暫時金鑰沒有移除", c.TargetKey)
	add(source, "writer claim 沒有釋放", c.SourceClaim)
	add(target, "writer claim 沒有釋放", c.TargetClaim)
	add(source, "journal 沒有清除", c.SourceJournal)
	add(target, "journal 沒有清除", c.TargetJournal)
	return out
}

// Kept names the hosts whose writer claim the recovery deliberately kept.
func (c MigrateCleanup) Kept(source, target string) []string {
	var out []string
	if c.SourceClaim == "kept" {
		out = append(out, source)
	}
	if c.TargetClaim == "kept" {
		out = append(out, target)
	}
	return out
}

// JournalKept names the hosts whose journal the recovery deliberately did not delete.
func (c MigrateCleanup) JournalKept(source, target string) []string {
	var out []string
	if c.SourceJournal == "kept" {
		out = append(out, source)
	}
	if c.TargetJournal == "kept" {
		out = append(out, target)
	}
	return out
}

// Describe says what the bookkeeping report proves and what it does not. Every clause comes from one field and one
// value: "removed", "released" and "cleared" are said only for those values, "kept" is said as kept (the source's
// journal is the only record of the original restart policies), "left" is said as not done, and "na" is never
// worded as done. "Everything is clean" is said only when no field is kept or left; a "na" field had nothing to do.
func (c MigrateCleanup) Describe(source, target string) string {
	var parts []string
	if left := c.Left(source, target); len(left) > 0 {
		parts = append(parts, "收尾沒有做完："+strings.Join(left, "、")+"；依 runbook §5.3 對應的步驟處理。")
	}
	if kept := c.Kept(source, target); len(kept) > 0 {
		parts = append(parts, "writer claim 依 rescue 的決定保留在 "+strings.Join(kept, "、")+"。")
	}
	if kept := c.JournalKept(source, target); len(kept) > 0 {
		text := "journal 依 rescue 的決定保留在 " + strings.Join(kept, "、") + "，沒有刪除"
		if c.SourceJournal == "kept" {
			text += "（" + source + " 的 journal 記著三個容器原本的 restart policy，手動收尾要先讀它、還原後才可刪，見 runbook §5.3）"
		}
		parts = append(parts, text+"。")
	}
	hostsWith := func(sv, tv, want string) []string {
		var hosts []string
		if sv == want {
			hosts = append(hosts, source)
		}
		if tv == want {
			hosts = append(hosts, target)
		}
		return hosts
	}
	// Clean means no field is left or kept; a field that is "na" had nothing to remove for that host.
	clean, notApplicable := len(parts) == 0, false
	if clean {
		for _, v := range []string{c.SourceKey, c.TargetKey, c.SourceClaim, c.TargetClaim, c.SourceJournal, c.TargetJournal} {
			switch v {
			case "removed", "released", "cleared":
			case "na":
				notApplicable = true
			default:
				clean = false
			}
		}
	}
	if clean && notApplicable {
		return "暫時金鑰、writer claim 與 journal 都已收乾淨（PILOT_MIGRATE_CLEANUP；回報為 na 的項目沒有東西要處理）。"
	}
	if clean {
		return "暫時金鑰、writer claim 與 journal 都已收乾淨（PILOT_MIGRATE_CLEANUP）。"
	}
	var done []string
	for _, item := range []struct{ what, sv, tv, want string }{
		{"暫時金鑰已移除", c.SourceKey, c.TargetKey, "removed"},
		{"writer claim 已釋放", c.SourceClaim, c.TargetClaim, "released"},
		{"journal 已清除", c.SourceJournal, c.TargetJournal, "cleared"},
	} {
		if hosts := hostsWith(item.sv, item.tv, item.want); len(hosts) > 0 {
			done = append(done, strings.Join(hosts, "、")+" 的 "+item.what)
		}
	}
	if len(done) > 0 {
		parts = append(parts, "回報顯示已完成："+strings.Join(done, "；")+"（PILOT_MIGRATE_CLEANUP）。")
	}
	if len(parts) == 0 {
		return "PILOT_MIGRATE_CLEANUP 沒有回報任何已完成或保留的項目（都是不適用）。"
	}
	return strings.Join(parts, "")
}

// DescribeMigrateCleanup is the operator's sentence about the bookkeeping for a run that failed: from the report
// when there is one, and "unknown" (with what to check) when there is none or it cannot be read.
func DescribeMigrateCleanup(output, source, target string) string {
	cleanup, found, err := ParseMigrateCleanup(output)
	switch {
	case err != nil:
		return "writer claim、暫時金鑰、journal 是否已清除：讀不到 PILOT_MIGRATE_CLEANUP 回報（" + err.Error() + "），不知道；依 runbook §5.3 檢查 " + source + " 與 " + target + "。"
	case !found:
		return "writer claim、暫時金鑰、journal 是否已清除：不知道（沒有 PILOT_MIGRATE_CLEANUP 回報）；依 runbook §5.3 檢查 " + source + " 與 " + target + "。"
	}
	return cleanup.Describe(source, target)
}

// Recap is one host's line of ansible-playbook's PLAY RECAP.
type Recap struct {
	OK, Changed, Unreachable, Failed int
}

// ParseRecapHost reads host's counts out of the LAST PLAY RECAP of a run, and whether the host was in it. A recap
// Ansible masked (ansible.RecapMasked: a banner, a host name or a count that holds the placeholder) is not read: the
// host is not found in it, and CheckMigrateRecap, the caller that decides, asks first and says why.
func ParseRecapHost(output, host string) (Recap, bool) {
	text := clean(output)
	if ansible.RecapMasked(text) {
		return Recap{}, false
	}
	idx := strings.LastIndex(text, "PLAY RECAP")
	if idx < 0 {
		return Recap{}, false
	}
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(host) + `\s*:\s+ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)`)
	m := re.FindStringSubmatch(text[idx:])
	if m == nil {
		return Recap{}, false
	}
	var r Recap
	r.OK, _ = strconv.Atoi(m[1])
	r.Changed, _ = strconv.Atoi(m[2])
	r.Unreachable, _ = strconv.Atoi(m[3])
	r.Failed, _ = strconv.Atoi(m[4])
	return r, true
}

// CheckMigrateRecap requires BOTH hosts to be in the recap with no failure and no unreachable host: a playbook
// that exited 0 without having processed the source or the target did not migrate anything (AGENTS.md §5.8).
//
// A recap that Ansible masked (issue #455) is neither a pass nor "the host was not processed": it is an error that
// wraps ansible.ErrMaskedRecap (errors.Is), whatever the lines that happen to parse say.
func CheckMigrateRecap(output, source, target string) error {
	if _, _, err := ansible.LocateRecap(clean(output)); err != nil {
		return fmt.Errorf("PLAY RECAP 被遮蔽，無法確認 %s 與 %s 被處理，不當作成功：%w", source, target, err)
	}
	for _, host := range []string{source, target} {
		recap, ok := ParseRecapHost(output, host)
		switch {
		case !ok:
			return fmt.Errorf("PLAY RECAP 沒有主機 %s：沒有任何東西被處理到它，不當作成功", host)
		case recap.Failed != 0 || recap.Unreachable != 0:
			return fmt.Errorf("PLAY RECAP 的主機 %s 回報 failed=%d unreachable=%d，不當作成功", host, recap.Failed, recap.Unreachable)
		}
	}
	return nil
}

// ValidateFor refuses an observation that is not about the two hosts the command asked about. The playbook picks
// its hosts from the same two names, so a mismatch means the report is not for this run.
func (o MigrateObservation) ValidateFor(source, target string) error {
	if o.Source.Host != source {
		return fmt.Errorf("playbook 回報的來源主機是 %s，不是 --from %s", o.Source.Host, source)
	}
	if o.Target.Host != target {
		return fmt.Errorf("playbook 回報的目標主機是 %s，不是 --to %s", o.Target.Host, target)
	}
	return nil
}

// MigratePlan is the decision for one observation: the command either goes on to ask for confirmation or refuses
// with every reason it found. It only classifies; the playbook still decides, on the hosts, under the writer
// claim, whether each step is permitted.
type MigratePlan struct {
	Observation MigrateObservation
	Reasons     []string
}

// PlanManagerMigrate decides what to do about an observation.
func PlanManagerMigrate(obs MigrateObservation) MigratePlan {
	plan := MigratePlan{Observation: obs}
	if obs.Source.Reader {
		plan.Reasons = append(plan.Reasons, fmt.Sprintf("來源 %s 已有主機 rsyslog reader：reader 的 offset 與 queue 狀態不在 volume 內，搬移會重送或漏送告警，v1 一律拒絕", obs.Source.Host))
	}
	if !obs.Target.Fresh {
		plan.Reasons = append(plan.Reasons, fmt.Sprintf("目標 %s 不是全新的：它已有 Wazuh 中央元件的痕跡（容器、volume、/opt/pilot/wazuh-docker 或 writer marker），搬移不會覆寫它", obs.Target.Host))
	}
	return plan
}

// Refused is whether the command must stop before asking anything.
func (p MigratePlan) Refused() bool { return len(p.Reasons) > 0 }

// HumanBytes renders a byte count for the plan (binary units, one decimal place).
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	value, exp := float64(n), 0
	for value >= unit && exp < 4 {
		value /= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", value, "KMGT"[exp-1])
}

// RenderPlan prints what the command found and what it is about to do. The warnings the spec requires are
// always there: the services that stop, what the data guarantee does not cover, and that the operator must
// change the inventory afterwards.
func (p MigratePlan) RenderPlan(w io.Writer) {
	s, t := p.Observation.Source, p.Observation.Target
	fmt.Fprintf(w, "來源 A：%s　Wazuh 版本 %s　已註冊 agent %d（其中 Active %d）　資料 %s（%d 個 volume）\n", s.Host, s.Version, s.Agents, s.Active, HumanBytes(s.Bytes), s.Volumes)
	fmt.Fprintf(w, "目標 B：%s　可用空間 %s　全新：%s\n", t.Host, HumanBytes(t.FreeBytes), yesNo(t.Fresh))
	if len(p.Observation.Agents) > 0 {
		fmt.Fprintf(w, "會被切換到 B 的 wazuh-fim 主機：%s\n", agentHosts(p.Observation.Agents))
	}
	if p.Refused() {
		fmt.Fprintln(w)
		for _, reason := range p.Reasons {
			fmt.Fprintf(w, "❌ 拒絕：%s。沒有變更任何東西。\n", reason)
		}
		return
	}
	fmt.Fprintf(w, "\n將把 manager %s 從 %s 搬到 %s（冷備份串流）：\n", s.Version, s.Host, t.Host)
	fmt.Fprintf(w, "  • 停止 %s 上的 manager、dashboard、indexer 三個服務：中央停止接收與查詢事件，直到切換完成\n", s.Host)
	fmt.Fprintln(w, "  • 在 A 冷備份全部 persistent volume 與 /opt/pilot/wazuh-docker，以本次 run 才存在的暫時金鑰傳到 B，B 驗證 sha256 後還原並啟動")
	fmt.Fprintln(w, "  • B 的資料驗證通過（版本、client.keys、agent 登記數、索引文件數、檔案清單）之後才把 wazuh-fim agent 切換到 B")
	fmt.Fprintf(w, "  • %s 上的資料全程不被修改，搬完後容器維持停止、資料保留作為回復點\n", s.Host)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "⚠️  資料保證的範圍：A 在停機那一刻已經持有的資料會在 B 上逐位元組等價。停機期間 agent 仍在送出的事件不在保證內：")
	fmt.Fprintln(w, "    agent 端有自己的送出緩衝，緩衝滿了之後的事件會被 agent 丟掉，hotfix 無法讓它們進入 manager。")
	fmt.Fprintf(w, "⚠️  搬完後請把 inventory 的 wazuh-manager group 從 %s 換成 %s；沒換之前不要對 %s 跑 pilot deploy（會在 A 重新啟動 manager，兩個 manager 同時持有同一份 client.keys）。\n", s.Host, t.Host, s.Host)
}

func yesNo(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

func agentHosts(agents []MigrateAgent) string {
	names := make([]string, 0, len(agents))
	for _, a := range agents {
		names = append(names, a.Host)
	}
	return strings.Join(names, "、")
}

// JudgeMigrateResult decides whether an apply's closing report is the migration the operator confirmed. The
// report must be `migrated`, for exactly the two hosts and the release that were confirmed, with every agent
// switched or deliberately left alone: a failed agent, an agent still pending, or counts that disagree with the
// agent lines are not a success. A failure after the target was verified never means the source is started again.
func JudgeMigrateResult(result MigrateResult, agents []MigrateAgent, source, target, version string) error {
	if result.Outcome != MigrateOutcomeMigrated {
		return fmt.Errorf("套用回報 outcome=%s（必須是 %s），不當作成功", result.Outcome, MigrateOutcomeMigrated)
	}
	if result.Source != source || result.Target != target || result.Version != version {
		return fmt.Errorf("套用回報 %s → %s（%s），與確認的 %s → %s（%s）不符，不當作成功", result.Source, result.Target, result.Version, source, target, version)
	}
	switched, failed := 0, []string{}
	for _, a := range agents {
		switch a.Outcome {
		case MigrateAgentSwitched:
			switched++
		case MigrateAgentFailed:
			failed = append(failed, a.Host)
		case MigrateAgentWouldSwitch:
			return fmt.Errorf("套用回報 agent %s 是 %s（那是唯讀執行才會有的結果），不當作成功", a.Host, a.Outcome)
		case MigrateAgentUnknown:
			return fmt.Errorf("套用回報 agent %s 的結果是 %s（playbook 沒能證實它被切換），不當作成功", a.Host, a.Outcome)
		}
	}
	if switched != result.AgentsSwitched {
		return fmt.Errorf("套用回報 agents_switched=%d，但 agent 行只有 %d 台 switched，無法判定，不當作成功", result.AgentsSwitched, switched)
	}
	if len(failed) > 0 {
		return fmt.Errorf("agent 切換失敗：%s；B 已持有資料且驗證通過，A 不會自動啟動（會造成兩個 manager 同時持有同一份 client.keys），請依 runbook 重跑 agent 切換", strings.Join(failed, "、"))
	}
	if result.AgentsPending != 0 {
		return fmt.Errorf("仍有 %d 個 agent 尚未切換到 %s；B 已持有資料，A 不會自動啟動，請依 runbook 重跑 agent 切換", result.AgentsPending, target)
	}
	return nil
}

package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The recurrence guard for what pilot reads out of the output Ansible DISPLAYS (issue #455, class
// masked-output-read-as-value; AGENTS.md section 5.10 and 5.12). ansible-core 2.22 and later print
// a placeholder for every vault-decrypted value in what Ansible displays: a PLAY RECAP, the task
// results, the JSON and one-line callbacks, a `debug` message. A reader that takes a count, a host
// name, a marker or an echoed number out of such text and acts on it acts on the placeholder
// (a recap line that does not parse adds up to "changed=0"; an echoed 2 that is masked is read as
// "no rc echoed" and the process rc, which is 0 for that idiom, passes the row). pilot reads values
// from channels Ansible does not mask: `ansible-inventory --output` (the guard of the listing
// readers, ansible_masked_listing_guard_test.go), the pilot_result stats file, and a file a module
// writes. Everything else is displayed output, and this guard makes every reader of it say what it
// does with the placeholder.
//
// What it finds, in the Go code of cmd/ and internal/ (not in tests): a function that contains, or
// refers to a package-level constant or variable that contains, a string literal that
//   - names the recap ("PLAY RECAP") or one of its columns ("changed=", "unreachable=",
//     "skipped=", "rescued="),
//   - names a stdout callback ("STDOUT_CALLBACK", "ansible.posix.json", "--one-line" or the one-line
//     "(stdout)" wrapper), or is the struct tag of the top of a decoded callback document
//     (`json:"plays"`; a package-level TYPE whose tags name it makes every function that mentions
//     the type a reader, the way a constant does),
//   - names an output marker: a PILOT_* name that a playbook or an image prints
//     (playbooks/apply, playbooks/decommission, playbooks/check, images), other than an environment
//     variable (an argument of Getenv/LookupEnv/Setenv, or a `$NAME` reference in prose); a
//     `NAME=true` or `NAME=false` whose NAME a playbook or an image prints (IPA_CLIENT_ENROLLED=true,
//     WAZUH_AGENT_ENROLLED=true, GATEWAY_SCOPE_READY=true: the marker that says a step has nothing
//     to do, and that a masked value turns into `NAME=<placeholder>`); the HOST_INSPECT block
//     marker; and the `ID: n, Name: x,` entries of the Wazuh agent list.
//
// Each such function must be in displayedOutputReaders with a class, a reason and, for a reader
// that refuses or fails closed, the identifiers its body must call (the check itself, so that
// taking it out fails here and not only in the reader's test) and the tests that prove it (every
// one must exist). An entry whose function is gone, or whose function no longer reads displayed
// output, is reported. What it does not see: a reader of displayed output whose strings are built
// at run time or live in a template file; a PILOT_* marker no playbook or image prints (a new
// emitter in a file outside the directories above); a Python helper's output; a decoder of a
// result that does not declare the `plays` envelope (a reader of a `host | STATUS => {...}` result
// line or of a slurp's `content`: internal/networkcheck/probe.go and internal/sandbox/ssh.go read
// those, are not classified here, and have not been checked for a masked field name or value, a
// follow-up of #455); and whether a reader's own refusal is right, which is its test. The guard of the `ansible-inventory` readers
// is ansible_masked_listing_guard_test.go; this one is its counterpart for what Ansible displays.

type displayedClass string

const (
	// displayedRefuses: reads the displayed output and refuses what holds the placeholder, with an
	// error that says why (ansible.ErrMaskedRecap, ansible.MaskedDisplayCause, ...).
	displayedRefuses displayedClass = "refuses"
	// displayedFailsClosed: reads the displayed output, and a masked value cannot become a pass, a
	// zero or a name: the reason says why, and a test shows it.
	displayedFailsClosed displayedClass = "fails-closed"
	// displayedUnmasked: reads a value from a channel Ansible does not mask; what it names is the
	// way it asks for that channel.
	displayedUnmasked displayedClass = "unmasked-channel"
	// displayedNotReader: names the output without reading a value from it (a banner, a log
	// record, help text, an environment setting, a record that is written and not read back).
	displayedNotReader displayedClass = "not-a-reader"
	// displayedFollowUp: reads the displayed output and does not refuse the masked one yet; the
	// reason says what is lost and where it is tracked. Each one is reported to the maintainers.
	displayedFollowUp displayedClass = "follow-up"
)

type displayedReader struct {
	class  displayedClass
	reason string
	// calls are identifiers the function must call: the refusal itself.
	calls []string
	// tests are the tests that prove the refusal or the fail-closed reading; each must exist.
	tests []string
}

// displayedOutputReaders is every function that reads output Ansible displays, keyed
// "<path from the module root>::<function>".
var displayedOutputReaders = map[string]displayedReader{
	// ---- reads the PLAY RECAP: counts, host names
	"cmd/pilot/cmd/vm_target.go::idempotencyChangedCount": {class: displayedRefuses,
		reason: "the sum of changed= over the recap is the idempotency verdict of `pilot vm-target test` and of the deploy transaction: a masked recap is an error (ansible.ErrMaskedRecap) and no longer adds up to 0",
		calls:  []string{"LocateRecap"}, tests: []string{"TestIdempotencyChangedCountRefusesAMaskedRecap", "TestIdempotencyChangedCountRefusesAMaskedBanner"}},
	"cmd/pilot/cmd/deploy.go::executeDeploymentTransaction": {class: displayedRefuses,
		reason: "the deploy transaction's idempotency step: it takes the count from idempotencyChangedCount and a masked recap fails the step with the reason instead of passing it as changed=0",
		calls:  []string{"idempotencyChangedCount"}, tests: []string{"TestDeployIdempotencyStepReadsTheRecapOnlyWhenItIsReal"}},
	"cmd/pilot/cmd/vm_target.go::runVtTestChain": {class: displayedRefuses,
		reason: "`vm-target test`'s L6 step: runRecordedIdempotencyStreams reads the count through idempotencyChangedCount, and a masked recap fails the step (the \"changed=0\" in this function is the message of a pass that already happened)",
		calls:  []string{"runRecordedIdempotencyStreams"}, tests: []string{"TestRecordedIdempotencySemanticsAndRollbackAttribution"}},
	"cmd/pilot/cmd/vm_target_topology.go::runTopologyTestPipeline": {class: displayedRefuses,
		reason: "`vm-target topology test`'s L6 step: the same runRecordedIdempotencyStreams as runVtTestChain",
		calls:  []string{"runRecordedIdempotencyStreams"}, tests: []string{"TestRecordedIdempotencySemanticsAndRollbackAttribution"}},
	"internal/evidence/recap.go::ParseRecap": {class: displayedRefuses,
		reason: "the per-host table of the evidence record and the idempotency steps' counts: a masked recap is an error (ansible.ErrMaskedRecap), not a table of renamed or missing hosts",
		calls:  []string{"RecapMasked"}, tests: []string{"TestParseRecapRefusesAMaskedRecap", "TestParseRecapRefusesAMaskedBanner", "TestParseRecapOfOutputWithNoRecapIsNotRefused", "TestEvidenceStepRefusesAMaskedRecap", "TestEvidenceStepRefusesAMaskedBanner"}},
	"internal/evidence/record.go::(*Record).Markdown": {class: displayedNotReader,
		reason: "writes the evidence record from the table ParseRecap returned (a masked recap never gets here); nothing is read back from the text it writes"},
	"internal/evidence/record.go::recapCell": {class: displayedNotReader,
		reason: "formats one cell of that table from the counts ParseRecap already read"},
	"internal/repair/reapply_executor.go::parseRecapChanged": {class: displayedRefuses,
		reason: "the changed= count the reapply apply reports: a masked recap is -1 with ansible.ErrMaskedRecap (changed=12 printed as changed=1<placeholder> was read as 1)",
		calls:  []string{"LocateRecap"}, tests: []string{"TestParseRecapChangedRefusesAMaskedRecap", "TestParseRecapChangedRefusesAMaskedBanner", "TestReapplyExecuteWithholdsTheCountOfAMaskedRecap", "TestRepairReapplyApplyHandlerDoesNotReportAPartialMaskedCount"}},
	"internal/repair/reapply_preview_ansible.go::previewSkippedCount": {class: displayedRefuses,
		reason: "decides whether a check-mode preview can be trusted: skipped=<placeholder> was read as \"none skipped\", and a masked banner (a vault value `PLAY`) was read as \"no recap\", which is the same thing; both are ansible.ErrMaskedRecap through LocateRecap, and runPreview makes the preview unsupported with the reason",
		calls:  []string{"LocateRecap"}, tests: []string{"TestPreviewSkippedCountRefusesAMaskedRecap", "TestPreviewSkippedCountRefusesAMaskedBanner", "TestBuildReapplyPlanDoesNotTrustAMaskedCheckModePreview", "TestBuildReapplyPlanDoesNotTrustAMaskedBannerPreview", "TestRepairReapplyPlanHandlerMarksAMaskedPreviewUnsupported", "TestLiveMaskedBannerDoesNotMakeACheckModePreviewTrusted"}},
	"internal/repair/reapply_plan.go::runPreview": {class: displayedRefuses,
		reason: "decides whether a check-mode preview is supported: the skipped count and the recap's presence come from previewSkippedCount and hasRecapLine (both ask the masking first), so a masked recap and a masked banner are unsupported with the reason, and so is a run that exited 0 with no recap to read; the name \"PLAY RECAP\" in its text is the message",
		calls:  []string{"previewSkippedCount", "hasRecapLine"}, tests: []string{"TestBuildReapplyPlanDoesNotTrustAMaskedCheckModePreview", "TestBuildReapplyPlanDoesNotTrustAMaskedBannerPreview", "TestBuildReapplyPlanDoesNotTrustAZeroExitWithNoRecap", "TestLiveMaskedBannerDoesNotMakeACheckModePreviewTrusted"}},
	"internal/repair/reapply_preview_ansible.go::hasRecapLine": {class: displayedRefuses,
		reason: "asks whether the run got as far as a recap (a nonzero exit with no recap means it did not). One word of \"PLAY RECAP\" is enough for ansible-core 2.22 to mask the banner (a vault value `PLAY` prints it as `<placeholder> RECAP ***`), so the literal banner is not a safe anchor: a masked banner is a banner that is there (ansible.RecapMasked), and the preview is then refused for its masking and not for \"exit 0 with no recap\"",
		calls:  []string{"RecapMasked"}, tests: []string{"TestHasRecapLineCountsAMaskedBanner", "TestBuildReapplyPlanDoesNotTrustAMaskedBannerPreview", "TestBuildReapplyPlanDoesNotTrustAZeroExitWithNoRecap"}},
	"cmd/pilot/cmd/deploy_dependency_plan.go::playRecapHosts": {class: displayedRefuses,
		reason: "returns the names in the recap and whether there is one. A masked name or a line whose counts are masked equals no inventory host (a host can only be missing, never wrongly present), but a masked BANNER (a vault value `PLAY`) is not in the output to be found, and \"no recap\" is what checkAppliedHosts tolerates when it is not asked for every host (a non-default stdout callback prints none): it asks ansible.RecapMasked first and answers ansible.ErrMaskedRecap",
		calls:  []string{"RecapMasked"}, tests: []string{"TestCheckAppliedHostsRefusesAMaskedBanner", "TestCheckAppliedHostsSaysWhenTheRecapIsMasked", "TestLiveMaskedBannerIsRefusedByTheDeployReaders"}},
	"cmd/pilot/cmd/deploy_dependency_plan.go::checkAppliedHosts": {class: displayedRefuses,
		reason: "rejects a run that exited 0 without applying to the hosts it was run for: a host missing from a masked recap stays a refusal and the message says the recap is masked, and what to do (maskedRecapNote)",
		calls:  []string{"maskedRecapNote", "playRecapHosts"}, tests: []string{"TestCheckAppliedHostsSaysWhenTheRecapIsMasked", "TestCheckAppliedHostsRefusesAMaskedBanner", "TestDeployRefusesAMaskedBannerInPreviewAndApply"}},
	"internal/ansible/runner.go::FilterOutput": {class: displayedNotReader,
		reason: "trims what is shown to a person or an agent to the task headers, changes, failures and the recap; it keeps or drops whole lines by their first words and reads no value"},
	"internal/ansible/output_mask.go::RecapMasked": {class: displayedRefuses,
		reason: "the check itself: whether the recap holds the placeholder, or its banner is the masked part (a line of the banner's shape: the placeholder and pieces that are parts of the words PLAY RECAP)",
		calls:  []string{"Masked", "maskedBannerLine"}, tests: []string{"TestRecapMaskedReadsOnlyTheRecap", "TestRecapMaskedFindsAMaskedBanner", "TestRecapMaskedBannerShape", "TestRecapMaskedIsNotMaskedOutputInGeneral", "TestErrMaskedRecapSaysWhyAndWhatToDo"}},
	"internal/ansible/output_mask.go::maskedBannerLine": {class: displayedRefuses,
		reason: "the shape test of RecapMasked for one line: it names the banner's words and reads no value",
		calls:  []string{"Masked"}, tests: []string{"TestRecapMaskedBannerShape"}},
	"internal/ansible/output_mask.go::LocateRecap": {class: displayedRefuses,
		reason: "how a reader finds the recap: a masked recap is ansible.ErrMaskedRecap, never \"there is none\"; the banner is looked for only after RecapMasked said no",
		calls:  []string{"RecapMasked"}, tests: []string{"TestLocateRecap"}},
	"internal/ansible/log_policy.go::redactionRules": {class: displayedNotReader,
		reason: "the redaction rules of the controller log: the PLAY RECAP banner ends a record there; no value is read"},
	"internal/ansible/log_policy.go::(*streamRedactor).endsCarriedKey": {class: displayedNotReader,
		reason: "the same banner as an end-of-record marker of the redactor; no value is read"},
	"cmd/pilot/cmd/vm_target.go::init": {class: displayedNotReader,
		reason: "help text of `vm-target test`, which says L6 checks that changed=0"},
	"cmd/pilot/cmd/vm_target_topology.go::init": {class: displayedNotReader,
		reason: "help text of `vm-target topology test`, which says the evidence record holds every step's PLAY RECAP"},
	"cmd/pilot-agent-controller/remediation_cli.go::newReapplyProposeCmd": {class: displayedNotReader,
		reason: "prints the preview's changed count the controller's API returned (repair.ReapplyPreview, guarded above); it reads no Ansible output"},
	"cmd/pilot-agent-controller/remediation_cli.go::newReapplyExecuteCmd": {class: displayedNotReader,
		reason: "prints the changed count of the controller's API result (ReapplyExecuteResult, which withholds a masked count); it reads no Ansible output"},
	"internal/accessgrants/probe_failure.go::summarizeAnsibleFailure": {class: displayedFollowUp,
		reason: "builds the operator-facing text for a probe run that the exit status already failed, and uses the recap to drop the `fatal:` lines of hosts that recovered: a recap line whose counts are masked does not parse, and its host's fatal description can be dropped from the text (the failure stands; the text is shorter). Tracked with the other readers of #455's class; nothing is concluded from it"},

	// ---- reads the JSON and one-line callbacks
	"cmd/pilot/cmd/vm_target.go::runVtPlaybookJSON": {class: displayedNotReader,
		reason: "`vm-target run --json` prints a summary of the stats of the JSON callback; the exit status of the run, which it returns, is the verdict, and a masked document is a parse warning or a renamed host in a summary, nothing that a caller reads"},
	"cmd/pilot/cmd/ansible_json_result.go::summarizeAnsibleJSONResult": {class: displayedNotReader,
		reason: "renders the summary runVtPlaybookJSON prints (a masked number is invalid JSON and never gets here); the text is shown, not read back"},
	"cmd/pilot/cmd/deploy_facts.go::probeHostFacts": {class: displayedFailsClosed,
		reason: "reads distro;version;cpu;ram;disk out of the JSON callback: a masked number does not parse, so the host has no facts (a probe that did not answer, a preflight warning) and never facts with another number; a masked word is shown as the probe printed it",
		tests:  []string{"TestHostFactsProbeOutputThatIsMaskedIsNotFacts"}},
	"cmd/pilot/cmd/deploy_facts.go::extractAdHocStdout": {class: displayedRefuses,
		reason: "reads stdout, rc, failed and unreachable out of one host's JSON result: a result whose field NAME is the placeholder (a vault value `stdout`, `rc` or `failed`) is an error that says so, through ansible.DecodeResult, and no longer reads as an empty stdout or a success",
		calls:  []string{"DecodeResult"}, tests: []string{"TestExtractAdHocStdoutRefusesAMaskedResultKey"}},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::execDiagnoseAdHoc": {class: displayedNotReader,
		reason: "(under realDiagnoseAdHocRunner, which only adds the literal-argument assertion) starts the ad-hoc run with the JSON callback and returns its document; the reader is diagnose.DecodeAdHocResult, which refuses a masked step and a masked field name (TestDecodeAdHocResultRefusesAMaskedStep, TestDecodeAdHocResultRefusesAMaskedResultKey)"},
	"internal/diagnose/adhoc.go::DecodeAdHocResult": {class: displayedRefuses,
		reason: "the host's step result a diagnosis is built from: a masked value is a run error, and so is a masked field NAME (ansible.DecodeResult): a missing stdout read as zero is `no unit failed`, a missing failed is a command that worked",
		calls:  []string{"DecodeResult"}, tests: []string{"TestDecodeAdHocResultRefusesAMaskedResultKey", "TestHostHealthDoesNotReadAMaskedFieldNameAsHealthy"}},
	"internal/tools/per_host_verify.go::(*VerifySpecTool).execAnsibleJSON": {class: displayedNotReader,
		reason: "starts the per-host verification run and returns the document; the reader is decodeAnsibleCallbackSpike, which turns a masked payload or a masked field name into a runner_error (TestPerHostVerifyDoesNotPassARowWhoseEchoedRCIsMasked, TestPerHostVerifyRefusesAMaskedResultKey)"},
	"internal/tools/ansible_callback_spike.go::decodeAnsibleCallbackSpike": {class: displayedRefuses,
		reason: "the per-host verification's decoder: a value that holds the placeholder and a field NAME that is the placeholder (ansible.DecodeResult: stdout, stderr, rc, failed or unreachable missing from the result) are a runner_error for that host, never an empty output and a success",
		calls:  []string{"DecodeResult"}, tests: []string{"TestPerHostVerifyRefusesAMaskedResultKey", "TestMaskedTimestampValuesAreStillJudged"}},
	"internal/tools/verify_spec.go::(*VerifySpecTool).runAnsibleAdHoc": {class: displayedRefuses,
		reason: "the one-line verification of a row: output that holds the placeholder, or a `(stdout)`/`(stderr)` label that is the placeholder (adHocOutputMasked), is a runner_error with the cause, so an echoed rc that was masked is not read as \"no echo\" and the process rc (0 for the `cmd; echo $?` idiom) cannot pass the row, and a missing stdout segment is not an empty output",
		calls:  []string{"adHocOutputMasked"}, tests: []string{"TestOneLineVerifyDoesNotPassARowWhoseEchoedRCIsMasked", "TestOneLineVerifyRefusesAMaskedLabel"}},
	"internal/tools/verify_spec.go::(*VerifySpecTool).Probe": {class: displayedRefuses,
		reason: "`pilot verify --probe`: the same refusal as runAnsibleAdHoc, reported as the verdict",
		calls:  []string{"adHocOutputMasked"}, tests: []string{"TestProbeDoesNotPassAMaskedEchoedRC", "TestProbeRefusesAMaskedLabel"}},
	"internal/tools/verify_spec.go::unwrapAdhocOneline": {class: displayedFailsClosed,
		reason: "cuts the `(stdout)` segment out of one-line output for the callers above, which refuse masked output (a masked label included, adHocOutputMasked) before they read what it returns: with the label masked it finds no segment and returns an empty output",
		tests:  []string{"TestOneLineVerifyDoesNotPassARowWhoseEchoedRCIsMasked", "TestProbeDoesNotPassAMaskedEchoedRC", "TestOneLineVerifyRefusesAMaskedLabel"}},
	"internal/tools/verify_spec.go::(*VerifySpecTool).warmConnection": {class: displayedNotReader,
		reason: "opens the SSH connection with a no-op command and drops its output"},

	// ---- reads a marker a playbook prints
	"cmd/pilot/cmd/hotfix_wazuh_agent_skew.go::runHotfixWazuhAgentSkew": {class: displayedNotReader,
		reason: "the entry point of `pilot hotfix wazuh-agent-skew`: it does not read the output, it pins the output format (the default stdout callback, hotfixSkewOutputEnv) of every ansible-playbook run the readers below were written against; the hint after a refusal (RefusedBeforeRemovalPlay) reads only the pinned default format, refuses masked output and has no positive evidence for any other",
		tests:  []string{"TestHotfixSkewPinsTheOutputFormatOfEveryPlaybookRun", "TestHotfixSkewOutputEnvBeatsAnsibleConfigUnderRealAnsible"}},
	"internal/hotfix/wazuh_agent_skew.go::ParseObservation": {class: displayedRefuses,
		reason: "the plan of the Wazuh agent skew hotfix is read from PILOT_HOTFIX_* lines: a marker line that holds the placeholder is an error (a host name, a version or a verdict in it is not the real one)",
		calls:  []string{"maskedMarkerError"}, tests: []string{"TestParseObservationRefusesAMaskedRun", "TestHotfixWazuhAgentSkewRefusesAMaskedObservation"}},
	"internal/hotfix/wazuh_agent_skew.go::ParseResults": {class: displayedRefuses,
		reason: "the results of that hotfix: the same refusal for the PILOT_HOTFIX_RESULT lines",
		calls:  []string{"maskedMarkerError"}, tests: []string{"TestParseResultsRefusesAMaskedRun"}},
	"internal/hotfix/wazuh_manager_upgrade.go::ParseCentralOutcome": {class: displayedRefuses,
		reason: "the version-only marker of `pilot hotfix wazuh-manager-upgrade` (PILOT_WAZUH_CENTRAL outcome, source, target) decides what the preview, the apply and the idempotency rerun mean: a marker line that holds the placeholder, or a line that has the marker's fields with its name masked, is an error that says why (markerLineMasked), never \"no marker\" and never a version",
		calls:  []string{"markerLineMasked"}, tests: []string{"TestParseCentralOutcomeRefusesAMaskedMarker", "TestHotfixMgrUpRefusesAMaskedOutcomeMarkerInEveryPhase"}},
	"internal/hotfix/wazuh_manager_migrate.go::ParseMigrateObservation": {class: displayedRefuses,
		reason: "the plan of `pilot hotfix wazuh-manager-migrate` (what the source runs, whether the target is fresh, which agents would switch) is read from PILOT_MIGRATE_SOURCE, _TARGET and _AGENT lines: a marker line that holds the placeholder, or one whose own name or field names are the masked part, is an error that says why (migrateMarkersMasked, through markerLineMasked), asked before anything is counted, and never \"malformed\", \"absent\" or an observation of nobody. Residual risk (the same as ParseCentralOutcome): two vault values that mask a marker's name and its field names in the same line are not caught",
		calls:  []string{"migrateMarkersMasked"}, tests: []string{"TestParseMigrateObservationRefusesAMaskedMarker", "TestHotfixMigrateRefusesAMaskedObservation"}},
	"internal/hotfix/wazuh_manager_migrate.go::parseMigrateAgents": {class: displayedRefuses,
		reason: "the PILOT_MIGRATE_AGENT lines, shared by the observation and the result: a vault value \"AGENT\" prints the line as `PILOT_MIGRATE_<placeholder> host=...`, which no agent pattern matches, and an unmatched line is zero agents and no error (a migration that switched nobody and reads as complete); it asks migrateMarkersMasked itself, so no caller can reach the pattern with a masked line. Same residual risk as ParseMigrateObservation",
		calls:  []string{"migrateMarkersMasked"}, tests: []string{"TestParseMigrateResultRefusesAMaskedMarker", "TestHotfixMigrateApplyRefusesAMaskedResult"}},
	"internal/hotfix/wazuh_manager_migrate.go::ParseMigrateResult": {class: displayedRefuses,
		reason: "the closing PILOT_MIGRATE_RESULT report decides whether the apply is the migration the operator confirmed (outcome, both hosts, the release, the counts of switched and pending agents): it reads through ReadMigrateResult, so a masked line, or masked agent lines beside it, is an error that says why (migrateMarkersMasked), never \"no report\" and never a count. Same residual risk as ParseMigrateObservation",
		calls:  []string{"ReadMigrateResult"}, tests: []string{"TestParseMigrateResultRefusesAMaskedMarker", "TestHotfixMigrateApplyRefusesAMaskedResult"}},
	"internal/hotfix/wazuh_manager_migrate.go::ReadMigrateResult": {class: displayedRefuses,
		reason: "the same closing report for a caller that must tell \"the run printed none\" from one it cannot read (a failed apply that reached the closing report moved the stack): a masked line, or masked agent lines beside it, is an error that says why (migrateMarkersMasked, asked before anything is counted), never \"no report\". Same residual risk as ParseMigrateObservation",
		calls:  []string{"migrateMarkersMasked"}, tests: []string{"TestParseMigrateResultRefusesAMaskedMarker", "TestReadMigrateResultSeparatesNoReportFromAnUnreadableOne", "TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported"}},
	"internal/hotfix/wazuh_manager_migrate.go::ParseMigrateCleanup": {class: displayedRefuses,
		reason: "the PILOT_MIGRATE_CLEANUP line the always section of the move play prints (whether the temporary key was removed, the writer claim released and the journal cleared, per role) is the only RESULT of that bookkeeping the command can tell the operator; the rescue's claims_kept is a decision. A masked line, or one whose name or field names are the masked part, is an error that says why (migrateMarkersMasked), and the callers read an error, an absent line and a line of another shape alike as \"unknown\", never as released. Same residual risk as ParseMigrateObservation",
		calls:  []string{"migrateMarkersMasked"}, tests: []string{"TestParseMigrateCleanupUnknownIsNeverAState", "TestParseMigrateCleanupReadsTheRealCaptures", "TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported"}},
	"internal/hotfix/wazuh_manager_migrate.go::DescribeMigrateCleanup": {class: displayedRefuses,
		reason: "the sentence about the bookkeeping for a failed run: it reads the report only through ParseMigrateCleanup, and an unreadable, masked or absent report is \"unknown\" with what to check, never \"released\"",
		calls:  []string{"ParseMigrateCleanup"}, tests: []string{"TestMigrateCleanupDescribeNeverSaysReleasedWithoutTheReport", "TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported"}},
	"internal/hotfix/wazuh_manager_migrate.go::(MigrateCleanup).Describe": {class: displayedNotReader,
		reason: "formats a report ParseMigrateCleanup already read (a masked line never gets here); nothing is read back from the text it writes"},
	"internal/hotfix/wazuh_manager_migrate.go::(MigrateRescue).Describe": {class: displayedNotReader,
		reason: "formats a report ParseMigrateRescue already read; the only mention of PILOT_MIGRATE_CLEANUP is the text that tells the operator where the result of the bookkeeping is"},
	"internal/hotfix/wazuh_manager_migrate.go::ParseMigrateRescue": {class: displayedRefuses,
		reason: "the one PILOT_MIGRATE_RESCUE line a failed migration's rescue prints (the cutover it read from the source's marker, and whether each recovery step was proven) is the only thing that lets the command tell the operator what state the two hosts were left in: a masked line, or one whose name or field names are the masked part, is an error that says why (migrateMarkersMasked), and the caller reads an error, an absent line and a line of another shape alike as \"unknown\", never as a recovery. Same residual risk as ParseMigrateObservation",
		calls:  []string{"migrateMarkersMasked"}, tests: []string{"TestParseMigrateRescueUnknownIsNeverAState", "TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported"}},
	"internal/hotfix/wazuh_manager_migrate.go::ParseRecapHost": {class: displayedRefuses,
		reason: "one host's counts out of the last PLAY RECAP: a recap Ansible masked (a banner a vault value \"PLAY\" masked, a host name or a count that holds the placeholder) is asked about first (ansible.RecapMasked) and no host is found in it, so a host name or a failed= count that was masked cannot read as a clean line; CheckMigrateRecap, the caller that decides, asks LocateRecap first and says why",
		calls:  []string{"RecapMasked"}, tests: []string{"TestCheckMigrateRecapRefusesAMaskedRecap"}},
	"internal/hotfix/wazuh_manager_migrate.go::CheckMigrateRecap": {class: displayedRefuses,
		reason: "requires both hosts in the PLAY RECAP with failed=0 and unreachable=0: a masked recap is ansible.ErrMaskedRecap (LocateRecap) and neither a pass nor \"the host was not processed\"; the command adds, for the apply, that the migration may be done and the runbook says what to check before anything is run again",
		calls:  []string{"LocateRecap"}, tests: []string{"TestCheckMigrateRecapRefusesAMaskedRecap", "TestHotfixMigrateApplyRefusesAMaskedRecapAndPointsToTheRunbook"}},
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::hotfixManagerObserveEnv": {class: displayedRefuses,
		reason: "reads the manager's release out of the ad-hoc ansible.posix.json document: a field NAME that is the placeholder (ansible.DecodeResult), a document made invalid by a masked number, a result whose host name was masked, and a failed result whose stdout is masked are each an error that says so, never \"no result\", an empty stdout or a quoted coordinator reason; the version itself goes through hotfix.ParseManagerVersion, which refuses a masked report",
		calls:  []string{"DecodeResult", "Masked"}, tests: []string{"TestHotfixMgrUpObservationRefusesMaskedOutput", "TestHotfixMgrUpObservationReadsWhatIsNotMasked", "TestParseManagerVersionRefusesMaskedStdout"}},
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::hotfixManagerRunPlaybook": {class: displayedRefuses,
		reason: "judges a run of the manager playbook by the manager's line of the PLAY RECAP: a masked banner (playRecapHosts, ansible.ErrMaskedRecap) and a recap that holds the placeholder and has no whole line of the manager (ansible.RecapMasked) are refusals that say the recap is masked, not \"no host was processed\"",
		calls:  []string{"playRecapHosts", "RecapMasked"}, tests: []string{"TestHotfixMgrUpRunPlaybookRefusesAMaskedRecap"}},
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::hotfixManagerRecapChanged": {class: displayedRefuses,
		reason: "the changed= count of the idempotency rerun: a masked recap is ansible.ErrMaskedRecap through LocateRecap and never a count (changed=0 printed as changed=<placeholder> is not 0, and is not \"no count\" either)",
		calls:  []string{"LocateRecap"}, tests: []string{"TestHotfixManagerRecapChangedRefusesAMaskedRecap", "TestHotfixMgrUpIdempotencyRefusesAMaskedRecap"}},
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::runHotfixWazuhManagerUpgrade": {class: displayedRefuses,
		reason: "the entry point: its idempotency step takes the count from hotfixManagerRecapChanged and a masked recap fails the step with the reason instead of passing it as changed=0 (the \"PLAY RECAP\" and \"changed=\" in this function are the text of messages)",
		calls:  []string{"hotfixManagerRecapChanged"}, tests: []string{"TestHotfixMgrUpIdempotencyRefusesAMaskedRecap"}},
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::init": {class: displayedNotReader,
		reason: "help text of `pilot hotfix wazuh-manager-upgrade`, which says the idempotency rerun must report changed=0"},
	"internal/decommission/providers/generic_component.go::(*GenericComponentProvider).Inspect": {class: displayedFailsClosed,
		reason: "PILOT_COMPONENT_DECOMMISSIONED=true is matched whole: a masked marker is not the marker, the component reads as still needing its cleanup (the direction a masked marker may fail: the playbook is idempotent) and the post-execution check cannot pass on it",
		tests:  []string{"TestGenericComponentInspectDoesNotReadAMaskedMarkerAsDecommissioned"}},
	"internal/decommission/providers/freeipa_ssh_retirement.go::retirementObservation": {class: displayedFailsClosed,
		reason: "PILOT_SSH_RETIREMENT_V1 carries a base64 JSON observation with six required fields: a placeholder inside it breaks the encoding or the field set and the observation is an error, never a settled or a pending one",
		tests:  []string{"TestSSHRetirementObservationRefusesAMaskedMarker"}},

	// ---- reads a marker a decommission playbook prints: `NAME=true`, HOST_INSPECT blocks, the agent list
	"internal/decommission/providers/freeipa_client.go::(*FreeIPAClientProvider).Inspect": {class: displayedRefuses,
		reason: "IPA_CLIENT_ENROLLED=true or =false is matched whole; neither one in output that holds the placeholder is an error (ErrMaskedOutput), not \"not enrolled\": the uninstall step's Inspect would otherwise say converged and complete the step without running it. An absent marker in output that holds no placeholder keeps its meaning (the host is unreachable)",
		calls:  []string{"maskedOutputError"}, tests: []string{"TestFreeIPAClientUninstallInspectRefusesAMaskedEnrolledMarker"}},
	"internal/decommission/providers/freeipa_client.go::inspectionFor": {class: displayedRefuses,
		reason: "cuts the HOST_INSPECT block of the target fqdn out of a query's output: with the placeholder in the output and no block for the fqdn (a vault value that is a part of the host name masks the marker and every name in the block), it is an error (ErrMaskedOutput) and no longer an empty residue that Verify passes",
		calls:  []string{"maskedOutputError"}, tests: []string{"TestInspectionForRefusesAMaskedHostInspectBlock", "TestFreeIPAClientVerifyRefusesAMaskedHostInspect"}},
	"internal/decommission/providers/freeipa_client.go::(*FreeIPAClientProvider).queryWithAlias": {class: displayedRefuses,
		reason: "every central query (host object, DNS, HBAC and sudo references, gateway scope) reads the target's block through inspectionFor, which refuses a masked output before the missing-observation check",
		calls:  []string{"inspectionFor"}, tests: []string{"TestFreeIPAClientVerifyRefusesAMaskedHostInspect"}},
	"internal/decommission/providers/freeipa_client.go::(*FreeIPAClientProvider).gatewayScopePreflight": {class: displayedRefuses,
		reason: "wants an affirmative GATEWAY_SCOPE_READY=true in the target's block: a masked one is not affirmative, and a masked block is refused by inspectionFor",
		calls:  []string{"inspectionFor"}, tests: []string{"TestGatewayScopePreflightRefusesAMaskedObservation"}},
	"internal/decommission/providers/freeipa_nfs_server.go::(*FreeIPANFSServerProvider).Inspect": {class: displayedFailsClosed,
		reason: "NFS_SERVER_DECOMMISSIONED=true is matched whole: a masked marker is not the marker, the server reads as still needing its cleanup (the direction a masked marker may fail: the playbook is idempotent)",
		tests:  []string{"TestNFSServerInspectDoesNotReadAMaskedMarkerAsDecommissioned"}},
	"internal/decommission/providers/wazuh_agent.go::(*WazuhAgentProvider).Inspect": {class: displayedRefuses,
		reason: "WAZUH_AGENT_ENROLLED=true or =false is matched whole; neither one in output that holds the placeholder is an error (ErrMaskedOutput), not \"not enrolled\": the uninstall step would otherwise be converged without running",
		calls:  []string{"maskedOutputError"}, tests: []string{"TestWazuhAgentInspectRefusesAMaskedEnrolledMarker"}},
	"internal/decommission/providers/wazuh_agent.go::(*WazuhAgentProvider).findAgentID": {class: displayedRefuses,
		reason: "looks the host up in the manager's agent list by exact name: not in the list, in output that holds the placeholder, is an error (ErrMaskedOutput), not \"not registered\", so Verify and the deregister step's Inspect cannot pass an agent whose entry was masked",
		calls:  []string{"maskedOutputError"}, tests: []string{"TestWazuhAgentListRefusesAMaskedName"}},

	// ---- reads a channel Ansible does not mask
	"internal/evidence/verify_diagnostics.go::ParseControllerVerifyDiagnostics": {class: displayedUnmasked,
		reason: "the frames are written by pilot's own verifier in the controller (not by an Ansible display), so a vault value is never replaced in them"},
	"internal/accessgrants/drift.go::runProbe": {class: displayedUnmasked,
		reason: "the drift probe's state is read from the file the probe playbook writes (pilot-access-drift-output-*.json); driftProbeEnv only pins the callback of the failure text (summarizeAnsibleFailure)"},
}

// ---- the scan

var (
	displayedMarkerRe = regexp.MustCompile(`PILOT_[A-Z0-9_]+`)
	// displayedValueNameRe finds the NAME of a `NAME=` that a playbook or an image prints (the
	// debug message `IPA_CLIENT_ENROLLED={{ ... }}`), displayedValueMarkerRe a `NAME=true` or
	// `NAME=false` in Go code; the second counts only when the first found its NAME.
	displayedValueNameRe   = regexp.MustCompile(`\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)=`)
	displayedValueMarkerRe = regexp.MustCompile(`\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)=(?:true|false)`)
	// displayedBlockWords are the fixed words of the other markers a playbook prints and Go reads: the
	// per-host HOST_INSPECT block, and the `, Name:` of a manage_agents list entry.
	displayedBlockWords = []string{"HOST_INSPECT", `,\s*Name:`}
	// recapColumnWords are the words of a recap line a reader matches on to count: the
	// "changed=" of `changed=(\d+)` and its neighbours.
	recapColumnWords = []string{"changed=", "unreachable=", "skipped=", "rescued="}
	// callbackWords name a stdout callback or the one-line wrapper, or are the struct tag of the
	// top of a decoded callback document (`json:"plays"`): a decoder reads fields by name and
	// ignores the names it does not know, so one that never spells a callback's name is still a
	// reader (issue #455: a vault value that is a field's name masks the name).
	callbackWords = []string{"STDOUT_CALLBACK", "ansible.posix.json", "--one-line", "(stdout)", `json:"plays"`}
)

// emittedMarkers are the PILOT_* names that a playbook or an image prints, read from the files
// themselves: a marker is whatever those directories name, minus the environment variables the
// Go code reads (displayedTriggers drops those at the literal).
func emittedMarkers(t *testing.T) map[string]bool {
	t.Helper()
	root := moduleRoot(t)
	found := map[string]bool{}
	for _, dir := range []string{"playbooks/apply", "playbooks/decommission", "playbooks/check", "images"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range displayedMarkerRe.FindAllString(string(data), -1) {
				found[m] = true
			}
			for _, m := range displayedValueNameRe.FindAllStringSubmatch(string(data), -1) {
				found[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return found
}

// envCall reports whether call reads or sets an environment variable: Getenv, LookupEnv, Setenv,
// Unsetenv, qualified or not (os.Getenv, t.Setenv).
func envCall(call *ast.CallExpr) bool {
	name := ""
	switch f := call.Fun.(type) {
	case *ast.Ident:
		name = f.Name
	case *ast.SelectorExpr:
		name = f.Sel.Name
	}
	switch name {
	case "Getenv", "LookupEnv", "Setenv", "Unsetenv":
		return true
	}
	return false
}

// displayedTriggers lists what a string literal names of displayed Ansible output. A PILOT_* name
// counts only when a playbook or an image prints it (emitted) and the occurrence is not a `$NAME`
// reference in prose.
func displayedTriggers(lit string, emitted map[string]bool) []string {
	var out []string
	if strings.Contains(lit, "PLAY RECAP") {
		out = append(out, "PLAY RECAP")
	}
	for _, w := range recapColumnWords {
		if strings.Contains(lit, w) {
			out = append(out, w)
		}
	}
	for _, w := range callbackWords {
		if strings.Contains(lit, w) {
			out = append(out, w)
		}
	}
	for _, w := range displayedBlockWords {
		if strings.Contains(lit, w) {
			out = append(out, w)
		}
	}
	for _, m := range displayedValueMarkerRe.FindAllStringSubmatch(lit, -1) {
		if emitted[m[1]] {
			out = append(out, m[0])
		}
	}
	for _, loc := range displayedMarkerRe.FindAllStringIndex(lit, -1) {
		name := lit[loc[0]:loc[1]]
		if loc[0] > 0 && lit[loc[0]-1] == '$' {
			continue
		}
		// A name with a trailing underscore is a prefix (PILOT_INPUT_ + a variable), not a marker.
		if emitted[name] {
			out = append(out, name)
		}
	}
	return out
}

type displayedScan struct {
	readers map[string][]string        // function -> what it names
	calls   map[string]map[string]bool // function -> identifiers it calls
}

// literalsOutsideEnvCalls walks node and hands every string literal that is not an argument of an
// environment call to fn.
func literalsOutsideEnvCalls(node ast.Node, fn func(string)) {
	var walk func(n ast.Node, inEnv bool)
	walk = func(n ast.Node, inEnv bool) {
		ast.Inspect(n, func(c ast.Node) bool {
			switch x := c.(type) {
			case *ast.CallExpr:
				if envCall(x) {
					for _, a := range x.Args {
						walk(a, true)
					}
					walk(x.Fun, inEnv)
					return false
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && !inEnv {
					if v, err := strconv.Unquote(x.Value); err == nil {
						fn(v)
					}
				}
			}
			return true
		})
	}
	walk(node, false)
}

func scanDisplayedReaders(t *testing.T, sources map[string]string, emitted map[string]bool) displayedScan {
	t.Helper()
	scan := displayedScan{readers: map[string][]string{}, calls: map[string]map[string]bool{}}
	fset := token.NewFileSet()
	type parsed struct {
		path string
		file *ast.File
	}
	byDir := map[string][]parsed{}
	paths := make([]string, 0, len(sources))
	for p := range sources {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		file, err := parser.ParseFile(fset, p, sources[p], 0)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		byDir[path.Dir(p)] = append(byDir[path.Dir(p)], parsed{p, file})
	}
	for _, files := range byDir {
		// Package-level constants and variables that name displayed output: a function that refers
		// to one is a reader of it (a compiled regexp, a marker constant).
		named := map[string][]string{}
		for _, f := range files {
			for _, decl := range f.file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR && gen.Tok != token.TYPE) {
					continue
				}
				for _, spec := range gen.Specs {
					// A package-level type whose struct tags name displayed output (the document a
					// callback decoder fills) is read by every function that mentions the type.
					if ts, ok := spec.(*ast.TypeSpec); ok {
						var found []string
						literalsOutsideEnvCalls(ts.Type, func(lit string) { found = append(found, displayedTriggers(lit, emitted)...) })
						if len(found) > 0 {
							named[ts.Name.Name] = found
						}
						continue
					}
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					var found []string
					for _, v := range vs.Values {
						literalsOutsideEnvCalls(v, func(lit string) { found = append(found, displayedTriggers(lit, emitted)...) })
					}
					if len(found) > 0 {
						for _, name := range vs.Names {
							named[name.Name] = found
						}
					}
				}
			}
		}
		for _, f := range files {
			for _, decl := range f.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				key := funcKey(f.path, fn)
				var found []string
				literalsOutsideEnvCalls(fn.Body, func(lit string) { found = append(found, displayedTriggers(lit, emitted)...) })
				scan.calls[key] = map[string]bool{}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.Ident:
						if hits, ok := named[x.Name]; ok {
							found = append(found, hits...)
						}
					case *ast.CallExpr:
						switch c := x.Fun.(type) {
						case *ast.Ident:
							scan.calls[key][c.Name] = true
						case *ast.SelectorExpr:
							scan.calls[key][c.Sel.Name] = true
						}
					}
					return true
				})
				if len(found) > 0 {
					scan.readers[key] = found
				}
			}
		}
	}
	return scan
}

// testNames are the names of every Test function in the module.
func testNames(t *testing.T) map[string]bool {
	t.Helper()
	root := moduleRoot(t)
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	names := map[string]bool{}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range re.FindAllStringSubmatch(string(data), -1) {
				names[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return names
}

func displayedProblems(scan displayedScan, table map[string]displayedReader, tests map[string]bool) []string {
	var problems []string
	keys := make([]string, 0, len(scan.readers))
	for k := range scan.readers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := table[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s reads output Ansible displays (it names %s) and is not classified: ansible-core 2.22 masks vault values in displayed output, so a count, a host name, a marker or an echoed number read from it may be the placeholder. Add it to displayedOutputReaders with a class and a reason, and make it refuse the masked output (ansible.Masked, ansible.RecapMasked, ansible.ErrMaskedRecap) or read an unmasked channel instead (issue #455)", key, strings.Join(uniqueStrings(scan.readers[key]), ", ")))
		}
	}
	tableKeys := make([]string, 0, len(table))
	for k := range table {
		tableKeys = append(tableKeys, k)
	}
	sort.Strings(tableKeys)
	for _, key := range tableKeys {
		entry := table[key]
		if _, ok := scan.readers[key]; !ok {
			problems = append(problems, fmt.Sprintf("the table entry %s is stale: the function is gone or no longer names displayed Ansible output; remove it", key))
			continue
		}
		if strings.TrimSpace(entry.reason) == "" {
			problems = append(problems, fmt.Sprintf("%s has no reason", key))
		}
		switch entry.class {
		case displayedRefuses, displayedFailsClosed, displayedUnmasked, displayedNotReader, displayedFollowUp:
		default:
			problems = append(problems, fmt.Sprintf("%s has the unknown class %q", key, entry.class))
		}
		for _, call := range entry.calls {
			if !scan.calls[key][call] {
				problems = append(problems, fmt.Sprintf("%s must call %s (the check that makes its class true) and does not", key, call))
			}
		}
		if (entry.class == displayedRefuses || entry.class == displayedFailsClosed) && len(entry.tests) == 0 {
			problems = append(problems, fmt.Sprintf("%s is %s and names no test that proves it", key, entry.class))
		}
		if entry.class == displayedRefuses && len(entry.calls) == 0 {
			problems = append(problems, fmt.Sprintf("%s refuses masked output and names no call that does it", key))
		}
		for _, name := range entry.tests {
			if !tests[name] {
				problems = append(problems, fmt.Sprintf("%s names the test %s, which does not exist", key, name))
			}
		}
	}
	return problems
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking(t *testing.T) {
	emitted := emittedMarkers(t)
	for _, want := range []string{"PILOT_COMPONENT_DECOMMISSIONED", "PILOT_SSH_RETIREMENT_V1", "PILOT_HOTFIX_STATE"} {
		if !emitted[want] {
			t.Fatalf("the playbooks and images no longer print %s as far as the scan can see: the marker scan is not finding them (found %d names)", want, len(emitted))
		}
	}
	scan := scanDisplayedReaders(t, moduleSources(t), emitted)
	if len(scan.readers) < 10 {
		t.Fatalf("the scan found %d readers of displayed output: it is not finding them (%v)", len(scan.readers), scan.readers)
	}
	if os.Getenv("PILOT_PRINT_DISPLAYED_READERS") != "" {
		keys := make([]string, 0, len(scan.readers))
		for k := range scan.readers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			t.Logf("%s %v", k, uniqueStrings(scan.readers[k]))
		}
	}
	for _, p := range displayedProblems(scan, displayedOutputReaders, testNames(t)) {
		t.Error(p)
	}
}

// The guard has to fire on what it exists for (AGENTS.md section 5.12): each case below is a
// source or a table that must be reported, next to the one that must pass.
func TestRegression_DisplayedOutputReaderGuardFiresOnWhatItMustCatch(t *testing.T) {
	emitted := map[string]bool{"PILOT_EMITTED_MARKER": true, "VALUE_EMITTED_STATE": true}
	scan := func(t *testing.T, src string) displayedScan {
		t.Helper()
		return scanDisplayedReaders(t, map[string]string{"pkg/file.go": "package pkg\n" + src}, emitted)
	}
	const reader = "pkg/file.go::"
	tests := map[string]bool{"TestProves": true}
	problems := func(t *testing.T, src string, table map[string]displayedReader) []string {
		t.Helper()
		return displayedProblems(scan(t, src), table, tests)
	}
	mustMention := func(t *testing.T, got []string, want string) {
		t.Helper()
		for _, p := range got {
			if strings.Contains(p, want) {
				return
			}
		}
		t.Fatalf("no problem mentions %q: %q", want, got)
	}

	t.Run("a recap column read by a function that is not classified", func(t *testing.T) {
		got := problems(t, "func count(s string) int { return regexp.MustCompile(`changed=(\\d+)`).NumSubexp() }\n", nil)
		mustMention(t, got, reader+"count reads output Ansible displays")
	})
	t.Run("the recap banner", func(t *testing.T) {
		got := problems(t, "func has(s string) bool { return strings.Contains(s, \"PLAY RECAP\") }\n", nil)
		mustMention(t, got, reader+"has")
	})
	t.Run("a stdout callback name", func(t *testing.T) {
		for _, lit := range []string{"ANSIBLE_STDOUT_CALLBACK=json", "ansible.posix.json", "--one-line", "(stdout)"} {
			got := problems(t, "func start() string { return \""+lit+"\" }\n", nil)
			mustMention(t, got, reader+"start")
		}
	})
	t.Run("a package-level pattern is read by the function that uses it", func(t *testing.T) {
		got := problems(t, "var recapRe = regexp.MustCompile(`: ok=\\d+ +changed=(\\d+)`)\nfunc sum(s string) []string { return recapRe.FindStringSubmatch(s) }\n", nil)
		mustMention(t, got, reader+"sum")
	})
	t.Run("a decoder that names no callback word but declares the plays envelope", func(t *testing.T) {
		// The reader of a JSON callback document fills a type whose tag is `json:"plays"` and never
		// spells a callback's name: it is a reader of what Ansible displays, and it is the one a
		// masked field NAME slips through (issue #455).
		src := "type doc struct {\n\tPlays []struct {\n\t\tTasks []struct{ Hosts map[string]json.RawMessage `json:\"hosts\"` } `json:\"tasks\"`\n\t} `json:\"plays\"`\n}\n" +
			"func decode(raw string) (string, error) {\n\tvar d doc\n\terr := json.Unmarshal([]byte(raw), &d)\n\treturn \"\", err\n}\n" +
			"func unrelated(s string) int { return len(s) }\n"
		got := problems(t, src, nil)
		mustMention(t, got, reader+"decode reads output Ansible displays")
		for _, p := range got {
			if strings.Contains(p, reader+"unrelated") {
				t.Errorf("a function that does not mention the type was reported: %q", p)
			}
		}
		// Classified, it passes only while it calls the check that makes its class true.
		table := map[string]displayedReader{reader + "decode": {class: displayedRefuses, reason: "r", calls: []string{"DecodeResult"}, tests: []string{"TestProves"}}}
		mustMention(t, problems(t, src, table), "must call DecodeResult")
		with := strings.Replace(src, "err := json.Unmarshal([]byte(raw), &d)", "err := json.Unmarshal([]byte(raw), &d)\n\t_ = ansible.DecodeResult(nil, &d)", 1)
		if got := problems(t, with, table); len(got) != 0 {
			t.Fatalf("a decoder that calls its check was reported: %q", got)
		}
	})
	t.Run("a marker a playbook prints", func(t *testing.T) {
		got := problems(t, "func marker(s string) bool { return strings.Contains(s, \"PILOT_EMITTED_MARKER=true\") }\n", nil)
		mustMention(t, got, reader+"marker")
	})
	t.Run("a NAME=true marker a playbook prints, a HOST_INSPECT block and an agent list entry", func(t *testing.T) {
		for name, src := range map[string]string{
			"a true marker":  "func enrolled(s string) bool { return strings.Contains(s, \"VALUE_EMITTED_STATE=true\") }\n",
			"a false marker": "func notEnrolled(s string) bool { return strings.Contains(s, \"VALUE_EMITTED_STATE=false\") }\n",
			"a pattern":      "var statePattern = regexp.MustCompile(`(?i)VALUE_EMITTED_STATE=true`)\nfunc enrolled(s string) bool { return statePattern.MatchString(s) }\n",
			"a HOST_INSPECT": "func block(s string) bool { return strings.Contains(s, \"HOST_INSPECT[\") }\n",
			"an agent entry": "func agents(s string) []string { return regexp.MustCompile(`ID:\\s*(\\d+),\\s*Name:\\s*([^,]+),`).FindAllString(s, -1) }\n",
		} {
			got := problems(t, src, nil)
			if len(got) != 1 || !strings.Contains(got[0], "reads output Ansible displays") {
				t.Errorf("%s: problems = %q, want the function reported as an unclassified reader", name, got)
			}
		}
	})
	t.Run("a NAME=true that no playbook prints is not a marker", func(t *testing.T) {
		src := "func a() string { return \"CGO_ENABLED=false\" }\nfunc b() string { return \"VALUE_EMITTED_STATE=maybe\" }\n"
		if got := problems(t, src, nil); len(got) != 0 {
			t.Errorf("reported %q", got)
		}
	})
	t.Run("what is not displayed output is not a reader", func(t *testing.T) {
		for name, src := range map[string]string{
			"a marker nothing prints":       "func a(s string) bool { return strings.Contains(s, \"PILOT_NOT_EMITTED\") }\n",
			"an environment variable":       "func b() string { return os.Getenv(\"PILOT_EMITTED_MARKER\") }\n",
			"a reference in prose":          "func c() string { return \"set $PILOT_EMITTED_MARKER first\" }\n",
			"a prefix that is not a marker": "func d(n string) string { return \"PILOT_EMITTED_\" + n }\n",
			"a function that names nothing": "func e(s string) int { return len(s) }\n",
		} {
			if got := problems(t, src, nil); len(got) != 0 {
				t.Errorf("%s: reported %q", name, got)
			}
		}
	})
	t.Run("a classified refusal passes only while it calls its check", func(t *testing.T) {
		src := "func parse(s string) (int, error) {\n\tif ansible.Masked(s) {\n\t\treturn -1, nil\n\t}\n\treturn len(regexp.MustCompile(`changed=`).FindAllString(s, -1)), nil\n}\n"
		table := map[string]displayedReader{reader + "parse": {class: displayedRefuses, reason: "r", calls: []string{"Masked"}, tests: []string{"TestProves"}}}
		if got := problems(t, src, table); len(got) != 0 {
			t.Fatalf("a refusal that calls its check was reported: %q", got)
		}
		without := strings.Replace(src, "ansible.Masked(s)", "len(s) < 0", 1)
		mustMention(t, problems(t, without, table), "must call Masked")
	})
	t.Run("the table itself is checked", func(t *testing.T) {
		src := "func read(s string) bool { return strings.Contains(s, \"PLAY RECAP\") }\n"
		cases := map[string]struct {
			entry displayedReader
			want  string
		}{
			"no reason":                       {displayedReader{class: displayedNotReader}, "has no reason"},
			"an unknown class":                {displayedReader{class: "trusted", reason: "r"}, "unknown class"},
			"a refusal with no call":          {displayedReader{class: displayedRefuses, reason: "r", tests: []string{"TestProves"}}, "names no call"},
			"a refusal with no test":          {displayedReader{class: displayedRefuses, reason: "r", calls: []string{"Masked"}}, "names no test"},
			"fails closed with no test":       {displayedReader{class: displayedFailsClosed, reason: "r"}, "names no test"},
			"a test that does not exist":      {displayedReader{class: displayedFailsClosed, reason: "r", tests: []string{"TestGone"}}, "TestGone, which does not exist"},
			"a call the function lacks":       {displayedReader{class: displayedNotReader, reason: "r", calls: []string{"Missing"}}, "must call Missing"},
			"an entry whose function is gone": {displayedReader{class: displayedNotReader, reason: "r"}, "is stale"},
		}
		for name, tc := range cases {
			key := reader + "read"
			if name == "an entry whose function is gone" {
				key = reader + "gone"
			}
			mustMention(t, problems(t, src, map[string]displayedReader{key: tc.entry}), tc.want)
		}
	})
	t.Run("an entry whose function stopped naming displayed output is stale", func(t *testing.T) {
		src := "func read(s string) int { return len(s) }\n"
		table := map[string]displayedReader{reader + "read": {class: displayedNotReader, reason: "r"}}
		mustMention(t, problems(t, src, table), "is stale")
	})
}

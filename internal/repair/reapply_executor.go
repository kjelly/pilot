package repair

import (
	"context"
	"regexp"
	"strconv"

	"github.com/kjelly/pilot/internal/ansible"
)

// ReapplyResult taxonomy (design doc §11). "Do not claim rollback unless
// the component's real transaction restored previous state" — no
// component in this codebase has an explicit rollback contract wired up
// yet, so ReapplyExecute never returns APPLY_FAILED_ROLLED_BACK; it is
// declared here (matching the design doc's full result vocabulary
// verbatim, so a caller's switch statement is exhaustive against the
// SPEC's taxonomy, not just against what this version happens to emit)
// but is unreachable from this package until a future phase adds real
// rollback support for a specific, separately-evidenced component.
const (
	ReapplyPreviewBlocked            = "PREVIEW_BLOCKED"
	ReapplyPlanStale                 = "PLAN_STALE"
	ReapplyApplyFailedRolledBack     = "APPLY_FAILED_ROLLED_BACK" // unreachable in this phase — see doc comment above
	ReapplyApplyFailedPartial        = "APPLY_FAILED_PARTIAL"
	ReapplyAppliedVerified           = "APPLIED_VERIFIED"
	ReapplyAppliedVerificationFailed = "APPLIED_VERIFICATION_FAILED"
	ReapplyAppliedAlertStillFiring   = "APPLIED_ALERT_STILL_FIRING"
)

// ReapplyExecuteResult is the structured outcome of one canonical-apply
// run (design doc §20: "record true Ansible recap/changed count").
type ReapplyExecuteResult struct {
	Result   string // one of the Reapply* taxonomy constants above
	ExitCode int
	Changed  int // PLAY RECAP changed= count for the target host, -1 if unparseable
	Stdout   string
	Error    string
	// ChangedNote says why Changed is -1 when the recap was there and could not be counted: it
	// holds ansible.MaskPlaceholder (ansible.ErrMaskedRecap, issue #455). The run itself is not
	// in doubt, its exit status is the only thing of it that is not displayed output, so Result
	// still says what the exit status says; only the count is withheld, and this says why.
	ChangedNote string
}

// reapplyRecapChangedRe matches one ansible PLAY RECAP host line and
// captures its changed count, e.g. "web-1 : ok=5 changed=1 ...".
// Mirrors cmd/pilot/cmd/vm_target.go's own recapChangedRe — internal/repair
// cannot import a cmd package, so this is a deliberate small duplicate
// of an already-proven regex, not a new invention.
var reapplyRecapChangedRe = regexp.MustCompile(`(?m)^(\S+)\s*:\s+ok=\d+\s+changed=(\d+)`)

// parseRecapChanged returns the changed= count for host from stdout's
// PLAY RECAP block, or -1 if no matching line was found (ambiguous —
// the caller must not assume 0 in that case).
//
// A recap that holds ansible.MaskPlaceholder, or whose banner is masked (a vault value that is a
// word of "PLAY RECAP" leaves no anchor to find: ansible.LocateRecap refuses it before "no recap"),
// is an error (ansible.ErrMaskedRecap), never a count
// (issue #455): ansible-core 2.22 prints the placeholder in place of a vault value in the host
// name and in the numbers, so the host's own line is the one that does not parse, and a number
// that begins with a masked digit string reads as another number. -1 with the error is "the count
// is not known", which is what the caller must not turn into 0.
func parseRecapChanged(stdout, host string) (int, error) {
	recap, ok, err := ansible.LocateRecap(stdout)
	if err != nil {
		return -1, err
	}
	if !ok {
		return -1, nil
	}
	for _, m := range reapplyRecapChangedRe.FindAllStringSubmatch(recap, -1) {
		if m[1] != host {
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err != nil {
			return -1, nil
		}
		return n, nil
	}
	return -1, nil
}

// ReapplyExecute runs plan's canonical apply playbook scoped to EXACTLY
// plan.Host (design doc §8: "execute canonical apply with exact host
// scope") via the caller-supplied PlaybookRunner (no --check — the
// caller's own closure distinguishes preview from real execution; see
// BuildReapplyPlan's PreviewRunner for the check-mode counterpart) —
// reusing the SAME collaborator SHAPE, never a generic playbook-runner
// API the caller could point at an arbitrary path (the playbook path
// passed here is ALWAYS plan.Resolved.PlaybookPath, resolved server-side
// at plan time, never caller input).
func ReapplyExecute(ctx context.Context, run PreviewRunner, inventory string, plan ReapplyPlan) ReapplyExecuteResult {
	stdout, exitCode, err := run(ctx, plan.Resolved.PlaybookPath, inventory, plan.Host, plan.Resolved.Stage)
	if err != nil {
		return ReapplyExecuteResult{Result: ReapplyApplyFailedPartial, ExitCode: exitCode, Changed: -1, Stdout: stdout, Error: err.Error()}
	}
	changed, countErr := parseRecapChanged(stdout, plan.Host)
	note := ""
	if countErr != nil {
		note = countErr.Error()
	}
	if exitCode != 0 {
		return ReapplyExecuteResult{Result: ReapplyApplyFailedPartial, ExitCode: exitCode, Changed: changed, Stdout: stdout,
			Error: "canonical apply exited non-zero", ChangedNote: note}
	}
	return ReapplyExecuteResult{Result: "", ExitCode: exitCode, Changed: changed, Stdout: stdout, ChangedNote: note}
}

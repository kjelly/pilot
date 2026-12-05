package repair

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
)

// hasRecapLine reports whether stdout contains a PLAY RECAP banner — a
// nonzero exit WITH a recap usually means "some hosts failed" (still a
// real preview for the others), while a nonzero exit with NO recap at
// all usually means the run never got that far (syntax error, bad
// connection) and produced no usable diff at all.
//
// A masked banner is a banner that is there: ansible-core 2.22 replaces every substring of the
// output that equals a vault value, so one word of "PLAY RECAP" ("PLAY", "RECAP") is enough to
// print it as "<placeholder> RECAP ***" and leave no literal anchor to find. The decision goes
// through ansible.RecapMasked first, so the run is not taken for one that never got that far; it
// is classified in TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking.
func hasRecapLine(stdout string) bool {
	return ansible.RecapMasked(stdout) || strings.Contains(stdout, "PLAY RECAP")
}

// previewSkippedRe matches the skipped= field in an ansible PLAY RECAP
// line, e.g. "host : ok=3 changed=0 unreachable=0 failed=0 skipped=8".
var previewSkippedRe = regexp.MustCompile(`skipped=(\d+)`)

// previewSkippedCount extracts the FIRST skipped= count found in
// stdout's PLAY RECAP block, or -1 if none is found.
//
// Found via a real check-mode run against a real component (2026-09-01,
// alertmanager on a disposable vm-target): its own canonical apply
// playbook gates the config-rendering/container tasks behind `when: not
// ansible_check_mode` (a legitimate, common pattern — those same tasks
// would otherwise fail on a genuinely fresh host with no parent
// directory yet). Under --check, ansible SKIPS them entirely rather than
// diffing, so a real, injected config drift produced `changed=0` with
// NO error — a preview that would have silently told a human approver
// "no changes" while real drift sat unfixed. Any nonzero skipped= count
// during a check-mode run means the diff is structurally incomplete, so
// runPreview treats it as unsupported rather than trustworthy zero
// changes — the same "do not silently treat check-mode failure as skip
// preview" principle (design doc §9) extended to a within-run skip, not
// just a hard failure.
//
// A recap that holds ansible.MaskPlaceholder, or whose banner is masked, is an error
// (ansible.ErrMaskedRecap), never "no task was skipped" (issue #455): ansible-core 2.22 masks a
// vault value wherever it is printed, so a skipped= count that equals one comes out as
// skipped=<placeholder>, which does not match `skipped=(\d+)` and was read as -1, "none found",
// and a vault value that is a word of the banner ("PLAY") prints the banner as "<placeholder>
// RECAP ***", so the anchor was not there and "no recap" was read the same way: the preview of a
// run that skipped its config tasks was trusted as a preview with no changes. The banner is
// located through ansible.LocateRecap, which refuses both before it says "no recap".
// runPreview turns the error into an unsupported preview with the reason; a run that exited 0
// with no recap to read is unsupported there too.
func previewSkippedCount(stdout string) (int, error) {
	recap, ok, err := ansible.LocateRecap(stdout)
	if err != nil {
		return -1, err
	}
	if !ok {
		return -1, nil
	}
	m := previewSkippedRe.FindStringSubmatch(recap)
	if m == nil {
		return -1, nil
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1, nil
	}
	return n, nil
}

type diffText struct {
	text    string
	changed int
}

// renderDiffSummary wraps internal/ansible's own `--check --diff`
// parser (already sanitizes sensitive paths and caps file bodies —
// design doc §9's "sanitized preview" requirement, reused rather than
// reimplemented) into the plain text+count shape BuildReapplyPlan hashes
// and displays.
//
// The diff is text for the approver, not a value pilot decides with: ansible-core 2.22 prints the
// placeholder in place of a vault value in a diff body, which is the intended display of a secret,
// and the count (EstimatedChanged) is the number of diff blocks. What a mask can do to a diff that
// is not visible in the output is not detectable here: a vault value that is a word of the diff's
// own markers ("before") makes 2.22.1 print the task with no diff at all, and then there is no
// placeholder to find. The preview is an approval aid and the apply that follows is checked by the
// component's verification spec, so this is recorded as a limit, not refused.
func renderDiffSummary(stdout string) diffText {
	s := ansible.ParseDiff(stdout)
	return diffText{text: s.RenderMarkdown(), changed: s.FilesChanged}
}

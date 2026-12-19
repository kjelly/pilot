package diagnose

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kjelly/pilot/internal/ansible"
)

// The statuses a pilot_diagnose_component section reports. The set is closed:
// a section never carries a word outside it, so a reader can switch on it and
// a new word is a deliberate change (TestSectionStatusesAreAClosedSet).
//
// A status is either a positive observation (ok), a definite negative one
// (absent, exited, restarting, not_running, not_listening, not_loaded, no_gpu,
// driver_unavailable), or a statement that pilot could not tell (tool_missing,
// failed, timeout, permission_denied, unknown). A section that could not be
// observed never reports a definite negative: "no such container" is only
// claimed when Docker said exactly that.
const (
	StatusOK                = "ok"
	StatusAbsent            = "absent"
	StatusExited            = "exited"
	StatusRestarting        = "restarting"
	StatusNotRunning        = "not_running"
	StatusNotListening      = "not_listening"
	StatusNotLoaded         = "not_loaded"
	StatusToolMissing       = "tool_missing"
	StatusFailed            = "failed"
	StatusTimeout           = "timeout"
	StatusNoGPU             = "no_gpu"
	StatusDriverUnavailable = "driver_unavailable"
	StatusPermissionDenied  = "permission_denied"
	StatusUnknown           = "unknown"
	StatusNotApplicable     = "not_applicable"
)

// KnownSectionStatuses lists every status a section may carry.
func KnownSectionStatuses() []string {
	return []string{
		StatusOK, StatusAbsent, StatusExited, StatusRestarting, StatusNotRunning, StatusNotListening,
		StatusNotLoaded, StatusToolMissing, StatusFailed, StatusTimeout, StatusNoGPU,
		StatusDriverUnavailable, StatusPermissionDenied, StatusUnknown, StatusNotApplicable,
	}
}

// Section is what every part of a component diagnosis reports about itself:
// a closed status, the reason pilot gives for it, and the steps whose output
// it was derived from (so the evidence can be read next to the conclusion).
type Section struct {
	Status  string   `json:"status"`
	Reason  string   `json:"reason,omitempty"`
	StepIDs []string `json:"step_ids,omitempty"`
}

// unobserved reports whether the section could not be observed: pilot has no
// evidence either way, so it neither counts as healthy nor as degraded.
func (s Section) unobserved() bool {
	switch s.Status {
	case StatusToolMissing, StatusFailed, StatusTimeout, StatusPermissionDenied, StatusUnknown:
		return true
	}
	return false
}

// definiteNegative reports whether the section affirmatively observed a
// failure.
func (s Section) definiteNegative() bool {
	switch s.Status {
	case StatusAbsent, StatusExited, StatusRestarting, StatusNotRunning, StatusNotListening,
		StatusNotLoaded, StatusNoGPU, StatusDriverUnavailable:
		return true
	}
	return false
}

// maxReasonBytes bounds every free-text reason a section reports.
const maxReasonBytes = 300

// clipReason redacts s with the repo's redaction policy and bounds it to
// maxReasonBytes at a rune boundary on one line. A reason can quote text a
// host or Ansible produced (an error message, a runner failure), so it is
// redacted before it is shortened.
func clipReason(s string) string {
	s = strings.Join(strings.Fields(ansible.RedactSecrets(s)), " ")
	if len(s) <= maxReasonBytes {
		return s
	}
	cut := maxReasonBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// stepUnavailable classifies a step whose result says nothing about the
// requested command: it could not run, was cut off, or the host was not
// reachable. A real nonzero command exit is NOT unavailable; it is data the
// caller interprets. ok is true when there is nothing to classify.
func stepUnavailable(what string, r AdHocResult) (status, reason string, unavailable bool) {
	switch {
	case r.RunErr != nil:
		if errors.Is(r.RunErr, context.DeadlineExceeded) || strings.Contains(r.RunErr.Error(), "timed out") {
			return StatusTimeout, clipReason(fmt.Sprintf("%s did not answer in time: %v", what, r.RunErr)), true
		}
		return StatusUnknown, clipReason(fmt.Sprintf("%s could not be run: %v", what, r.RunErr)), true
	case r.Unreachable:
		return StatusUnknown, what + ": host unreachable", true
	case r.CommandStartFailed && r.LauncherRCKnown && r.LauncherRC == 2:
		// The capture of a missing executable (testdata/adhoc/missing-executable.json):
		// Ansible could not exec it, errno ENOENT.
		return StatusToolMissing, what + ": the command was not found on the host", true
	case r.CommandStartFailed && r.LauncherRCKnown && r.LauncherRC == 13:
		return StatusPermissionDenied, what + ": the command is not executable by the connection user", true
	case !r.HasCommandResult():
		return StatusUnknown, clipReason(what + ": " + r.UnavailableReason()), true
	}
	return "", "", false
}

func stepIDs(ids ...string) []string {
	var out []string
	for _, id := range ids {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

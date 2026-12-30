package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/approvalsig"
)

// field is one line of what is shown to the approver.
type field struct{ name, value string }

func printFields(w io.Writer, fields []field) {
	for _, f := range fields {
		fmt.Fprintf(w, "  %-13s %s\n", f.name+":", f.value)
	}
}

// showTime writes a time in UTC, which is what is signed, and in local time.
func (a *app) showTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339) + " (local " + t.In(a.local).Format("2006-01-02 15:04:05 -07:00 MST") + ")"
}

// timeStatus says where now falls in the validity period of ap. approvalsig
// decides which side of a bound now is on; only the distance is computed here.
func timeStatus(ap approvalsig.Approval, now time.Time) string {
	switch err := ap.CheckTime(now); approvalsig.CodeOf(err) {
	case approvalsig.CodeApprovalNotYetValid:
		return "NOT VALID YET, becomes valid in " + showDuration(ap.NotBefore.Sub(now))
	case approvalsig.CodeApprovalExpired:
		return "EXPIRED " + showDuration(now.Sub(ap.Expires)) + " ago"
	default:
		if err != nil {
			return "unknown: " + err.Error()
		}
		return "valid now, expires in " + showDuration(ap.Expires.Sub(now))
	}
}

// showDuration writes d in whole seconds, with days when there are any.
func showDuration(d time.Duration) string {
	const day = 24 * time.Hour
	switch d = d.Truncate(time.Second); {
	case d < time.Second:
		return "less than 1s"
	case d < day:
		return d.String()
	default:
		return fmt.Sprintf("%dd%s", d/day, d%day)
	}
}

func showSet(s approvalsig.Set) string {
	if s.All {
		return approvalsig.Wildcard + " (ALL)"
	}
	return strings.Join(s.Names, ", ")
}

// approvalFields describes an approval read back from its signed content.
func (a *app) approvalFields(ap approvalsig.Approval, id string) []field {
	f := []field{
		{"kind", "approval, " + string(ap.Type)},
		{"bound to", string(ap.Binding)},
		{"environment", ap.Environment},
	}
	if ap.Binding == approvalsig.BindingPlan {
		f = append(f, field{"plan id", ap.PlanID}, field{"plan digest", ap.PlanDigest})
	} else {
		f = append(f,
			field{"operations", showSet(ap.Operations)},
			field{"components", showSet(ap.Components)},
			field{"hosts", showSet(ap.Hosts)})
	}
	notBefore, maxUses, attachments := "not set (valid as soon as it is accepted)", "no limit stated", "none"
	if !ap.NotBefore.IsZero() {
		notBefore = a.showTime(ap.NotBefore)
	}
	if ap.MaxUses != 0 {
		maxUses = strconv.Itoa(ap.MaxUses)
	}
	if ap.Type == approvalsig.TypeOneTime {
		maxUses = "one run"
	}
	if len(ap.Attachments) != 0 {
		var list []string
		for _, at := range ap.Attachments {
			list = append(list, at.Kind+" sha256:"+at.SHA256)
		}
		attachments = strings.Join(list, ", ")
	}
	return append(f,
		field{"not before", notBefore},
		field{"expires", a.showTime(ap.Expires)},
		field{"max uses", maxUses},
		field{"attachments", attachments},
		field{"approval id", id})
}

func (a *app) revocationFields(r approvalsig.Revocation) []field {
	return []field{
		{"kind", "revocation"},
		{"environment", r.Environment},
		{"approval id", r.ApprovalID},
		{"time", a.showTime(r.Time)},
	}
}

// approvalWarnings returns what the approver must not overlook, and whether
// a scope field is a wildcard.
func approvalWarnings(ap approvalsig.Approval) (warnings []string, wildcard bool) {
	if ap.Binding != approvalsig.BindingScope {
		return nil, false
	}
	warnings = append(warnings, "This approves plans that you have not seen: every plan inside the scope, until it expires.")
	var all []string
	for _, f := range []struct {
		name string
		set  approvalsig.Set
	}{{"operations", ap.Operations}, {"components", ap.Components}, {"hosts", ap.Hosts}} {
		if f.set.All {
			all = append(all, f.name)
		}
	}
	if len(all) == 0 {
		return warnings, false
	}
	warnings = append(warnings, "WILDCARD: "+strings.Join(all, ", ")+" is not limited; it covers ALL, including any added later.")
	if len(all) == 3 {
		warnings = append(warnings, "While this is valid, NO deployment in environment "+ap.Environment+" needs another approval.")
	}
	return warnings, true
}

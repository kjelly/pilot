package approvalsig

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCanonicalApprovalIsTheDocumentedText(t *testing.T) {
	got := string(mustCanonical(t, periodScope()))
	want := "pilot-approval-v1\n" +
		"type=period\n" +
		"binding=scope\n" +
		"environment=prod\n" +
		"operations=apply,preview\n" +
		"components=host-monitoring,ntp\n" +
		"hosts=db-1.example.test,web-1.example.test\n" +
		"not-before=2026-12-29T05:00:00Z\n" +
		"expires=2026-12-29T09:00:00Z\n" +
		"max-uses=3\n" +
		"nonce=101112131415161718191a1b1c1d1e1f\n"
	if got != want {
		t.Fatalf("canonical text:\n%s\nwant:\n%s", got, want)
	}

	got = string(mustCanonical(t, oneTime()))
	want = "pilot-approval-v1\n" +
		"type=one-time\n" +
		"binding=plan\n" +
		"environment=prod\n" +
		"plan-id=plan-20261229-0001\n" +
		"plan-digest=" + testDigest + "\n" +
		"not-before=-\n" +
		"expires=2026-12-29T09:00:00Z\n" +
		"max-uses=-\n" +
		"nonce=000102030405060708090a0b0c0d0e0f\n"
	if got != want {
		t.Fatalf("canonical text:\n%s\nwant:\n%s", got, want)
	}

	got = string(mustCanonical(t, periodWildcard()))
	for _, line := range []string{"operations=*\n", "components=*\n", "hosts=*\n"} {
		if !strings.Contains(got, line) {
			t.Fatalf("wildcard scope is not written with the explicit marker %q:\n%s", line, got)
		}
	}
}

func TestCanonicalRoundTrip(t *testing.T) {
	for name, a := range samples() {
		t.Run(name, func(t *testing.T) {
			b := mustCanonical(t, a)
			back, err := ParseApproval(b)
			if err != nil {
				t.Fatalf("ParseApproval: %v", err)
			}
			if !bytes.Equal(mustCanonical(t, back), b) {
				t.Fatalf("parse then marshal changed the bytes")
			}
			// Lists come back sorted; everything else is equal as given.
			a.Operations.Names = sorted(a.Operations.Names)
			a.Components.Names = sorted(a.Components.Names)
			a.Hosts.Names = sorted(a.Hosts.Names)
			if !reflect.DeepEqual(back, a) {
				t.Fatalf("parsed = %+v, want %+v", back, a)
			}
		})
	}
}

func sorted(s []string) []string {
	if s == nil {
		return nil
	}
	return slices.Sorted(slices.Values(s))
}

// The signed bytes depend on the instant only, never on the zone the caller
// built the time in.
func TestCanonicalTimeIsUTCWhateverTheZone(t *testing.T) {
	a := periodScope()
	want := mustCanonical(t, a)
	for _, zone := range []string{"Asia/Taipei", "America/New_York", "Pacific/Chatham"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skipf("zone %s not available: %v", zone, err)
		}
		b := a
		b.NotBefore, b.Expires = a.NotBefore.In(loc), a.Expires.In(loc)
		if got := mustCanonical(t, b); !bytes.Equal(got, want) {
			t.Fatalf("zone %s changed the signed bytes:\n%s", zone, got)
		}
	}
}

func TestMarshalRefusesWhatTheFormatForbids(t *testing.T) {
	cases := map[string]func(*Approval){
		"no expiry":                          func(a *Approval) { a.Expires = time.Time{} },
		"expiry not after not-before":        func(a *Approval) { a.NotBefore = a.Expires },
		"sub-second expiry":                  func(a *Approval) { a.Expires = a.Expires.Add(time.Millisecond) },
		"no environment":                     func(a *Approval) { a.Environment = "" },
		"wildcard environment":               func(a *Approval) { a.Environment = "*" },
		"uppercase environment":              func(a *Approval) { a.Environment = "Prod" },
		"unknown type":                       func(a *Approval) { a.Type = "forever" },
		"unknown binding":                    func(a *Approval) { a.Binding = "all" },
		"no nonce":                           func(a *Approval) { a.Nonce = "" },
		"short nonce":                        func(a *Approval) { a.Nonce = "0011" },
		"uppercase nonce":                    func(a *Approval) { a.Nonce = strings.ToUpper(a.Nonce) },
		"negative max uses":                  func(a *Approval) { a.MaxUses = -1 },
		"max uses over the limit":            func(a *Approval) { a.MaxUses = MaxUsesLimit + 1 },
		"empty operations":                   func(a *Approval) { a.Operations = Set{} },
		"empty components":                   func(a *Approval) { a.Components = Only() },
		"empty hosts":                        func(a *Approval) { a.Hosts = Set{} },
		"wildcard with names":                func(a *Approval) { a.Components = Set{All: true, Names: []string{"ntp"}} },
		"wildcard written as a name":         func(a *Approval) { a.Components = Only("*") },
		"wildcard written as the word all":   func(a *Approval) { a.Components = Only("ALL") },
		"duplicate component":                func(a *Approval) { a.Components = Only("ntp", "ntp") },
		"component with a comma":             func(a *Approval) { a.Components = Only("ntp,dns") },
		"component with a line feed":         func(a *Approval) { a.Components = Only("ntp\nexpires=2099-01-01T00:00:00Z") },
		"uppercase host":                     func(a *Approval) { a.Hosts = Only("Web-1.example.test") },
		"plan id on a scope approval":        func(a *Approval) { a.PlanID = "plan-1" },
		"plan digest on a scope approval":    func(a *Approval) { a.PlanDigest = testDigest },
		"one-time approval bound to a scope": func(a *Approval) { a.Type = TypeOneTime; a.MaxUses = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := periodScope()
			mutate(&a)
			_, err := a.MarshalCanonical()
			wantCode(t, err, CodeFieldInvalid)
		})
	}

	planCases := map[string]func(*Approval){
		"no plan id":                    func(a *Approval) { a.PlanID = "" },
		"no plan digest":                func(a *Approval) { a.PlanDigest = "" },
		"plan id with a space":          func(a *Approval) { a.PlanID = "plan 1" },
		"plan digest with a line feed":  func(a *Approval) { a.PlanDigest = "sha256:aa\nnonce=x" },
		"scope on a plan approval":      func(a *Approval) { a.Components = AllOf() },
		"max uses on a one-time":        func(a *Approval) { a.MaxUses = 1 },
		"hosts list on a plan approval": func(a *Approval) { a.Hosts = Only("web-1") },
	}
	for name, mutate := range planCases {
		t.Run(name, func(t *testing.T) {
			a := oneTime()
			mutate(&a)
			_, err := a.MarshalCanonical()
			wantCode(t, err, CodeFieldInvalid)
		})
	}
}

func TestParseRefusesEverythingButTheCanonicalForm(t *testing.T) {
	scope := mustCanonical(t, periodScope())
	plan := mustCanonical(t, oneTime())
	s := func(b []byte) string { return string(b) }
	cases := []struct {
		name string
		in   string
		code Code
	}{
		{"missing expiry line", s(dropLine(t, scope, "expires")), CodeMalformed},
		{"expiry is the none marker", s(replaceLine(t, scope, "expires", "-")), CodeFieldInvalid},
		{"expiry is empty", s(replaceLine(t, scope, "expires", "")), CodeFieldInvalid},
		{"expiry with an offset", s(replaceLine(t, scope, "expires", "2026-12-29T17:00:00+08:00")), CodeFieldInvalid},
		{"expiry with fractional seconds", s(replaceLine(t, scope, "expires", "2026-12-29T09:00:00.5Z")), CodeFieldInvalid},
		{"expiry without seconds", s(replaceLine(t, scope, "expires", "2026-12-29T09:00Z")), CodeFieldInvalid},
		{"expiry before not-before", s(replaceLine(t, scope, "expires", "2026-12-29T04:00:00Z")), CodeFieldInvalid},
		{"components is an empty list", s(replaceLine(t, scope, "components", "")), CodeFieldInvalid},
		{"operations is an empty list", s(replaceLine(t, scope, "operations", "")), CodeFieldInvalid},
		{"hosts is an empty list", s(replaceLine(t, scope, "hosts", "")), CodeFieldInvalid},
		{"components is the none marker", s(replaceLine(t, scope, "components", "-")), CodeFieldInvalid},
		{"components line missing", s(dropLine(t, scope, "components")), CodeMalformed},
		{"operations line missing", s(dropLine(t, scope, "operations")), CodeMalformed},
		{"hosts line missing", s(dropLine(t, scope, "hosts")), CodeMalformed},
		{"wildcard mixed with a name", s(replaceLine(t, scope, "components", "*,ntp")), CodeFieldInvalid},
		{"wildcard spelled all", s(replaceLine(t, scope, "components", "ALL")), CodeFieldInvalid},
		{"empty entry in a list", s(replaceLine(t, scope, "components", "ntp,,dns")), CodeFieldInvalid},
		{"unsorted list", s(replaceLine(t, scope, "components", "ntp,host-monitoring")), CodeMalformed},
		{"repeated entry", s(replaceLine(t, scope, "components", "ntp,ntp")), CodeFieldInvalid},
		{"max-uses zero", s(replaceLine(t, scope, "max-uses", "0")), CodeFieldInvalid},
		{"max-uses with a sign", s(replaceLine(t, scope, "max-uses", "+3")), CodeMalformed},
		{"max-uses with a leading zero", s(replaceLine(t, scope, "max-uses", "03")), CodeMalformed},
		{"max-uses empty", s(replaceLine(t, scope, "max-uses", "")), CodeFieldInvalid},
		{"not-before empty", s(replaceLine(t, scope, "not-before", "")), CodeFieldInvalid},
		{"unknown type", s(replaceLine(t, scope, "type", "forever")), CodeFieldInvalid},
		{"unknown binding", s(replaceLine(t, scope, "binding", "everything")), CodeFieldInvalid},
		{"one-time bound to a scope", s(replaceLine(t, replaceLine(t, scope, "type", "one-time"), "max-uses", "-")), CodeFieldInvalid},
		{"max-uses on a one-time", s(replaceLine(t, plan, "max-uses", "1")), CodeFieldInvalid},
		{"scope fields on a plan binding", s(replaceLine(t, scope, "binding", "plan")), CodeMalformed},
		{"plan fields on a scope binding", s(replaceLine(t, plan, "binding", "scope")), CodeMalformed},
		{"fields out of order", "pilot-approval-v1\nbinding=scope\ntype=period\n" + strings.SplitN(s(scope), "\n", 4)[3], CodeMalformed},
		{"extra field", s(scope) + "comment=hello\n", CodeMalformed},
		{"field given twice", s(scope) + "nonce=101112131415161718191a1b1c1d1e1f\n", CodeMalformed},
		{"no final line feed", strings.TrimSuffix(s(scope), "\n"), CodeMalformed},
		{"extra final line feed", s(scope) + "\n", CodeMalformed},
		{"CRLF line ends", strings.ReplaceAll(s(scope), "\n", "\r\n"), CodeMalformed},
		{"leading byte order mark", "\ufeff" + s(scope), CodeMalformed},
		{"non-ASCII environment", s(replaceLine(t, scope, "environment", "pröd")), CodeMalformed},
		{"space around a value", s(replaceLine(t, scope, "environment", " prod")), CodeFieldInvalid},
		{"empty", "", CodeMalformed},
		{"header only", "pilot-approval-v1\n", CodeMalformed},
		{"no header", strings.SplitN(s(scope), "\n", 2)[1], CodeMalformed},
		{"format version 2", strings.Replace(s(scope), "pilot-approval-v1\n", "pilot-approval-v2\n", 1), CodeFormatVersionUnsupported},
		{"format version 0", strings.Replace(s(scope), "pilot-approval-v1\n", "pilot-approval-v0\n", 1), CodeFormatVersionUnsupported},
		{"format version 10", strings.Replace(s(scope), "pilot-approval-v1\n", "pilot-approval-v10\n", 1), CodeFormatVersionUnsupported},
		{"revocation header", strings.Replace(s(scope), "pilot-approval-v1\n", "pilot-revocation-v1\n", 1), CodeNamespaceMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseApproval([]byte(c.in))
			wantCode(t, err, c.code)
		})
	}
	// Positive control: the unmodified texts parse.
	for _, b := range [][]byte{scope, plan} {
		if _, err := ParseApproval(b); err != nil {
			t.Fatalf("control: %v", err)
		}
	}
}

func TestApprovalIDIsStableAndCoversEveryField(t *testing.T) {
	a := periodScope()
	id, err := a.ID()
	if err != nil {
		t.Fatal(err)
	}
	if !idRe.MatchString(id) {
		t.Fatalf("id %q is not apr- and 40 hexadecimal characters", id)
	}
	if again, _ := a.ID(); again != id {
		t.Fatalf("the same content gave two ids: %s, %s", id, again)
	}
	// Pinned: this value is also in testdata/vectors.json.
	const pinned = "apr-86285d28b018c6da5e158cece7e8cd9a7c616efa"
	if id != pinned {
		t.Fatalf("id of the period-scope sample is %s, was %s: the signed bytes or the id rule changed", id, pinned)
	}

	changes := map[string]func(*Approval){
		"type and binding": func(a *Approval) { *a = periodPlan(); a.Nonce = periodScope().Nonce },
		"environment":      func(a *Approval) { a.Environment = "staging" },
		"operations":       func(a *Approval) { a.Operations = Only("apply") },
		"components":       func(a *Approval) { a.Components = AllOf() },
		"hosts":            func(a *Approval) { a.Hosts = AllOf() },
		"not-before":       func(a *Approval) { a.NotBefore = a.NotBefore.Add(time.Second) },
		"expires":          func(a *Approval) { a.Expires = a.Expires.Add(time.Second) },
		"max-uses":         func(a *Approval) { a.MaxUses++ },
		"nonce only":       func(a *Approval) { a.Nonce = "101112131415161718191a1b1c1d1e10" },
	}
	seen := map[string]string{id: "unchanged"}
	for name, mutate := range changes {
		b := periodScope()
		mutate(&b)
		other, err := b.ID()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if prev, dup := seen[other]; dup {
			t.Fatalf("changing %s gave the same id as %s", name, prev)
		}
		seen[other] = name
	}
	p := oneTime()
	pid, _ := p.ID()
	for name, mutate := range map[string]func(*Approval){
		"plan-id":     func(a *Approval) { a.PlanID += "x" },
		"plan-digest": func(a *Approval) { a.PlanDigest += "0" },
	} {
		b := oneTime()
		mutate(&b)
		if other, _ := b.ID(); other == pid {
			t.Fatalf("changing %s did not change the id", name)
		}
	}
	// The order names were given in is not part of the content.
	c := periodScope()
	c.Components = Only("host-monitoring", "ntp")
	if same, _ := c.ID(); same != id {
		t.Fatalf("list order changed the id")
	}
}

func TestNewNonceIsValidAndFresh(t *testing.T) {
	a, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewNonce()
	if !nonceRe.MatchString(a) || a == b {
		t.Fatalf("nonces %q, %q", a, b)
	}
}

func TestCheckTime(t *testing.T) {
	a := periodScope() // not-before t0, expires t1
	for _, c := range []struct {
		name string
		now  time.Time
		code Code
	}{
		{"a second before not-before", t0.Add(-time.Second), CodeApprovalNotYetValid},
		{"at not-before", t0, ""},
		{"a second before expiry", t1.Add(-time.Second), ""},
		{"at expiry", t1, CodeApprovalExpired},
		{"after expiry", t1.Add(time.Hour), CodeApprovalExpired},
	} {
		t.Run(c.name, func(t *testing.T) { wantCode(t, a.CheckTime(c.now), c.code) })
	}
	b := oneTime() // no not-before
	wantCode(t, b.CheckTime(t0.Add(-240*time.Hour)), "")
}

func TestRevocationCanonical(t *testing.T) {
	id, _ := periodScope().ID()
	r := Revocation{ApprovalID: id, Environment: "prod", Time: t0}
	b, err := r.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	want := "pilot-revocation-v1\napproval-id=" + id + "\nenvironment=prod\ntime=2026-12-29T05:00:00Z\n"
	if string(b) != want {
		t.Fatalf("canonical revocation:\n%s\nwant:\n%s", b, want)
	}
	back, err := ParseRevocation(b)
	if err != nil || !reflect.DeepEqual(back, r) {
		t.Fatalf("round trip: %+v, %v", back, err)
	}

	for name, mutate := range map[string]func(*Revocation){
		"no approval id":       func(r *Revocation) { r.ApprovalID = "" },
		"approval id prefix":   func(r *Revocation) { r.ApprovalID = id[:12] },
		"approval id too long": func(r *Revocation) { r.ApprovalID = id + "0" },
		"plan id as approval":  func(r *Revocation) { r.ApprovalID = "plan-20261229-0001" },
		"no environment":       func(r *Revocation) { r.Environment = "" },
		"no time":              func(r *Revocation) { r.Time = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			mutate(&bad)
			_, err := bad.MarshalCanonical()
			wantCode(t, err, CodeFieldInvalid)
		})
	}
	for name, c := range map[string]struct {
		in   string
		code Code
	}{
		"time missing":     {string(dropLine(t, b, "time")), CodeMalformed},
		"extra field":      {want + "reason=oops\n", CodeMalformed},
		"approval header":  {strings.Replace(want, "pilot-revocation-v1", "pilot-approval-v1", 1), CodeNamespaceMismatch},
		"format version 2": {strings.Replace(want, "pilot-revocation-v1", "pilot-revocation-v2", 1), CodeFormatVersionUnsupported},
		"id prefix":        {string(replaceLine(t, b, "approval-id", id[:20])), CodeFieldInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRevocation([]byte(c.in))
			wantCode(t, err, c.code)
		})
	}
}

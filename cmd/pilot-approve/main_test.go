package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/approvalsig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Every key here is generated at run time and thrown away.
var testKeys = sync.OnceValue(func() map[string]crypto.Signer {
	keys := map[string]crypto.Signer{}
	add := func(name string, k crypto.Signer, err error) {
		if err != nil {
			panic(err)
		}
		keys[name] = k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	add("ed25519", ed, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	add("ecdsa-p256", p256, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	add("ecdsa-p384", p384, err)
	r3072, err := rsa.GenerateKey(rand.Reader, 3072)
	add("rsa-3072", r3072, err)
	r2048, err := rsa.GenerateKey(rand.Reader, 2048)
	add("rsa-2048", r2048, err)
	return keys
})

func publicKey(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(testKeys()[name].Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func fingerprint(t *testing.T, name string) string {
	t.Helper()
	return ssh.FingerprintSHA256(publicKey(t, name))
}

// testAgent is an SSH agent with software keys that counts the signatures it
// is asked for. extra are keys it lists but does not hold.
type testAgent struct {
	agent.ExtendedAgent
	extra []*agent.Key
	signs atomic.Int32
}

func (a *testAgent) List() ([]*agent.Key, error) {
	l, err := a.ExtendedAgent.List()
	return append(l, a.extra...), err
}

func (a *testAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	a.signs.Add(1)
	return a.ExtendedAgent.Sign(key, data)
}

func (a *testAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.signs.Add(1)
	return a.ExtendedAgent.SignWithFlags(key, data, flags)
}

func newTestAgent(t *testing.T, names ...string) *testAgent {
	t.Helper()
	a := &testAgent{ExtendedAgent: agent.NewKeyring().(agent.ExtendedAgent)}
	for _, n := range names {
		if err := a.Add(agent.AddedKey{PrivateKey: testKeys()[n], Comment: n + " test"}); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

// skKey is a FIDO security key as an agent lists it.
func skKey() *agent.Key {
	const typ = "sk-ssh-ed25519@openssh.com"
	return &agent.Key{Format: typ, Comment: "security key", Blob: ssh.Marshal(struct {
		Type, Key, App string
	}{typ, strings.Repeat("k", 32), "ssh:"})}
}

var testNow = time.Date(2026, 12, 30, 1, 2, 3, 456, time.UTC)

type result struct {
	code        int
	out, errOut string
}

// env is one run's surroundings. The zero value of terminal is "stdin is not
// a terminal".
type env struct {
	agent    *testAgent
	stdin    string
	terminal bool
	now      time.Time // testNow when zero
}

func (e env) run(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut strings.Builder
	now := e.now
	if now.IsZero() {
		now = testNow
	}
	a := &app{
		in: strings.NewReader(e.stdin), out: &out, errOut: &errOut,
		interactive: func() bool { return e.terminal },
		now:         func() time.Time { return now },
		local:       time.FixedZone("CST", 8*3600),
		dialAgent: func() (io.ReadWriteCloser, error) {
			if e.agent == nil {
				return nil, errors.New("no agent here")
			}
			client, server := net.Pipe()
			go func() { _ = agent.ServeAgent(e.agent, server) }()
			return client, nil
		},
	}
	code := a.run(args)
	return result{code, out.String(), errOut.String()}
}

const (
	planID     = "plan-20261230-0001"
	planDigest = "sha256:3f6a0c9d1e2b4a5f60718293a4b5c6d7e8f9011223344556677889900aabbccd"
	approvalID = "apr-0123456789abcdef0123456789abcdef01234567"
)

func oneTime(extra ...string) []string {
	return append([]string{"sign", "one-time", "--environment", "prod", "--plan-id", planID, "--plan-digest", planDigest}, extra...)
}

func period(extra ...string) []string {
	return append([]string{"sign", "period", "--environment", "prod"}, extra...)
}

// shownFields reads the "name: value" lines back from what was displayed.
func shownFields(s string) map[string]string {
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z ]+): +(.*)$`).FindAllStringSubmatch(s, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// oneLine checks that stdout is one signed string and one line feed.
func oneLine(t *testing.T, r result) string {
	t.Helper()
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.errOut)
	}
	if !regexp.MustCompile(`^pilot-(approval|revocation)-v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\n$`).MatchString(r.out) {
		t.Fatalf("standard output is not exactly one signed line: %q", r.out)
	}
	return strings.TrimSuffix(r.out, "\n")
}

func names(set approvalsig.Set) string {
	if set.All {
		return "* (ALL)"
	}
	return strings.Join(set.Names, ", ")
}

func shownTime(t *testing.T, s string) time.Time {
	t.Helper()
	utc, local, ok := strings.Cut(s, " (local ")
	at, err := time.Parse(time.RFC3339, utc)
	if !ok || err != nil || !strings.HasSuffix(utc, "Z") {
		t.Fatalf("time shown as %q", s)
	}
	l, err := time.Parse("2006-01-02 15:04:05 -07:00", strings.TrimSuffix(local, " CST)"))
	if err != nil || !l.Equal(at) {
		t.Fatalf("local time shown as %q is not %v (%v)", local, at, err)
	}
	return at
}

// checkShown compares the confirmation screen with the approval parsed from
// the signed string, field by field.
func checkShown(t *testing.T, r result, v *approvalsig.VerifiedApproval) {
	t.Helper()
	got := shownFields(r.errOut)
	want := map[string]string{
		"kind": "approval, " + string(v.Type), "bound to": string(v.Binding), "environment": v.Environment,
		"attachments": "none", "approval id": v.ID,
		"signing key": ssh.FingerprintSHA256(v.PublicKey) + " " + v.PublicKey.Type(),
	}
	if v.Binding == approvalsig.BindingPlan {
		want["plan id"], want["plan digest"] = v.PlanID, v.PlanDigest
	} else {
		want["operations"], want["components"], want["hosts"] = names(v.Operations), names(v.Components), names(v.Hosts)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("shown %s = %q, signed %q", k, got[k], w)
		}
	}
	if len(got) != len(want)+3 { // not before, expires, max uses
		t.Errorf("shown fields: %v", got)
	}
	if at := shownTime(t, got["expires"]); !at.Equal(v.Expires) {
		t.Errorf("shown expiry %v, signed %v", at, v.Expires)
	}
	if v.NotBefore.IsZero() {
		if !strings.HasPrefix(got["not before"], "not set") {
			t.Errorf("not before = %q, signed none", got["not before"])
		}
	} else if at := shownTime(t, got["not before"]); !at.Equal(v.NotBefore) {
		t.Errorf("shown not before %v, signed %v", at, v.NotBefore)
	}
	uses := map[bool]string{true: "one run", false: "no limit stated"}[v.Type == approvalsig.TypeOneTime]
	if v.MaxUses != 0 {
		uses = map[int]string{3: "3"}[v.MaxUses]
	}
	if got["max uses"] != uses {
		t.Errorf("max uses = %q, signed %d", got["max uses"], v.MaxUses)
	}
	if len(v.Attachments) != 0 {
		t.Errorf("signed attachments %v", v.Attachments)
	}
}

func TestSignApprovalsWithEveryKeyType(t *testing.T) {
	shapes := map[string]struct {
		args    []string
		confirm string
		want    approvalsig.Approval
		warn    []string
		noWarn  []string
	}{
		"one-time": {
			args: oneTime("--expires", "2026-12-30T18:00:00+08:00"), confirm: "yes",
			want: approvalsig.Approval{Type: "one-time", Binding: "plan", Environment: "prod", PlanID: planID, PlanDigest: planDigest,
				Expires: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)},
			noWarn: []string{"***"},
		},
		"period, scope": {
			args: period("--operations", "preview,apply", "--components", "ntp", "--components", "dns", "--hosts", "web-1",
				"--not-before", "2026-12-30T05:00Z", "--expires-in", "8h", "--max-uses", "3"), confirm: "yes",
			want: approvalsig.Approval{Type: "period", Binding: "scope", Environment: "prod",
				Operations: approvalsig.Only("apply", "preview"), Components: approvalsig.Only("dns", "ntp"), Hosts: approvalsig.Only("web-1"),
				NotBefore: time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC), Expires: time.Date(2026, 12, 30, 9, 2, 3, 0, time.UTC), MaxUses: 3},
			warn: []string{"plans that you have not seen"}, noWarn: []string{"WILDCARD"},
		},
		"period, one wildcard": {
			args: period("--operations", "apply", "--components", "ntp", "--hosts", "*", "--expires-in", "1h"), confirm: "prod",
			want: approvalsig.Approval{Type: "period", Binding: "scope", Environment: "prod",
				Operations: approvalsig.Only("apply"), Components: approvalsig.Only("ntp"), Hosts: approvalsig.AllOf(),
				Expires: time.Date(2026, 12, 30, 2, 2, 3, 0, time.UTC)},
			warn: []string{"plans that you have not seen", "WILDCARD: hosts is not limited"}, noWarn: []string{"NO deployment"},
		},
		"period, all wildcards": {
			args: period("--operations", "*", "--components", "*", "--hosts", "*", "--expires-in", "1h"), confirm: "prod",
			want: approvalsig.Approval{Type: "period", Binding: "scope", Environment: "prod",
				Operations: approvalsig.AllOf(), Components: approvalsig.AllOf(), Hosts: approvalsig.AllOf(),
				Expires: time.Date(2026, 12, 30, 2, 2, 3, 0, time.UTC)},
			warn: []string{"plans that you have not seen", "WILDCARD: operations, components, hosts", "NO deployment in environment prod"},
		},
		"period, plan": {
			args: period("--plan-id", planID, "--plan-digest", planDigest, "--expires-in", "1h"), confirm: "yes",
			want: approvalsig.Approval{Type: "period", Binding: "plan", Environment: "prod", PlanID: planID, PlanDigest: planDigest,
				Expires: time.Date(2026, 12, 30, 2, 2, 3, 0, time.UTC)},
			noWarn: []string{"***"},
		},
	}
	for _, key := range []string{"ed25519", "ecdsa-p256", "rsa-3072"} {
		for name, s := range shapes {
			t.Run(key+"/"+name, func(t *testing.T) {
				ag := newTestAgent(t, key)
				r := env{agent: ag, terminal: true, stdin: s.confirm + "\n"}.run(t, s.args...)
				v, err := approvalsig.VerifyApproval(oneLine(t, r))
				if err != nil {
					t.Fatal(err)
				}
				if ssh.FingerprintSHA256(v.PublicKey) != fingerprint(t, key) {
					t.Error("signed by another key")
				}
				if len(v.Nonce) != approvalsig.NonceLen {
					t.Errorf("nonce %q", v.Nonce)
				}
				s.want.Nonce = v.Nonce
				want, err := s.want.MarshalCanonical()
				if err != nil {
					t.Fatal(err)
				}
				if string(v.Payload) != string(want) {
					t.Errorf("signed:\n%s\nwant:\n%s", v.Payload, want)
				}
				checkShown(t, r, v)
				for _, w := range s.warn {
					if !strings.Contains(r.errOut, w) {
						t.Errorf("no warning %q in\n%s", w, r.errOut)
					}
				}
				for _, w := range s.noWarn {
					if strings.Contains(r.errOut, w) {
						t.Errorf("unexpected %q in\n%s", w, r.errOut)
					}
				}
				if n := ag.signs.Load(); n != 1 {
					t.Errorf("the agent signed %d times", n)
				}
			})
		}
	}
}

func TestSignRevocation(t *testing.T) {
	r := env{agent: newTestAgent(t, "ed25519"), terminal: true, stdin: "yes\n"}.run(t,
		"sign", "revocation", "--environment", "prod", "--approval-id", approvalID)
	v, err := approvalsig.VerifyRevocation(oneLine(t, r))
	if err != nil {
		t.Fatal(err)
	}
	if v.ApprovalID != approvalID || v.Environment != "prod" || !v.Time.Equal(testNow.Truncate(time.Second)) {
		t.Errorf("signed %+v", v.Revocation)
	}
	got := shownFields(r.errOut)
	if got["kind"] != "revocation" || got["approval id"] != v.ApprovalID || got["environment"] != v.Environment ||
		!shownTime(t, got["time"]).Equal(v.Time) || !strings.HasPrefix(got["signing key"], fingerprint(t, "ed25519")) || len(got) != 5 {
		t.Errorf("shown %v", got)
	}
}

// Two approvals of the same thing are two approvals.
func TestEachApprovalHasItsOwnID(t *testing.T) {
	e := env{agent: newTestAgent(t, "ed25519")}
	ids := map[string]bool{}
	for range 2 {
		ids[shownFields(e.run(t, oneTime("--expires-in", "1h", "--yes")...).errOut)["approval id"]] = true
	}
	if len(ids) != 2 {
		t.Errorf("ids: %v", ids)
	}
}

func TestInvalidInputSignsNothing(t *testing.T) {
	scope := func(extra ...string) []string {
		return period(append([]string{"--operations", "apply", "--components", "ntp", "--hosts", "web-1"}, extra...)...)
	}
	revoke := func(id string) []string {
		return []string{"sign", "revocation", "--environment", "prod", "--approval-id", id}
	}
	const field = "field_invalid"
	cases := map[string]struct {
		args []string
		want string
	}{
		"no expiry":                      {oneTime(), "every approval must have an expiry time"},
		"no expiry, period":              {scope(), "every approval must have an expiry time"},
		"two expiries":                   {oneTime("--expires-in", "1h", "--expires", "2026-12-31T00:00:00Z"), "not both"},
		"expiry before not-before":       {scope("--not-before", "2026-12-31T00:00:00Z", "--expires", "2026-12-30T23:00:00Z"), "later than not-before"},
		"expiry equal to not-before":     {scope("--not-before", "2026-12-31T00:00:00Z", "--expires", "2026-12-31T08:00:00+08:00"), "later than not-before"},
		"expiry already past":            {oneTime("--expires", "2026-12-30T01:02:03Z"), "approval_expired"},
		"negative duration":              {oneTime("--expires-in", "-1h"), "at least 1s"},
		"zero duration":                  {oneTime("--expires-in", "0"), "at least 1s"},
		"duration without a unit":        {oneTime("--expires-in", "4"), "--expires-in"},
		"expiry without a zone":          {oneTime("--expires", "2026-12-31T18:00:00"), "does not state a time zone"},
		"expiry without a zone, space":   {oneTime("--expires", "2026-12-31 18:00"), "does not state a time zone"},
		"a date only":                    {oneTime("--expires", "2026-12-31"), "does not state a time zone"},
		"a zone abbreviation":            {oneTime("--expires", "2026-12-31T18:00:00 CST"), "not a time"},
		"not-before without a zone":      {scope("--not-before", "2026-12-30T18:00:00", "--expires-in", "48h"), "does not state a time zone"},
		"empty not-before":               {scope("--not-before", "", "--expires-in", "1h"), "not a time"},
		"fractional seconds":             {oneTime("--expires", "2026-12-31T18:00:00.5Z"), "whole seconds"},
		"empty scope list":               {period("--operations", "apply", "--components", "ntp", "--hosts", "", "--expires-in", "1h"), "hosts: an empty list"},
		"empty entry":                    {period("--operations", "apply,", "--components", "ntp", "--hosts", "web-1", "--expires-in", "1h"), "operations: entry"},
		"wildcard with names":            {period("--operations", "apply", "--components", "ntp", "--hosts", "*,web-1", "--expires-in", "1h"), "hosts: entry"},
		"wildcard and names, repeated":   {period("--operations", "apply", "--components", "ntp", "--hosts", "*", "--hosts", "web-1", "--expires-in", "1h"), "hosts: entry"},
		"no hosts":                       {period("--operations", "apply", "--components", "ntp", "--expires-in", "1h"), "--hosts not given"},
		"no components":                  {period("--operations", "apply", "--hosts", "*", "--expires-in", "1h"), "--components not given"},
		"no operations":                  {period("--components", "ntp", "--hosts", "*", "--expires-in", "1h"), "--operations not given"},
		"neither scope nor plan":         {period("--expires-in", "1h"), "give a scope"},
		"scope and plan":                 {scope("--plan-id", planID, "--expires-in", "1h"), "not both"},
		"plan without a digest":          {period("--plan-id", planID, "--expires-in", "1h"), "plan-digest: required"},
		"no environment":                 {[]string{"sign", "one-time", "--plan-id", planID, "--plan-digest", planDigest, "--expires-in", "1h"}, "environment:"},
		"a wildcard environment":         {[]string{"sign", "one-time", "--environment", "*", "--plan-id", planID, "--plan-digest", planDigest, "--expires-in", "1h"}, "environment:"},
		"zero uses":                      {scope("--expires-in", "1h", "--max-uses", "0"), "max-uses: must be"},
		"too many uses":                  {scope("--expires-in", "1h", "--max-uses", "1000001"), "max-uses: must be"},
		"a short approval id":            {revoke(approvalID[:12]), "full approval id"},
		"an approval id in upper case":   {revoke(strings.ToUpper(approvalID)), "full approval id"},
		"revocation without environment": {[]string{"sign", "revocation", "--approval-id", approvalID}, "environment:"},
		"a private key file as --key":    {oneTime("--expires-in", "1h", "--key", "/home/me/.ssh/id_ed25519"), "file name is not accepted"},
		"a short fingerprint":            {oneTime("--expires-in", "1h", "--key", "SHA256:abcd"), "does not hold"},
		"an unknown command":             {[]string{"sing"}, "unknown command"},
		"sign without a kind":            {[]string{"sign"}, "say what to sign"},
	}
	// The refusals approvalsig has a code for show that code.
	uncoded := []string{"duration without a unit", "a short fingerprint", "an unknown command", "sign without a kind", "expiry already past"}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ag := newTestAgent(t, "ed25519")
			args := c.args
			if len(args) > 1 {
				args = append(slices.Clone(args), "--yes")
			}
			r := env{agent: ag}.run(t, args...)
			want := exitInvalid
			if name == "a short fingerprint" {
				want = exitKey
			}
			if r.code != want || r.out != "" || ag.signs.Load() != 0 {
				t.Fatalf("exit %d, stdout %q, %d signatures\n%s", r.code, r.out, ag.signs.Load(), r.errOut)
			}
			if !strings.Contains(r.errOut, c.want) {
				t.Errorf("stderr does not say %q:\n%s", c.want, r.errOut)
			}
			if !slices.Contains(uncoded, name) && !strings.Contains(r.errOut, field) {
				t.Errorf("stderr does not give the code:\n%s", r.errOut)
			}
		})
	}
}

func TestTooManyHostsIsRefusedWithItsCode(t *testing.T) {
	var hosts []string
	for i := range 700 {
		hosts = append(hosts, fmt.Sprintf("a-host-with-a-long-name-%d", i))
	}
	r := env{agent: newTestAgent(t, "ed25519")}.run(t, period("--operations", "apply", "--components", "ntp",
		"--hosts", strings.Join(hosts, ","), "--expires-in", "1h", "--yes")...)
	if r.code != exitInvalid || r.out != "" || !strings.Contains(r.errOut, "too_large") {
		t.Fatalf("exit %d, stdout %q\n%.300s", r.code, r.out, r.errOut)
	}
}

func TestKeySelection(t *testing.T) {
	args := oneTime("--expires-in", "1h", "--yes")
	with := func(key string) []string { return append(slices.Clone(args), "--key", key) }

	t.Run("several keys and no --key", func(t *testing.T) {
		ag := newTestAgent(t, "ed25519", "ecdsa-p256")
		r := env{agent: ag}.run(t, args...)
		if r.code != exitKey || r.out != "" || ag.signs.Load() != 0 {
			t.Fatalf("exit %d, stdout %q", r.code, r.out)
		}
		for _, k := range []string{"ed25519", "ecdsa-p256"} {
			if !strings.Contains(r.errOut, fingerprint(t, k)) {
				t.Errorf("candidate %s is not listed:\n%s", k, r.errOut)
			}
		}
	})
	// Choosing the only usable key for the user would still be choosing.
	t.Run("one supported among several and no --key", func(t *testing.T) {
		ag := newTestAgent(t, "ed25519", "rsa-2048")
		if r := (env{agent: ag}).run(t, args...); r.code != exitKey || r.out != "" || ag.signs.Load() != 0 {
			t.Fatalf("exit %d, stdout %q", r.code, r.out)
		}
	})
	for _, k := range []string{"ed25519", "ecdsa-p256"} {
		for how, key := range map[string]string{
			"fingerprint": fingerprint(t, k),
			"public key":  string(ssh.MarshalAuthorizedKey(publicKey(t, k))),
		} {
			t.Run(k+" by "+how, func(t *testing.T) {
				r := env{agent: newTestAgent(t, "ed25519", "ecdsa-p256")}.run(t, with(key)...)
				v, err := approvalsig.VerifyApproval(oneLine(t, r))
				if err != nil || ssh.FingerprintSHA256(v.PublicKey) != fingerprint(t, k) {
					t.Fatalf("signed by another key (%v)", err)
				}
			})
		}
	}
	t.Run("a key the agent does not hold", func(t *testing.T) {
		if r := (env{agent: newTestAgent(t, "ed25519")}).run(t, with(fingerprint(t, "ecdsa-p256"))...); r.code != exitKey || r.out != "" {
			t.Fatalf("exit %d, stdout %q", r.code, r.out)
		}
	})
	t.Run("no keys", func(t *testing.T) {
		if r := (env{agent: newTestAgent(t)}).run(t, args...); r.code != exitKey || !strings.Contains(r.errOut, "holds no keys") {
			t.Fatalf("exit %d\n%s", r.code, r.errOut)
		}
	})
	t.Run("no agent", func(t *testing.T) {
		if r := (env{}).run(t, args...); r.code != exitKey || r.out != "" || !strings.Contains(r.errOut, "cannot reach the SSH agent") {
			t.Fatalf("exit %d\n%s", r.code, r.errOut)
		}
	})
}

func TestUnsupportedKeysAreRefusedBeforeSigning(t *testing.T) {
	sk := newTestAgent(t)
	sk.extra = []*agent.Key{skKey()}
	for name, c := range map[string]struct {
		agent *testAgent
		want  string
	}{
		"ecdsa-p384":     {newTestAgent(t, "ecdsa-p384"), "ECDSA P-256"},
		"rsa-2048":       {newTestAgent(t, "rsa-2048"), "at least 3072 bits"},
		"sk- (FIDO key)": {sk, "FIDO security key types (sk-) are not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			r := env{agent: c.agent, terminal: true, stdin: "yes\n"}.run(t, oneTime("--expires-in", "1h")...)
			if r.code != exitKey || r.out != "" || c.agent.signs.Load() != 0 {
				t.Fatalf("exit %d, stdout %q, %d signatures", r.code, r.out, c.agent.signs.Load())
			}
			if !strings.Contains(r.errOut, "key_type_unsupported") || !strings.Contains(r.errOut, c.want) {
				t.Errorf("reason:\n%s", r.errOut)
			}
			if strings.Contains(r.errOut, "About to sign") {
				t.Error("asked for confirmation before refusing the key")
			}
		})
	}
}

func TestKeysCommand(t *testing.T) {
	ag := newTestAgent(t, "ed25519", "ecdsa-p256", "rsa-3072", "ecdsa-p384", "rsa-2048")
	sk := skKey()
	sk.Comment = "evil\x1b[2J"
	ag.extra = []*agent.Key{sk}
	r := env{agent: ag}.run(t, "keys")
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.errOut)
	}
	for k, supported := range map[string]bool{"ed25519": true, "ecdsa-p256": true, "rsa-3072": true, "ecdsa-p384": false, "rsa-2048": false} {
		want := "NOT SUPPORTED  "
		if supported {
			want = "supported      "
		}
		want += fingerprint(t, k) + "  " + publicKey(t, k).Type() + `  "` + k + ` test"`
		if !strings.Contains(r.out, want+"\n") {
			t.Errorf("no line %q in\n%s", want, r.out)
		}
	}
	if !strings.Contains(r.out, "NOT SUPPORTED  "+ssh.FingerprintSHA256(sk)+"  sk-ssh-ed25519@openssh.com") {
		t.Errorf("the sk- key is not marked:\n%s", r.out)
	}
	if strings.Contains(r.out, "\x1b") {
		t.Error("a key comment reached the terminal unescaped")
	}
}

func TestConfirmation(t *testing.T) {
	plan := oneTime("--expires-in", "1h")
	wild := period("--operations", "apply", "--components", "ntp", "--hosts", "*", "--expires-in", "1h")
	for name, c := range map[string]struct {
		args     []string
		terminal bool
		stdin    string
		code     int
	}{
		"yes":                                    {plan, true, "yes\n", exitOK},
		"yes, CRLF":                              {plan, true, "yes\r\n", exitOK},
		"no":                                     {plan, true, "no\n", exitCancelled},
		"Enter":                                  {plan, true, "\n", exitCancelled},
		"end of input":                           {plan, true, "", exitCancelled},
		"wildcard, environment name":             {wild, true, "prod\n", exitOK},
		"wildcard, yes is not enough":            {wild, true, "yes\n", exitCancelled},
		"wildcard, wrong environment":            {wild, true, "staging\n", exitCancelled},
		"not a terminal":                         {plan, false, "yes\n", exitInvalid},
		"not a terminal, wildcard":               {wild, false, "prod\n", exitInvalid},
		"not a terminal, --yes":                  {append(slices.Clone(plan), "--yes"), false, "", exitOK},
		"not a terminal, --yes, wildcard":        {append(slices.Clone(wild), "--yes"), false, "", exitOK},
		"a terminal and --yes asks nothing more": {append(slices.Clone(plan), "--yes"), true, "", exitOK},
	} {
		t.Run(name, func(t *testing.T) {
			ag := newTestAgent(t, "ed25519")
			r := env{agent: ag, terminal: c.terminal, stdin: c.stdin}.run(t, c.args...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\n%s", r.code, c.code, r.errOut)
			}
			if c.code == exitOK {
				oneLine(t, r)
			} else if r.out != "" || ag.signs.Load() != 0 {
				t.Errorf("stdout %q, %d signatures", r.out, ag.signs.Load())
			}
			if !strings.Contains(r.errOut, "About to sign:") {
				t.Error("the content was not shown")
			}
		})
	}
}

func TestOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "已核准 1.txt")
	args := oneTime("--expires-in", "1h", "--yes", "--output", path)
	ag := newTestAgent(t, "ed25519")
	r := env{agent: ag}.run(t, args...)
	if r.code != exitOK || r.out != "" {
		t.Fatalf("exit %d, stdout %q\n%s", r.code, r.out, r.errOut)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r.out = string(b)
	if _, err := approvalsig.VerifyApproval(oneLine(t, r)); err != nil {
		t.Fatal(err)
	}

	r = env{agent: ag}.run(t, args...)
	after, _ := os.ReadFile(path)
	if r.code != exitInvalid || string(after) != string(b) || ag.signs.Load() != 1 {
		t.Fatalf("an existing file: exit %d, %d signatures\n%s", r.code, ag.signs.Load(), r.errOut)
	}

	r = env{agent: ag}.run(t, oneTime("--expires-in", "1h", "--yes", "--output", filepath.Join(t.TempDir(), "missing", "x"))...)
	if r.code != exitInternal || r.out != "" {
		t.Fatalf("an unwritable file: exit %d, stdout %q", r.code, r.out)
	}
}

func TestInspect(t *testing.T) {
	e := env{agent: newTestAgent(t, "ecdsa-p256")}
	signed := e.run(t, period("--operations", "apply", "--components", "ntp", "--hosts", "*", "--expires-in", "1h", "--max-uses", "3", "--yes")...)
	approval := oneLine(t, signed)
	revocation := oneLine(t, e.run(t, "sign", "revocation", "--environment", "prod", "--approval-id", approvalID, "--yes"))

	t.Run("a valid approval", func(t *testing.T) {
		for how, r := range map[string]result{
			"argument": env{}.run(t, "inspect", approval),
			"stdin":    env{stdin: "\ufeff" + approval + "\r\n"}.run(t, "inspect"),
		} {
			if r.code != exitOK || !strings.HasPrefix(r.out, "VALID SIGNATURE\n") {
				t.Fatalf("%s: exit %d\n%s%s", how, r.code, r.out, r.errOut)
			}
			got, want := shownFields(r.out), shownFields(signed.errOut)
			for k := range want {
				if got[k] != want[k] {
					t.Errorf("%s: %s = %q, shown when signing %q", how, k, got[k], want[k])
				}
			}
			if len(got) != len(want)+1 || !strings.HasPrefix(got["time status"], "valid now") {
				t.Errorf("%s: fields %v", how, got)
			}
		}
	})
	t.Run("a valid revocation", func(t *testing.T) {
		r := env{}.run(t, "inspect", revocation)
		got := shownFields(r.out)
		if r.code != exitOK || got["kind"] != "revocation" || got["approval id"] != approvalID || !strings.HasPrefix(got["signing key"], fingerprint(t, "ecdsa-p256")) || len(got) != 5 || strings.Contains(r.out, "clock") {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
	})

	part := strings.Split(approval, ".")
	payload, err := base64.RawURLEncoding.DecodeString(part[1])
	if err != nil {
		t.Fatal(err)
	}
	reencode := func(old, new string) string {
		if !strings.Contains(string(payload), old) {
			t.Fatalf("no %q in the payload", old)
		}
		return part[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), old, new, 1))) + "." + part[2]
	}
	for name, c := range map[string]struct{ token, code string }{
		"a changed field":                     {reencode("environment=prod", "environment=test"), "signature_invalid"},
		"an approval offered as a revocation": {"pilot-revocation-v1." + part[1] + "." + part[2], "namespace_mismatch"},
		"a revocation offered as an approval": {strings.Replace(revocation, "revocation", "approval", 1), "namespace_mismatch"},
		"another purpose":                     {strings.Replace(approval, "approval", "poweroff", 1), "malformed"},
		"another format version":              {strings.Replace(approval, "-v1", "-v2", 1), "format_version_unsupported"},
		"cut short":                           {approval[:len(approval)-8], "malformed"},
		"broken over two lines":               {approval[:80] + "\n" + approval[80:], "malformed"},
		"not a signed string":                 {"hello", "malformed"},
		"too long":                            {approval + strings.Repeat("A", approvalsig.MaxTokenLen), "too_large"},
	} {
		t.Run(name, func(t *testing.T) {
			r := env{}.run(t, "inspect", c.token)
			if r.code != exitInvalid || !strings.HasPrefix(r.out, "NOT VALID") || !strings.Contains(r.errOut, c.code) {
				t.Fatalf("exit %d, want code %s\n%s%s", r.code, c.code, r.out, r.errOut)
			}
			if len(shownFields(r.out)) != 0 || strings.Contains(r.out, "status") {
				t.Errorf("fields of a refused string were shown:\n%s", r.out)
			}
			if strings.Contains(r.out+r.errOut, part[2]) {
				t.Error("the refused string was echoed")
			}
		})
	}
}

func TestInspectTimeStatus(t *testing.T) {
	e := env{agent: newTestAgent(t, "ed25519")}
	start, end := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC)
	scope := period("--operations", "apply", "--components", "ntp", "--hosts", "web-1", "--expires", end.Format(time.RFC3339), "--yes")
	bounded := oneLine(t, e.run(t, append(slices.Clone(scope), "--not-before", start.Format(time.RFC3339))...))
	open := oneLine(t, e.run(t, scope...))
	for name, c := range map[string]struct {
		token string
		now   time.Time
		want  string
	}{
		"not valid yet":             {bounded, start.Add(-90 * time.Minute), "NOT VALID YET, becomes valid in 1h30m0s"},
		"just before not-before":    {bounded, start.Add(-time.Nanosecond), "NOT VALID YET, becomes valid in less than 1s"},
		"exactly not-before":        {bounded, start, "valid now, expires in 4h0m0s"},
		"in the period":             {bounded, start.Add(time.Hour), "valid now, expires in 3h0m0s"},
		"just before expiry":        {bounded, end.Add(-time.Nanosecond), "valid now, expires in less than 1s"},
		"exactly expiry":            {bounded, end, "EXPIRED less than 1s ago"},
		"expired":                   {bounded, end.Add(50*time.Hour + time.Second), "EXPIRED 2d2h0m1s ago"},
		"no not-before, long ahead": {open, start.Add(-240 * time.Hour), "valid now, expires in 10d4h0m0s"},
		"no not-before, expired":    {open, end.Add(time.Minute), "EXPIRED 1m0s ago"},
	} {
		t.Run(name, func(t *testing.T) {
			r := env{now: c.now}.run(t, "inspect", c.token)
			if r.code != exitOK || r.errOut != "" || !strings.HasPrefix(r.out, "VALID SIGNATURE\n") {
				t.Fatalf("exit %d\n%s%s", r.code, r.out, r.errOut)
			}
			got := shownFields(r.out)
			if want := c.want + " (by this computer's clock; the deploy host judges by its own)"; got["time status"] != want {
				t.Errorf("time status = %q, want %q", got["time status"], want)
			}
			if len(got) != 13 || got["hosts"] != "web-1" || got["approval id"] == "" || got["signing key"] == "" {
				t.Errorf("not every field is shown:\n%s", r.out)
			}
			_, notChecked, _ := strings.Cut(r.out, "Not checked:")
			if notChecked != " whether this key is an approver's, use, revocation and policy.\n" {
				t.Errorf("not checked:%q", notChecked)
			}
		})
	}
}

// inspect shows an attachment digest. Nothing here can sign one, so the
// string is made with approvalsig directly.
func TestInspectShowsAttachments(t *testing.T) {
	signer, err := ssh.NewSignerFromSigner(testKeys()["ed25519"])
	if err != nil {
		t.Fatal(err)
	}
	at := approvalsig.AttachmentOf("ssh-deploy-key", []byte("x"))
	token, err := approvalsig.SignApproval(signer, approvalsig.Approval{Type: "one-time", Binding: "plan", Environment: "prod",
		PlanID: planID, PlanDigest: planDigest, Expires: testNow.Truncate(time.Second), Attachments: []approvalsig.Attachment{at}, Nonce: strings.Repeat("0", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if got := shownFields(env{}.run(t, "inspect", token).out)["attachments"]; got != "ssh-deploy-key sha256:"+at.SHA256 {
		t.Errorf("attachments = %q", got)
	}
}

// A signed string pasted where it does not belong is not repeated in the
// error message.
func TestErrorsDoNotEchoASignedString(t *testing.T) {
	e := env{agent: newTestAgent(t, "ed25519")}
	token := oneLine(t, e.run(t, oneTime("--expires-in", "1h", "--yes")...))
	secretPart := strings.Split(token, ".")[2]
	for name, args := range map[string][]string{
		"as a command":     {token},
		"as an argument":   {"sign", "one-time", token},
		"as a number":      {"sign", "period", "--max-uses", token},
		"as a duration":    {"sign", "one-time", "--expires-in", token},
		"as a time":        oneTime("--expires", token),
		"as a key":         oneTime("--expires-in", "1h", "--key", token),
		"as a plan id":     {"sign", "one-time", "--environment", "prod", "--plan-id", token + "!", "--plan-digest", "x", "--expires-in", "1h"},
		"as an approval":   {"sign", "revocation", "--environment", "prod", "--approval-id", token},
		"as a flag":        {"--" + token},
		"as an extra word": {"inspect", token, token},
	} {
		t.Run(name, func(t *testing.T) {
			r := e.run(t, args...)
			if r.code != exitInvalid || strings.Contains(r.out+r.errOut, secretPart) {
				t.Errorf("exit %d\n%s", r.code, r.errOut)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	r := env{}.run(t, "version")
	if r.code != exitOK || !strings.Contains(r.out, "signature format version: 1") || !strings.Contains(r.out, approvalsig.NamespaceRevocation) {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
}

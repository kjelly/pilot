package vmremote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// serve runs one raw request through Serve against m and decodes the one
// response line Serve must write.
func serve(t *testing.T, m Manager, raw string) Response {
	t.Helper()
	var out bytes.Buffer
	if err := Serve(context.Background(), strings.NewReader(raw), &out, m); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if n := strings.Count(out.String(), "\n"); n != 1 || !strings.HasSuffix(out.String(), "\n") {
		t.Fatalf("Serve wrote %d lines, want exactly one response line:\n%s", n, out.String())
	}
	var resp Response
	if err := decodeStrict(out.Bytes(), &resp); err != nil {
		t.Fatalf("response %q: %v", out.String(), err)
	}
	if resp.V != ProtocolVersion {
		t.Fatalf("response version %d", resp.V)
	}
	return resp
}

func request(t *testing.T, op, name string, args any) string {
	t.Helper()
	req := Request{V: ProtocolVersion, Op: op, Name: name}
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		req.Args = raw
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestServeRoundTripsEveryOp: each operation reaches the Manager with the
// request's arguments and answers with what the Manager returned.
func TestServeRoundTripsEveryOp(t *testing.T) {
	for _, tc := range []struct {
		op, name string
		args     any
		call     string
		check    func(t *testing.T, r Response)
	}{
		{op: OpUp, name: "tester-dns", args: UpArgs{BaseImage: "ubuntu-24.04", VCPUs: 2, MemoryMB: 2048, DiskGB: 20, Network: "default", Hosts: []string{"dns"}, SSHTimeout: time.Minute, KeepOnFailure: true, ExtraAuthorizedKeys: []string{"ssh-ed25519 AAAA ctl"}},
			call: `up tester-dns {"Name":"tester-dns","BaseImage":"ubuntu-24.04","SSHUser":"","VCPUs":2,"MemoryMB":2048,"DiskGB":20,"Network":"default","Hosts":["dns"],"SSHTimeout":60000000000,"BootTimeout":0,"KeepOnFailure":true,"ExtraAuthorizedKeys":["ssh-ed25519 AAAA ctl"],"RequireIdentity":true,"Services":null}`,
			check: func(t *testing.T, r Response) {
				if r.Target == nil || r.Target.Name != "tester-dns" || r.Target.IP != "192.168.122.101" ||
					r.Target.HostKey != guestHostKey || r.Target.DomainUUID != "0aea78d3-778e-4a60-b2d8-35e41947dfbd" {
					t.Fatalf("target = %+v", r.Target)
				}
			}},
		{op: OpGet, name: "tester-dns", call: "get tester-dns", check: func(t *testing.T, r Response) {
			if r.Target == nil || r.Target.Name != "tester-dns" {
				t.Fatalf("target = %+v", r.Target)
			}
		}},
		{op: OpList, call: "list", check: func(t *testing.T, r Response) {
			if len(r.Targets) != 2 || r.Targets[0].Name != "alice-a" || r.Targets[1].Name != "bob-b" {
				t.Fatalf("targets = %+v", r.Targets)
			}
		}},
		{op: OpDown, name: "tester-dns", call: "down tester-dns"},
		{op: OpExec, name: "tester-dns", args: ExecArgs{Argv: []string{"sh", "-c", "exit 7"}, Stdin: []byte("secret\n")}, call: `exec tester-dns ["sh" "-c" "exit 7"] stdin=true`,
			check: func(t *testing.T, r Response) {
				if r.Exec == nil || r.Exec.ExitCode != 7 || string(r.Exec.Stdout) != "out:sh -c exit 7" || string(r.Exec.Stderr) != "err-line" {
					t.Fatalf("exec = %+v", r.Exec)
				}
			}},
		{op: OpExec, name: "tester-dns", args: ExecArgs{Argv: []string{"true"}}, call: `exec tester-dns ["true"] stdin=false`},
		{op: OpSnapshot, name: "tester-dns", args: TagArgs{Tag: "s1"}, call: "snapshot tester-dns s1"},
		{op: OpRollback, name: "tester-dns", args: TagArgs{Tag: "s1"}, call: "rollback tester-dns s1", check: func(t *testing.T, r Response) {
			if r.Target == nil || r.Target.Name != "tester-dns" {
				t.Fatalf("rollback must answer with the target: %+v", r)
			}
		}},
		{op: OpReset, name: "tester-dns", call: "reset tester-dns", check: func(t *testing.T, r Response) {
			if r.Target == nil {
				t.Fatalf("reset must answer with the target: %+v", r)
			}
		}},
		{op: OpResizeDisk, name: "tester-dns", args: ResizeArgs{NewGB: 40}, call: "resize_disk tester-dns 40"},
	} {
		t.Run(tc.call, func(t *testing.T) {
			m := &fakeManager{}
			r := serve(t, m, request(t, tc.op, tc.name, tc.args))
			if !r.OK || r.Error != nil {
				t.Fatalf("response = %+v (error %+v)", r, r.Error)
			}
			if len(m.calls) == 0 || m.calls[0] != tc.call {
				t.Fatalf("manager calls = %q, want first %q", m.calls, tc.call)
			}
			if tc.check != nil {
				tc.check(t, r)
			}
		})
	}
}

// TestServeRefusesInvalidRequests: a request the worker does not
// understand is invalid_request and never reaches the Manager.
func TestServeRefusesInvalidRequests(t *testing.T) {
	big := `{"v":1,"op":"exec","name":"x","args":{"argv":["true"],"stdin_b64":"` + strings.Repeat("A", MaxRequestBytes) + `"}}`
	for name, raw := range map[string]string{
		"empty":                    "",
		"not JSON":                 "list please",
		"two requests":             `{"v":1,"op":"list"}{"v":1,"op":"list"}`,
		"unknown version":          `{"v":2,"op":"list"}`,
		"missing version":          `{"op":"list"}`,
		"unknown op":               `{"v":1,"op":"shell","name":"x","args":{"cmd":"id"}}`,
		"unknown request field":    `{"v":1,"op":"list","cmd":"id"}`,
		"unknown args field":       `{"v":1,"op":"up","name":"x","args":{"base_image":"u","vm_dir":"/etc"}}`,
		"host key policy on up":    `{"v":1,"op":"up","name":"x","args":{"base_image":"u","require_host_key":false}}`,
		"services on up":           `{"v":1,"op":"up","name":"x","args":{"base_image":"u","services":{}}}`,
		"args on an op without":    `{"v":1,"op":"down","name":"x","args":{"force":true}}`,
		"no name":                  `{"v":1,"op":"down"}`,
		"a name on list":           `{"v":1,"op":"list","name":"x"}`,
		"exec without argv":        `{"v":1,"op":"exec","name":"x","args":{"argv":[]}}`,
		"up without args":          `{"v":1,"op":"up","name":"x"}`,
		"args that are not object": `{"v":1,"op":"snapshot","name":"x","args":"s1"}`,
		"over the size limit":      big,
	} {
		t.Run(name, func(t *testing.T) {
			m := &fakeManager{}
			r := serve(t, m, raw)
			if r.OK || r.Error == nil || r.Error.Kind != KindInvalidRequest {
				t.Fatalf("response = %+v (error %+v), want invalid_request", r, r.Error)
			}
			if len(m.calls) != 0 {
				t.Fatalf("an invalid request reached the manager: %q", m.calls)
			}
		})
	}
}

// TestServeReportsManagerFailures: a missing target is not_found, anything
// else failed, with the Manager's message.
func TestServeReportsManagerFailures(t *testing.T) {
	for _, tc := range []struct {
		raw, kind, msg string
	}{
		{raw: `{"v":1,"op":"get","name":"missing"}`, kind: KindNotFound, msg: `lookup "missing"`},
		{raw: `{"v":1,"op":"rollback","name":"missing","args":{"tag":"s1"}}`, kind: KindNotFound, msg: "no such target"},
		{raw: `{"v":1,"op":"exec","name":"x","args":{"argv":["fail-call"],"stdin_b64":"c2VjcmV0"}}`, kind: KindFailed, msg: "ssh to the guest failed"},
		{raw: `{"v":1,"op":"exec","name":"uuid-changed","args":{"argv":["id"]}}`, kind: KindUUIDMismatch, msg: "not the one pilot created"},
	} {
		r := serve(t, &fakeManager{}, tc.raw)
		if r.OK || r.Error == nil || r.Error.Kind != tc.kind || !strings.Contains(r.Error.Message, tc.msg) {
			t.Errorf("%s: response = %+v (error %+v), want %s with %q", tc.raw, r, r.Error, tc.kind, tc.msg)
		}
		if strings.Contains(r.Error.Message, "secret") {
			t.Errorf("the exec stdin leaked into the error: %q", r.Error.Message)
		}
	}
}

// TestServeDoesNotReadAnUnknownDomainAsAbsent (W1, MG3): a Manager that could
// not ask libvirt (ErrDomainUnknown) answers kind failed, never not_found. The
// controller deletes its session on not_found (spec §5.2), so this is what keeps
// it from losing its only way into a guest that may still exist.
func TestServeDoesNotReadAnUnknownDomainAsAbsent(t *testing.T) {
	for _, raw := range []string{
		`{"v":1,"op":"down","name":"x-down-unknown"}`,
	} {
		r := serve(t, &fakeManager{}, raw)
		if r.OK || r.Error == nil || r.Error.Kind != KindFailed || !strings.Contains(r.Error.Message, "could not confirm") {
			t.Errorf("%s: response = %+v (error %+v), want %s", raw, r, r.Error, KindFailed)
		}
	}
	// The same error from any op is a failure, not a missing target.
	if resp := failure(fmt.Errorf("lookup: %w", vmtarget.ErrDomainUnknown)); resp.Error == nil || resp.Error.Kind != KindFailed {
		t.Fatalf("failure(ErrDomainUnknown) = %+v", resp.Error)
	}
}

// TestFailWritesOneResponse: a worker that cannot build its Manager still
// answers with one failed response.
func TestFailWritesOneResponse(t *testing.T) {
	var out bytes.Buffer
	if err := Fail(&out, errFake("state dir is read-only")); err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := decodeStrict(out.Bytes(), &r); err != nil || r.OK || r.Error.Kind != KindFailed || r.Error.Message != "state dir is read-only" || r.V != ProtocolVersion {
		t.Fatalf("Fail wrote %q (%v)", out.String(), err)
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }

// TestServeAnswersRunningTargetsWithAHostKey: a running target recorded
// without a host key gets it read from the guest; one whose key cannot be
// read is a failure, never a target without a key; a stopped target has
// no key to read.
func TestServeAnswersRunningTargetsWithAHostKey(t *testing.T) {
	r := serve(t, &fakeManager{}, `{"v":1,"op":"get","name":"nokey"}`)
	if !r.OK || r.Target.HostKey != guestHostKey {
		t.Fatalf("filled host key: %+v %+v", r, r.Error)
	}
	m := &fakeManager{}
	r = serve(t, m, `{"v":1,"op":"get","name":"nokey-unreadable"}`)
	if r.OK || r.Error.Kind != KindFailed || !strings.Contains(r.Error.Message, "read the guest host key of nokey-unreadable") || !strings.Contains(r.Error.Message, "No such file") {
		t.Fatalf("unreadable host key: %+v %+v", r, r.Error)
	}
	m = &fakeManager{}
	r = serve(t, m, `{"v":1,"op":"get","name":"stopped"}`)
	if !r.OK || r.Target.HostKey != "" || len(m.calls) != 1 {
		t.Fatalf("stopped target: %+v, calls %q", r, m.calls)
	}
	m = &fakeManager{}
	r = serve(t, m, `{"v":1,"op":"get","name":"booting"}`)
	if !r.OK || r.Target.HostKey != "" || len(m.calls) != 1 {
		t.Fatalf("a running target without an IP: %+v %+v, calls %q", r, r.Error, m.calls)
	}
	m = &fakeManager{}
	r = serve(t, m, `{"v":1,"op":"get","name":"tester-dns"}`)
	if !r.OK || len(m.calls) != 1 {
		t.Fatalf("a recorded host key is not read again: calls %q", m.calls)
	}
}

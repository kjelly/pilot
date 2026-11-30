package vmtarget

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// These tests pin the class "libvirt could not answer is not libvirt saying the
// domain is gone" (merge gate P2 MG3, spec §5.6): a domain lookup has three
// outcomes and only a positive confirmation of absence lets anything be removed.

// replayClause is a virsh shim clause for command cmd that replays the
// captured <label>.{stdout,stderr,rc}. With blankStderr the stderr is dropped:
// what the lookup decides must not depend on its text.
func replayClause(t *testing.T, cmd, label string, blankStderr bool) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("testdata", "virsh-capture"))
	if err != nil {
		t.Fatal(err)
	}
	stderr := fmt.Sprintf(`cat %q >&2; `, filepath.Join(abs, label+".stderr"))
	if blankStderr {
		stderr = ""
	}
	return fmt.Sprintf("  %s) cat %q; %sexit $(cat %q) ;;\n", cmd, filepath.Join(abs, label+".stdout"), stderr, filepath.Join(abs, label+".rc"))
}

const (
	capturedAbsentName = "scratch-vm-absent" // the name in domuuid-absent.stderr, not in list-all-name.stdout
	capturedListedName = "scratch-vm-a"      // a name in list-all-name.stdout
	capturedUUID       = "11111111-2222-4333-8444-555555555555"
)

// lookupCase is one answer virsh can give to the two calls of a lookup.
type lookupCase struct {
	name string
	// domuuid and list are the shim clauses; a case may need the stderr switch.
	clauses func(t *testing.T, blank bool) string
	domain  string
	// want
	uuid    string
	absent  bool
	unknown bool
	// stderrIn are strings the unknown error must carry (checked only with stderr).
	stderrIn []string
}

func lookupCases() []lookupCase {
	connectFailure := func(label string) func(*testing.T, bool) string {
		return func(t *testing.T, blank bool) string {
			// Any command fails the same way when the connection cannot be made.
			return replayClause(t, "domuuid", label, blank) + replayClause(t, "list", label, blank)
		}
	}
	return []lookupCase{
		{name: "present", domain: capturedListedName, uuid: capturedUUID,
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-present", blank) + replayClause(t, "list", "list-all-name", blank)
			}},
		{name: "absent: domuuid fails, the list has no such name", domain: capturedAbsentName, absent: true,
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-absent", blank) + replayClause(t, "list", "list-all-name", blank)
			}},
		{name: "listed but the UUID cannot be read", domain: capturedListedName, unknown: true,
			stderrIn: []string{"failed to get domain"},
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-absent", blank) + replayClause(t, "list", "list-all-name", blank)
			}},
		{name: "daemon socket missing", domain: capturedAbsentName, unknown: true,
			stderrIn: []string{"failed to connect to the hypervisor", "No such file or directory"},
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-nosocket", blank) + replayClause(t, "list", "list-all-name-nosocket", blank)
			}},
		{name: "permission denied", domain: capturedAbsentName, unknown: true,
			stderrIn: []string{"Permission denied"},
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-denied", blank) + replayClause(t, "list", "list-all-name-denied", blank)
			}},
		{name: "connection refused", domain: capturedAbsentName, unknown: true,
			stderrIn: []string{"Connection refused"}, clauses: connectFailure("domuuid-stalesocket")},
		{name: "no connection driver", domain: capturedAbsentName, unknown: true,
			stderrIn: []string{"no connection driver available"}, clauses: connectFailure("domuuid-baduri")},
		{name: "rc 0 with output that is not a UUID, and the list fails", domain: capturedAbsentName, unknown: true,
			clauses: func(t *testing.T, blank bool) string {
				return "  domuuid) echo 'not a uuid'; exit 0 ;;\n" + replayClause(t, "list", "list-all-name-nosocket", blank)
			}},
		{name: "rc 0 with output that is not a UUID, and the list lacks the name", domain: capturedAbsentName, absent: true,
			clauses: func(t *testing.T, blank bool) string {
				return "  domuuid) echo 'not a uuid'; exit 0 ;;\n" + replayClause(t, "list", "list-all-name", blank)
			}},
		{name: "virsh killed (exit -1, no error)", domain: capturedAbsentName, unknown: true,
			clauses: func(*testing.T, bool) string { return "  domuuid|list) kill -9 $$ ;;\n" }},
		{name: "a list that is killed after domuuid failed", domain: capturedAbsentName, unknown: true,
			clauses: func(t *testing.T, blank bool) string {
				return replayClause(t, "domuuid", "domuuid-absent", blank) + "  list) kill -9 $$ ;;\n"
			}},
	}
}

// TestLookupDomain (U1): the three outcomes of lookupDomain, from the real
// virsh outputs, with and without stderr. A bad answer is ErrDomainUnknown and
// never ErrNotFound; only a successful list without the name is an absence.
func TestLookupDomain(t *testing.T) {
	for _, c := range lookupCases() {
		for _, blank := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/blank-stderr=%v", c.name, blank), func(t *testing.T) {
				m, _ := newTestManager(t, c.clauses(t, blank))
				l, err := m.lookupDomain(context.Background(), c.domain)
				switch {
				case c.unknown:
					if !errors.Is(err, ErrDomainUnknown) || errors.Is(err, ErrNotFound) {
						t.Fatalf("lookup = %+v, %v; want ErrDomainUnknown only", l, err)
					}
					if l != (domainLookup{}) {
						t.Fatalf("an unknown lookup returned %+v", l)
					}
					if !blank {
						for _, want := range c.stderrIn {
							if !strings.Contains(err.Error(), want) {
								t.Errorf("error %q does not carry virsh's %q", err, want)
							}
						}
					}
				case c.absent:
					if err != nil || !l.Absent || l.UUID != "" {
						t.Fatalf("lookup = %+v, %v; want a confirmed absence", l, err)
					}
				default:
					if err != nil || l.Absent || l.UUID != c.uuid {
						t.Fatalf("lookup = %+v, %v; want UUID %s", l, err, c.uuid)
					}
				}
			})
		}
	}
}

// TestLookupDomainWithoutAVirshBinary: virsh that cannot be started at all is
// unknown too.
func TestLookupDomainWithoutAVirshBinary(t *testing.T) {
	m, _ := newTestManager(t, happyVirsh)
	t.Setenv("PILOT_VIRSH_BIN", filepath.Join(t.TempDir(), "no-such-virsh"))
	if l, err := m.lookupDomain(context.Background(), "x"); !errors.Is(err, ErrDomainUnknown) || errors.Is(err, ErrNotFound) {
		t.Fatalf("lookup = %+v, %v; want ErrDomainUnknown", l, err)
	}
}

// upRecorded brings up a target named name the way a remote worker does (it
// must read the UUID and the host key), with a virsh that keeps domains, and
// returns the manager, the virsh call log and the ssh call log, both emptied.
func upRecorded(t *testing.T, name string) (m *Manager, log, sshLog string) {
	t.Helper()
	m, base, log := identityManager(t)
	sshLog = filepath.Join(t.TempDir(), "ssh.log")
	writeShim(t, t.TempDir(), "ssh", "PILOT_SSH_BIN", `echo "$@" >> `+sshLog+`
case "$*" in *ssh_host_ed25519_key.pub*) printf '%s' '`+guestHostKeyFile+`' ;; esac
exit 0`)
	tg, err := m.Up(context.Background(), Options{Name: name, BaseImage: base, RequireIdentity: true})
	if err != nil {
		t.Fatal(err)
	}
	if tg.DomainUUID == "" {
		t.Fatal("no UUID was recorded")
	}
	// Forget Up's own calls: what follows is judged on its own.
	for _, p := range []string{log, sshLog} {
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return m, log, sshLog
}

func storedTargets(t *testing.T, m *Manager) []Target {
	t.Helper()
	got, err := m.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// virshCommands is the first word of every logged virsh call.
func virshCommands(t *testing.T, log string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(virshLog(t, log)), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

// assertTargetUntouched fails unless the record, the target dir with its key and
// the libvirt domain are as they were.
func assertTargetUntouched(t *testing.T, m *Manager, before []Target, name string) {
	t.Helper()
	if after := storedTargets(t, m); !reflect.DeepEqual(before, after) {
		t.Errorf("the state record changed:\nbefore %+v\nafter  %+v", before, after)
	}
	// The qemu-img shim creates no overlay; the dir and the worker key stand for it.
	if _, err := os.Stat(filepath.Join(m.vmDir, name, "id_ed25519")); err != nil {
		t.Errorf("the target's key is gone: %v", err)
	}
	if _, ok := definedDomains(t)[name]; !ok {
		t.Errorf("the libvirt domain %s was removed", name)
	}
}

// TestOperationsRefuseWhenLibvirtCannotBeAsked (U2): with a recorded UUID and
// libvirt unreachable, every operation refuses with ErrDomainUnknown (not
// "not found", not a UUID mismatch) before it touches anything: only domuuid,
// list and domstate run, no ssh, and the record, the dir and the domain stay.
func TestOperationsRefuseWhenLibvirtCannotBeAsked(t *testing.T) {
	ctx := context.Background()
	m, log, sshLog := upRecorded(t, "ou1")
	setOutage(t, true)
	before := storedTargets(t, m)
	for name, err := range map[string]error{
		"exec":        func() error { _, err := m.Exec(ctx, "ou1", []string{"true"}); return err }(),
		"snapshot":    m.Snapshot(ctx, "ou1", "s1"),
		"rollback":    m.Rollback(ctx, "ou1", "s1"),
		"reset":       m.Reset(ctx, "ou1"),
		"resize-disk": m.ResizeDisk(ctx, "ou1", 80),
		"down":        m.Down(ctx, "ou1"),
	} {
		if !errors.Is(err, ErrDomainUnknown) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrUUIDMismatch) {
			t.Errorf("%s: %v, want ErrDomainUnknown only", name, err)
		}
	}
	for _, c := range virshCommands(t, log) {
		if c != "domuuid" && c != "list" && c != "domstate" {
			t.Errorf("a refused operation ran virsh %s", c)
		}
	}
	if data, _ := os.ReadFile(sshLog); len(data) != 0 {
		t.Errorf("a refused operation reached the guest:\n%s", data)
	}
	setOutage(t, false)
	assertTargetUntouched(t, m, before, "ou1")
}

// TestDownRefusesWithoutConfirmedAbsence (U3): Down removes the record, the
// target dir and the DHCP reservation only after libvirt confirmed the domain is
// gone. (a) libvirt cannot answer, with and without a recorded UUID; (b)
// destroy/undefine fail and the domain is still listed; (c) undefine exits 0 but
// the domain is still listed (a running domain turns transient). Each keeps
// everything and the next Down, once libvirt behaves, succeeds.
func TestDownRefusesWithoutConfirmedAbsence(t *testing.T) {
	ctx := context.Background()
	cleanupCalls := func(t *testing.T, log string) {
		t.Helper()
		for _, c := range virshCommands(t, log) {
			if c == "net-dumpxml" || c == "net-update" {
				t.Errorf("a refused Down touched the DHCP reservation (virsh %s)", c)
			}
		}
	}
	for _, withUUID := range []bool{true, false} {
		t.Run(fmt.Sprintf("libvirt cannot answer, recorded UUID %v", withUUID), func(t *testing.T) {
			m, log, _ := upRecorded(t, "d1")
			if !withUUID {
				if err := m.store.Mutate(func(ts []Target) ([]Target, error) {
					for i := range ts {
						ts[i].DomainUUID = ""
					}
					return ts, nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			before := storedTargets(t, m)
			setOutage(t, true)
			err := m.Down(ctx, "d1")
			if !errors.Is(err, ErrDomainUnknown) || errors.Is(err, ErrNotFound) {
				t.Fatalf("Down = %v, want ErrDomainUnknown", err)
			}
			for _, c := range virshCommands(t, log) {
				if c == "destroy" || c == "undefine" {
					t.Errorf("Down ran virsh %s while libvirt could not be asked", c)
				}
			}
			cleanupCalls(t, log)
			setOutage(t, false)
			assertTargetUntouched(t, m, before, "d1")
			if err := m.Down(ctx, "d1"); err != nil {
				t.Fatalf("Down once libvirt answers: %v", err)
			}
			if len(storedTargets(t, m)) != 0 || len(definedDomains(t)) != 0 {
				t.Fatalf("not removed: %v %v", storedTargets(t, m), definedDomains(t))
			}
		})
	}
	for _, tc := range []struct{ name, flag, want string }{
		{"destroy and undefine fail", "undefine-fails", "Failed to undefine domain"},
		{"undefine exits 0 and the domain stays listed", "undefine-noop", "still exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, log, _ := upRecorded(t, "d2")
			before := storedTargets(t, m)
			shimFlag(t, tc.flag, true, "")
			err := m.Down(ctx, "d2")
			if err == nil || !strings.Contains(err.Error(), "still exists") || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrDomainUnknown) {
				t.Fatalf("Down = %v; want a failure naming the surviving domain and %q", err, tc.want)
			}
			cleanupCalls(t, log)
			assertTargetUntouched(t, m, before, "d2")
			// The domain is touched by UUID, never by name.
			for _, line := range strings.Split(virshLog(t, log), "\n") {
				if strings.HasPrefix(line, "destroy ") || strings.HasPrefix(line, "undefine ") {
					if f := strings.Fields(line); len(f) < 2 || f[1] != before[0].DomainUUID {
						t.Errorf("%q does not act on the recorded UUID %s", line, before[0].DomainUUID)
					}
				}
			}
			shimFlag(t, tc.flag, false, "")
			if err := m.Down(ctx, "d2"); err != nil {
				t.Fatalf("Down once undefine works: %v", err)
			}
			if len(storedTargets(t, m)) != 0 || len(definedDomains(t)) != 0 {
				t.Fatalf("not removed: %v %v", storedTargets(t, m), definedDomains(t))
			}
		})
	}
	t.Run("libvirt stops answering right after undefine", func(t *testing.T) {
		m, log, _ := upRecorded(t, "d3")
		before := storedTargets(t, m)
		// The undefine goes through and the daemon is gone for the re-check.
		path := virshPath(t)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		patched := strings.Replace(string(body), "  undefine)\n", "  undefine)\n    echo 'error: connection reset' > \"$0.outage\"\n", 1)
		if patched == string(body) {
			t.Fatal("the shim has no undefine clause to patch")
		}
		if err := os.WriteFile(path, []byte(patched), 0o755); err != nil {
			t.Fatal(err)
		}
		err = m.Down(ctx, "d3")
		if !errors.Is(err, ErrDomainUnknown) || !strings.Contains(err.Error(), "could not confirm") || !strings.Contains(err.Error(), "nothing else was removed") {
			t.Fatalf("Down = %v, want an unconfirmed teardown", err)
		}
		cleanupCalls(t, log)
		setOutage(t, false)
		if after := storedTargets(t, m); len(after) != 1 || after[0].Name != before[0].Name {
			t.Fatalf("the record was dropped: %+v", after)
		}
	})
}

// TestDownOfAConfirmedAbsentDomainIsIdempotent (U4): a domain libvirt confirms
// is gone (removed behind pilot's back) is not an error: no destroy, no
// undefine, the dir and the record go, and a second Down is nil as well.
func TestDownOfAConfirmedAbsentDomainIsIdempotent(t *testing.T) {
	ctx := context.Background()
	m, log, _ := upRecorded(t, "ab1")
	removeDomain(t, "ab1")
	if err := m.Down(ctx, "ab1"); err != nil {
		t.Fatalf("Down of an absent domain: %v", err)
	}
	for _, c := range virshCommands(t, log) {
		if c == "destroy" || c == "undefine" {
			t.Errorf("Down ran virsh %s for a domain that is not there", c)
		}
	}
	if len(storedTargets(t, m)) != 0 {
		t.Fatalf("record kept: %+v", storedTargets(t, m))
	}
	if _, err := os.Stat(filepath.Join(m.vmDir, "ab1")); !os.IsNotExist(err) {
		t.Fatalf("the target dir survived: %v", err)
	}
	if err := m.Down(ctx, "ab1"); err != nil {
		t.Fatalf("second Down: %v", err)
	}
}

// stuckAfterStart is happyVirsh, except that `start` takes libvirt away (the
// outage lasts until the test lifts it): Up fails waiting for an IP and cannot
// confirm its own teardown.
func stuckAfterStart(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("testdata", "virsh-capture", "domuuid-nosocket.stderr"))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("  start) cp %q \"$0.outage\"; exit 0 ;;\n", abs) + happyVirsh
}

// TestFailedUpKeepsTheRecordWhenTeardownIsUnconfirmed (U5): Up's failure path
// drops the record only after libvirt confirmed the domain is gone. When it
// cannot be asked, the record and dir stay, `get` still returns the target (a
// remote worker answers it, not not_found) and the error says so; the variant
// with a libvirt that answers drops everything, as before.
func TestFailedUpKeepsTheRecordWhenTeardownIsUnconfirmed(t *testing.T) {
	ctx := context.Background()
	t.Run("unconfirmed teardown keeps the target", func(t *testing.T) {
		m, base := newTestManager(t, stuckAfterStart(t))
		tg, err := m.Up(ctx, Options{Name: "f1", BaseImage: base})
		if err == nil || tg != nil {
			t.Fatalf("Up = %+v, %v; want a failure", tg, err)
		}
		for _, want := range []string{"kept in state", "`vm-target down`"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not say %q", err, want)
			}
		}
		if !errors.Is(err, ErrDomainUnknown) || errors.Is(err, ErrNotFound) {
			t.Errorf("error %v: want ErrDomainUnknown (and not ErrNotFound) in the chain", err)
		}
		got, gerr := m.Get(ctx, "f1")
		if gerr != nil || got == nil {
			t.Fatalf("Get after the failed Up = %v, %v; want the kept target", got, gerr)
		}
		if _, serr := os.Stat(filepath.Join(m.vmDir, "f1")); serr != nil {
			t.Fatalf("the target dir was removed: %v", serr)
		}
		// libvirt comes back: down finishes the job.
		setOutage(t, false)
		if err := m.Down(ctx, "f1"); err != nil {
			t.Fatalf("Down once libvirt answers: %v", err)
		}
		if len(storedTargets(t, m)) != 0 || len(definedDomains(t)) != 0 {
			t.Fatalf("not removed: %v %v", storedTargets(t, m), definedDomains(t))
		}
	})
	t.Run("confirmed teardown drops the record", func(t *testing.T) {
		// stuckVirsh: the VM boots but never gets an IP.
		body := statefulDomains + stuckVirsh
		m, base := newTestManager(t, body)
		if _, err := m.Up(ctx, Options{Name: "f2", BaseImage: base}); err == nil || strings.Contains(err.Error(), "kept in state") {
			t.Fatalf("Up error = %v; want the boot failure alone", err)
		}
		if len(storedTargets(t, m)) != 0 || len(definedDomains(t)) != 0 {
			t.Fatalf("a confirmed teardown left %v %v", storedTargets(t, m), definedDomains(t))
		}
		if _, err := os.Stat(filepath.Join(m.vmDir, "f2")); !os.IsNotExist(err) {
			t.Fatalf("the target dir survived: %v", err)
		}
	})
}

// TestUpRefusesWhenItCannotTellWhetherTheNameIsTaken (U6): a lookup that fails
// is not "no such domain": Up refuses before it reserves, defines or tears
// anything down.
func TestUpRefusesWhenItCannotTellWhetherTheNameIsTaken(t *testing.T) {
	m, base, log := identityManager(t)
	setOutage(t, true)
	tg, err := m.Up(context.Background(), Options{Name: "n1", BaseImage: base})
	if err == nil || tg != nil || !errors.Is(err, ErrDomainUnknown) || !strings.Contains(err.Error(), `cannot tell whether a domain named "n1" exists`) {
		t.Fatalf("Up = %+v, %v; want a refusal that names the name", tg, err)
	}
	for _, c := range virshCommands(t, log) {
		if c != "domuuid" && c != "list" {
			t.Errorf("Up ran virsh %s after a lookup it could not answer", c)
		}
	}
	if len(storedTargets(t, m)) != 0 {
		t.Fatalf("Up reserved a record: %+v", storedTargets(t, m))
	}
	if _, serr := os.Stat(filepath.Join(m.vmDir, "n1")); !os.IsNotExist(serr) {
		t.Fatalf("Up created the target dir: %v", serr)
	}
}

// TestRunIODropsVirshDefaultConnectURI (U8): virsh reads
// VIRSH_DEFAULT_CONNECT_URI before LIBVIRT_DEFAULT_URI (real capture), so the
// environment vm-target gives it has the first one removed and the second
// pointing at the system connection.
func TestRunIODropsVirshDefaultConnectURI(t *testing.T) {
	m, _ := newTestManager(t, `  *) env | grep -E '^(VIRSH|LIBVIRT)_DEFAULT' | sort ;;`)
	t.Setenv("VIRSH_DEFAULT_CONNECT_URI", "test:///default")
	t.Setenv("LIBVIRT_DEFAULT_URI", "test:///default")
	res, err := m.virsh(context.Background(), "list")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("virsh = %+v, %v", res, err)
	}
	if got, want := res.Stdout, "LIBVIRT_DEFAULT_URI=qemu:///system\n"; got != want {
		t.Fatalf("the shim saw %q, want %q", got, want)
	}
}

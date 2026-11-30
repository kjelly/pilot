package vmtarget

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hostKeyManager is a test manager whose guest ssh fails the host key read
// (the file is missing, as on a guest whose sshd never generated keys) and
// answers everything else, so Up reaches the host key read with a running
// guest. readable makes the same ssh print the key.
func hostKeyManager(t *testing.T, readable bool) (*Manager, string, string) {
	t.Helper()
	m, base := newTestManager(t, happyVirsh)
	body := `case "$*" in *ssh_host_ed25519_key.pub*) echo 'cat: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory' >&2; exit 1 ;; esac
exit 0`
	if readable {
		body = `case "$*" in *ssh_host_ed25519_key.pub*) printf '%s' '` + guestHostKeyFile + `' ;; esac
exit 0`
	}
	writeShim(t, t.TempDir(), "ssh", "PILOT_SSH_BIN", body)
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("PILOT_VIRSH_LOG", log)
	return m, base, log
}

func virshLog(t *testing.T, log string) string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

// TestUp_RequireIdentity (MR-1, INV-R): a remote worker's Up requires the
// guest's host key, because the controller can reach the target only through a
// key pinned from the worker's answer. An unreadable key is an ordinary
// failed Up: the domain is destroyed and undefined, the state record and the
// target dir are gone (or all kept under KeepOnFailure), and the error says
// why. A local Up (RequireIdentity false) is unchanged: it warns only.
func TestUp_RequireIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("unreadable fails and tears down", func(t *testing.T) {
		m, base, log := hostKeyManager(t, false)
		tg, err := m.Up(ctx, Options{Name: "hk1", BaseImage: base, RequireIdentity: true})
		if err == nil || tg != nil {
			t.Fatalf("Up = %+v, %v; want a failure", tg, err)
		}
		for _, want := range []string{"host key", "hk1", "No such file or directory"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
		got := virshLog(t, log)
		for _, want := range []string{"destroy ", "undefine "} {
			if !strings.Contains(got, want) {
				t.Errorf("virsh log has no %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "destroy hk1") || strings.Contains(got, "undefine hk1") {
			t.Errorf("teardown acted on the name, not the UUID:\n%s", got)
		}
		if left := definedDomains(t); len(left) != 0 {
			t.Errorf("the domain survived the failed Up: %v", left)
		}
		if all, lerr := m.List(ctx); lerr != nil || len(all) != 0 {
			t.Fatalf("state after the failed Up = %v, %v", all, lerr)
		}
		if _, serr := os.Stat(filepath.Join(m.vmDir, "hk1")); !os.IsNotExist(serr) {
			t.Fatalf("the target dir survived the failed Up: %v", serr)
		}
	})

	t.Run("unreadable with KeepOnFailure keeps the target", func(t *testing.T) {
		m, base, log := hostKeyManager(t, false)
		if _, err := m.Up(ctx, Options{Name: "hk2", BaseImage: base, RequireIdentity: true, KeepOnFailure: true}); err == nil {
			t.Fatal("Up succeeded without a host key")
		}
		if got := virshLog(t, log); strings.Contains(got, "destroy") || strings.Contains(got, "undefine") {
			t.Fatalf("a kept target was torn down:\n%s", got)
		}
		if _, err := m.Get(ctx, "hk2"); err != nil {
			t.Fatalf("the kept target's state record: %v", err)
		}
		if _, serr := os.Stat(filepath.Join(m.vmDir, "hk2")); serr != nil {
			t.Fatalf("the kept target's dir: %v", serr)
		}
		// down still removes it.
		if err := m.Down(ctx, "hk2"); err != nil {
			t.Fatalf("down of the kept target: %v", err)
		}
		if all, _ := m.List(ctx); len(all) != 0 {
			t.Fatalf("state after down = %v", all)
		}
	})

	t.Run("an unreadable domain UUID fails a remote Up through the normal failure path", func(t *testing.T) {
		// The first domuuid of a defined domain (the one Up's identity read
		// makes) fails; later ones answer, so the teardown can be confirmed.
		m, base := newTestManager(t, `  domuuid)
    if [ ! -f "$0.d/$2" ]; then echo "error: failed to get domain '$2'" >&2; exit 1; fi
    c=$(cat "$0.count" 2>/dev/null || echo 0); echo $((c+1)) > "$0.count"
    if [ "$c" -eq 0 ]; then echo "error: internal error: unable to reconnect to the daemon" >&2; exit 1; fi
    printf '%s\n\n' "$(cat "$0.d/$2")"; exit 0 ;;
`+happyVirsh)
		writeShim(t, t.TempDir(), "ssh", "PILOT_SSH_BIN", `case "$*" in *ssh_host_ed25519_key.pub*) printf '%s' '`+guestHostKeyFile+`' ;; esac
exit 0`)
		log := filepath.Join(t.TempDir(), "virsh.log")
		t.Setenv("PILOT_VIRSH_LOG", log)
		tg, err := m.Up(ctx, Options{Name: "hk5", BaseImage: base, RequireIdentity: true})
		if err == nil || tg != nil {
			t.Fatalf("Up = %+v, %v; want a failure", tg, err)
		}
		for _, want := range []string{"domain UUID", "hk5", "listed but its UUID could not be read", "unable to reconnect"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
		// The host key was readable: only the UUID is why Up failed, and the
		// teardown that follows is confirmed, so nothing is left behind.
		if all, lerr := m.List(ctx); lerr != nil || len(all) != 0 {
			t.Fatalf("state after the failed Up = %v, %v", all, lerr)
		}
		if left := definedDomains(t); len(left) != 0 {
			t.Fatalf("the domain survived the failed Up: %v", left)
		}
	})

	t.Run("a local Up without the requirement still succeeds", func(t *testing.T) {
		m, base, log := hostKeyManager(t, false)
		tg, err := m.Up(ctx, Options{Name: "hk3", BaseImage: base})
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		if tg.HostKey != "" || tg.Status != StatusRunning {
			t.Fatalf("target = %+v", tg)
		}
		if got := virshLog(t, log); strings.Contains(got, "destroy") {
			t.Fatalf("a successful Up was torn down:\n%s", got)
		}
	})

	t.Run("readable is recorded", func(t *testing.T) {
		m, base, _ := hostKeyManager(t, true)
		tg, err := m.Up(ctx, Options{Name: "hk4", BaseImage: base, RequireIdentity: true})
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		got, gerr := m.Get(ctx, "hk4")
		if gerr != nil || tg.HostKey != guestHostKey || got.HostKey != guestHostKey {
			t.Fatalf("host key returned %q, in state %q (%v), want %q", tg.HostKey, got.HostKey, gerr, guestHostKey)
		}
	})
}

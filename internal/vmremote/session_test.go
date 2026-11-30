package vmremote

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/vmtarget"
)

func TestNewSessionRefusesPathsAnInventoryCannotCarry(t *testing.T) {
	s, err := NewSession("/home/dev/.local/share/pilot", "lab", "dev-dns")
	if err != nil || s.Dir != "/home/dev/.local/share/pilot/vm-target-remote/lab/dev-dns" {
		t.Fatalf("session = %+v, %v", s, err)
	}
	for _, dir := range []string{"/home/a b/pilot", "/srv/pilot,x", "/srv/pi:lot", "/srv/$HOME"} {
		if _, err := NewSession(dir, "lab", "dev-dns"); err == nil || !strings.Contains(err.Error(), "--data-dir") {
			t.Errorf("%q: %v", dir, err)
		}
	}
}

// TestSessionKey: the controller key is created once with private
// permissions, and its public half is a key the guest accepts.
func TestSessionKey(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	s, err := NewSession(t.TempDir(), "lab", "dev-dns")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.EnsureKey(context.Background(), "pilot-remote-lab")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " pilot-remote-lab") {
		t.Fatalf("public key = %q", pub)
	}
	if _, err := vmtarget.ValidateAuthorizedKeys([]string{pub}); err != nil {
		t.Fatalf("the guest would refuse the controller key: %v", err)
	}
	for path, want := range map[string]os.FileMode{s.Dir: 0o700, s.KeyPath(): 0o600} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode %v (%v), want %v", path, fi.Mode().Perm(), err, want)
		}
	}
	again, err := s.EnsureKey(context.Background(), "pilot-remote-lab")
	if err != nil || again != pub {
		t.Fatalf("a second EnsureKey made another key: %q, %v", again, err)
	}
}

// TestPinHostKey: known_hosts holds exactly the guest key under the alias,
// privately, and real OpenSSH finds it there by the alias.
func TestPinHostKey(t *testing.T) {
	s, err := NewSession(t.TempDir(), "lab", "dev-dns")
	if err != nil {
		t.Fatal(err)
	}
	alias := HostKeyAlias("lab", "tester-dev-dns")
	if alias != "pilot-lab-tester-dev-dns" {
		t.Fatalf("alias = %q", alias)
	}
	if err := s.PinHostKey(alias, guestHostKeyFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.KnownHostsPath())
	if err != nil || string(data) != alias+" "+guestHostKey+"\n" {
		t.Fatalf("known_hosts = %q, %v", data, err)
	}
	if fi, _ := os.Stat(s.KnownHostsPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("known_hosts mode %v", fi.Mode().Perm())
	}
	if keygen, err := exec.LookPath("ssh-keygen"); err == nil {
		out, err := exec.Command(keygen, "-F", alias, "-f", s.KnownHostsPath()).CombinedOutput()
		if err != nil || !strings.Contains(string(out), guestHostKey) {
			t.Fatalf("ssh-keygen -F %s: %v\n%s", alias, err, out)
		}
	}
	for name, key := range map[string]string{"empty": "", "an error message": "cat: no such file\n", "two keys": guestHostKeyFile + guestHostKeyFile} {
		if err := s.PinHostKey(alias, key); err == nil {
			t.Errorf("%s: pinned", name)
		}
	}
	if err := s.PinHostKey("a,b", guestHostKeyFile); err == nil {
		t.Error("pinned under an alias list")
	}
	if data, _ := os.ReadFile(s.KnownHostsPath()); string(data) != alias+" "+guestHostKey+"\n" {
		t.Fatalf("a refused pin changed known_hosts: %q", data)
	}
	entries, _ := os.ReadDir(s.Dir)
	if len(entries) != 1 {
		t.Fatalf("session dir holds %v, want known_hosts only", entries)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(s.KnownHostsPath())); !os.IsNotExist(err) {
		t.Fatalf("Remove left the session: %v", err)
	}
}

// TestNewSessionRefusesANameThatIsNotADirectoryName: the logical name is the
// last element of a path that Remove deletes recursively, so a name with a
// path in it is refused and the refusal touches nothing.
func TestNewSessionRefusesANameThatIsNotADirectoryName(t *testing.T) {
	data := t.TempDir()
	victim := filepath.Join(data, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"..", ".", "../../x", "../victim", "a/b", "/abs", "", "a b", "a\nb", strings.Repeat("a", 129)} {
		s, err := NewSession(data, "lab", name)
		if err == nil || s != nil || !strings.Contains(err.Error(), "invalid target name") {
			t.Errorf("%q: session %v, err %v", name, s, err)
		}
	}
	for _, name := range []string{"dev-dns", "a.b_c-1", "..x", "x..", ".hidden", "-", strings.Repeat("a", 128)} {
		if s, err := NewSession(data, "lab", name); err != nil || filepath.Base(s.Dir) != name {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal(err)
	}
}

func TestSessionExists(t *testing.T) {
	s, err := NewSession(t.TempDir(), "lab", "dev-dns")
	if err != nil {
		t.Fatal(err)
	}
	if s.Exists() {
		t.Fatal("a session that was never created exists")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !s.Exists() {
		t.Fatal("a created session does not exist")
	}
}

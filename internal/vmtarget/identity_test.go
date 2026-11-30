package vmtarget

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Public keys made with ssh-keygen for these tests (no private half kept).
const (
	guestHostKeyFile = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1 root@dev-guest\n"
	guestHostKey     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1"
	controllerKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJU7Z6Wpb7hgx8yHhWmeEAw9/nLRShdIeII6ycI1Vtzn pilot-remote-lab"
	rsaKey           = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDVfk4hizcPO87lykIv32wgiRrRU6K2mfCWKvP4rySzYrHLJIucccnbxqFBPQHCUUPraqMRNP4Uk1/n6KKmi5f/2EH47DDveX+GB5VObcebnaftA6I9pskBP8VTLzRgNUuUFOpiGHXbhTx9H/Dcy5cofjpIC/z0Njsg2uWy10dKhQ== root@dev-guest"
	// Placeholder UUIDs. `virsh domuuid` prints the UUID and a blank line
	// (testdata/virsh-capture/domuuid-present.stdout, captured from libvirt
	// 12.0.0).
	uuidA = "aaaaaaaa-1111-4111-8111-111111111111"
	uuidB = "bbbbbbbb-2222-4222-8222-222222222222"
)

func TestValidateAuthorizedKeys(t *testing.T) {
	got, err := ValidateAuthorizedKeys([]string{controllerKey, rsaKey, controllerKey, "  " + controllerKey + "  "})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != controllerKey || got[1] != rsaKey {
		t.Fatalf("keys = %q, want the two distinct keys", got)
	}
	if got, err := ValidateAuthorizedKeys(nil); err != nil || got != nil {
		t.Fatalf("no keys: %q, %v", got, err)
	}
	for name, key := range map[string]string{
		"a command option":         `command="id" ` + controllerKey,
		"a from option":            `from="10.0.0.1" ` + controllerKey,
		"a second line":            controllerKey + "\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1",
		"a carriage return":        controllerKey + "\r",
		"a tab":                    "ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAIJU7Z6Wpb7hgx8yHhWmeEAw9/nLRShdIeII6ycI1Vtzn",
		"an unknown type":          "ssh-dss AAAAB3NzaC1kc3M=",
		"no key":                   "ssh-ed25519",
		"not base64":               "ssh-ed25519 not-base64!!",
		"a comment ending in a :":  controllerKey + " x: y",
		"a comment starting a #":   controllerKey + " #x",
		"a comment with a quote":   controllerKey + ` it's`,
		"longer than the limit":    "ssh-ed25519 " + strings.Repeat("A", maxAuthorizedKeyBytes),
		"a YAML anchor in comment": controllerKey + " &a",
	} {
		if got, err := ValidateAuthorizedKeys([]string{controllerKey, key}); err == nil {
			t.Errorf("%s: accepted %q", name, got)
		}
	}
}

func TestParseHostKey(t *testing.T) {
	if got, err := ParseHostKey(guestHostKeyFile); err != nil || got != guestHostKey {
		t.Fatalf("ParseHostKey = %q, %v; want %q", got, err, guestHostKey)
	}
	for name, out := range map[string]string{
		"empty":              "",
		"an RSA key":         rsaKey + "\n",
		"two lines":          guestHostKeyFile + guestHostKeyFile,
		"not base64":         "ssh-ed25519 ###\n",
		"a mislabelled blob": "ssh-ed25519 " + strings.Fields(rsaKey)[1] + "\n",
		"an error message":   "cat: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory\n",
	} {
		if got, err := ParseHostKey(out); err == nil {
			t.Errorf("%s: parsed %q", name, got)
		}
	}
}

// TestRenderUserDataWithoutExtraKeysIsUnchanged pins the cloud-config a
// local target always had: extra keys are the only way it changes.
func TestRenderUserDataWithoutExtraKeysIsUnchanged(t *testing.T) {
	const key = "ssh-ed25519 AAAA test"
	for user, want := range map[string]string{
		"root": "#cloud-config\nhostname: vm1\npreserve_hostname: false\nssh_pwauth: false\ndisable_root: false\nusers:\n  - name: root\n    lock_passwd: true\n    ssh_authorized_keys:\n      - " + key +
			"\nwrite_files:\n  - path: /root/.ssh/authorized_keys\n    permissions: '0600'\n    content: |\n      " + key + "\n",
		"ubuntu": "#cloud-config\nhostname: vm1\npreserve_hostname: false\nssh_pwauth: false\nusers:\n  - name: ubuntu\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    groups: [sudo, wheel]\n    shell: /bin/bash\n    ssh_authorized_keys:\n      - " + key + "\n",
	} {
		got, err := renderUserData(&Target{Name: "vm1", SSHUser: user}, key+"\n", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s user-data changed:\n%s\nwant:\n%s", user, got, want)
		}
	}
}

// TestRenderUserDataAuthorizesExtraKeys: every extra key is authorized for
// the login user, in the users: block and (for root) in the written file.
func TestRenderUserDataAuthorizesExtraKeys(t *testing.T) {
	const own = "ssh-ed25519 AAAA worker"
	for _, user := range []string{"root", "ubuntu"} {
		got, err := renderUserData(&Target{Name: "vm1", SSHUser: user}, own, []string{controllerKey}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Users []struct {
				Name string   `yaml:"name"`
				Keys []string `yaml:"ssh_authorized_keys"`
			} `yaml:"users"`
			WriteFiles []struct {
				Path    string `yaml:"path"`
				Content string `yaml:"content"`
			} `yaml:"write_files"`
		}
		if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
			t.Fatalf("%s: user-data is not YAML: %v\n%s", user, err, got)
		}
		if len(doc.Users) != 1 || len(doc.Users[0].Keys) != 2 || doc.Users[0].Keys[0] != own || doc.Users[0].Keys[1] != controllerKey {
			t.Fatalf("%s: authorized keys = %+v", user, doc.Users)
		}
		if user == "root" && (len(doc.WriteFiles) != 1 || doc.WriteFiles[0].Content != own+"\n"+controllerKey+"\n") {
			t.Fatalf("root authorized_keys file = %+v", doc.WriteFiles)
		}
	}
}

// identityManager is a test manager whose virsh keeps domains the way libvirt
// does (statefulDomains) and whose guest ssh prints guestHostKeyFile for the
// host key command. The second result is the base image, the third the virsh
// call log.
func identityManager(t *testing.T) (*Manager, string, string) {
	t.Helper()
	m, base := newTestManager(t, happyVirsh)
	writeShim(t, t.TempDir(), "ssh", "PILOT_SSH_BIN", `case "$*" in *ssh_host_ed25519_key.pub*) printf '%s' '`+guestHostKeyFile+`' ;; esac
exit 0`)
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("PILOT_VIRSH_LOG", log)
	return m, base, log
}

// TestUp_RecordsDomainUUIDAndHostKey: Up keeps the domain's UUID and the
// guest's host key in state, and refuses an invalid extra key before
// creating anything.
func TestUp_RecordsDomainUUIDAndHostKey(t *testing.T) {
	m, base, log := identityManager(t)
	tg, err := m.Up(context.Background(), Options{Name: "id1", BaseImage: base, ExtraAuthorizedKeys: []string{controllerKey}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(context.Background(), "id1")
	if err != nil {
		t.Fatal(err)
	}
	want := definedDomains(t)["id1"]
	if want == "" || tg.DomainUUID != want || got.DomainUUID != want || got.HostKey != guestHostKey {
		t.Fatalf("recorded uuid=%q host key=%q (returned uuid %q), libvirt holds %q", got.DomainUUID, got.HostKey, tg.DomainUUID, want)
	}
	ud, err := os.ReadFile(filepath.Join(filepath.Dir(tg.KeyPath), "user-data"))
	if err != nil || !strings.Contains(string(ud), controllerKey) {
		t.Fatalf("user-data does not authorize the extra key (%v):\n%s", err, ud)
	}

	_ = os.Remove(log)
	if _, err := m.Up(context.Background(), Options{Name: "id2", BaseImage: base, ExtraAuthorizedKeys: []string{`command="id" ` + controllerKey}}); err == nil {
		t.Fatal("Up accepted a key with an option")
	}
	if data, _ := os.ReadFile(log); strings.Contains(string(data), "define") {
		t.Fatalf("Up defined a domain for a refused key:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(m.vmDir, "id2")); !os.IsNotExist(err) {
		t.Fatalf("Up created the target dir for a refused key: %v", err)
	}
}

// TestUp_WithoutIdentityStillSucceeds: a local Up whose domain UUID cannot be
// read (libvirt lists the domain but domuuid fails) is still a working local
// target, recorded without it; a remote worker's Up is not (TestUp_RequireIdentity).
func TestUp_WithoutIdentityStillSucceeds(t *testing.T) {
	m, base := newTestManager(t, `  domuuid) echo "error: failed to get domain" >&2; exit 1 ;;
`+happyVirsh)
	tg, err := m.Up(context.Background(), Options{Name: "noid", BaseImage: base})
	if err != nil {
		t.Fatal(err)
	}
	if tg.DomainUUID != "" || tg.HostKey != "" {
		t.Fatalf("identity from shims that print nothing: %+v", tg)
	}
	if err := m.Snapshot(context.Background(), "noid", "s"); err != nil {
		t.Fatalf("a target without a recorded UUID is not checked: %v", err)
	}
}

// TestOperationsRefuseAnotherDomainUnderTheName: once the domain with the
// target's name has another UUID than the one recorded, every operation
// that acts on it refuses before touching it; the recorded UUID passes,
// and a domain that is gone keeps Down idempotent.
func TestOperationsRefuseAnotherDomainUnderTheName(t *testing.T) {
	m, base, log := identityManager(t)
	ctx := context.Background()
	if _, err := m.Up(ctx, Options{Name: "u1", BaseImage: base}); err != nil {
		t.Fatal(err)
	}
	recorded := definedDomains(t)["u1"]
	if err := m.Snapshot(ctx, "u1", "s1"); err != nil {
		t.Fatalf("the recorded domain: %v", err)
	}
	defineDomain(t, "u1", uuidB)
	_ = os.Remove(log)
	for name, err := range map[string]error{
		"exec":        func() error { _, err := m.Exec(ctx, "u1", []string{"true"}); return err }(),
		"snapshot":    m.Snapshot(ctx, "u1", "s2"),
		"rollback":    m.Rollback(ctx, "u1", "s1"),
		"reset":       m.Reset(ctx, "u1"),
		"resize-disk": m.ResizeDisk(ctx, "u1", 80),
		"down":        m.Down(ctx, "u1"),
	} {
		if !errors.Is(err, ErrUUIDMismatch) || !strings.Contains(err.Error(), uuidB) || !strings.Contains(err.Error(), recorded) {
			t.Errorf("%s: %v, want ErrUUIDMismatch naming both UUIDs", name, err)
		}
	}
	data, _ := os.ReadFile(log)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" && !strings.HasPrefix(line, "domuuid ") && !strings.HasPrefix(line, "domstate ") {
			t.Errorf("a refused operation ran virsh %q", line)
		}
	}
	if all, _ := m.List(ctx); len(all) != 1 {
		t.Fatalf("a refused Down removed the record: %+v", all)
	}

	// The domain is gone (libvirt confirms it): Down tears down what is
	// left, as before.
	removeDomain(t, "u1")
	if err := m.Down(ctx, "u1"); err != nil {
		t.Fatalf("Down of a vanished domain: %v", err)
	}
	if all, _ := m.List(ctx); len(all) != 0 {
		t.Fatalf("state after Down: %+v", all)
	}
}

// TestBaseImageSHA256KeepsTheDigest: the digest computed while the image is
// readable is reused once it is not (libvirt took it over), and recomputed
// when the image changed.
func TestBaseImageSHA256KeepsTheDigest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 file")
	}
	img := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(img, []byte("image v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	first, err := baseImageSHA256(img)
	if err != nil || len(first) != 64 {
		t.Fatalf("digest = %q, %v", first, err)
	}
	if err := os.Chmod(img, 0o000); err != nil {
		t.Fatal(err)
	}
	if got, err := baseImageSHA256(img); err != nil || got != first {
		t.Fatalf("unreadable image: %q, %v; want the kept %q", got, err, first)
	}
	if err := os.Chmod(img, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(img, []byte("image v2, longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := baseImageSHA256(img); err != nil || got == first {
		t.Fatalf("changed image: %q, %v; want a new digest", got, err)
	}
	if err := os.Remove(img + ".sha256"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(img, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := baseImageSHA256(img); err == nil {
		t.Fatal("an unreadable image without a kept digest was hashed")
	}
}

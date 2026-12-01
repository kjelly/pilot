package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultHBACServices(t *testing.T) {
	want := []string{"sshd", "sudo", "sudo-i", "su", "su-l", "login", "gdm-password", "nx", "cockpit"}
	if got := Default().HBACServices; !reflect.DeepEqual(got, want) {
		t.Fatalf("default HBAC services = %v, want %v", got, want)
	}
}

func TestServicesDirectoryIndependentOfDataDirectory(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	want := Default().ServicesDir
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("data_dir: /a/disposable/vm/root\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServicesDir != want || cfg.ServicesDir == cfg.DataDir {
		t.Fatalf("services followed VM state: %+v", cfg)
	}
	if err := os.WriteFile(path, []byte("services_dir: /a/shared/service/root\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServicesDir != "/a/shared/service/root" {
		t.Fatalf("services config ignored: %+v", cfg)
	}
}

func TestLoadReadsConfiguredHBACServices(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("hbac_services:\n  - sshd\n  - nx\n  - gdm-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sshd", "nx", "gdm-password"}
	if !reflect.DeepEqual(cfg.HBACServices, want) {
		t.Fatalf("configured HBAC services = %v, want %v", cfg.HBACServices, want)
	}
}

// TestLoadFileRequiresTheFile (MR-2): Load treats a missing file as no config
// (every caller that reads the optional default file relies on it); LoadFile is
// for a file the user named, and returns the read error unchanged, a missing
// file included.
func TestLoadFileRequiresTheFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := LoadFile(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadFile(missing) = %v, want fs.ErrNotExist", err)
	}
	cfg, err := Load(missing)
	if err != nil || cfg == nil || cfg.Sandbox.Pull != "missing" {
		t.Fatalf("Load(missing) = %+v, %v; want the defaults", cfg, err)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("data_dir: /d\nvm_target:\n  default_remote: lab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil || got.DataDir != "/d" || got.VMTarget.DefaultRemote != "lab" || got.Sandbox.Pull != "missing" {
		t.Fatalf("LoadFile = %+v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("vm_target: [not, a, mapping\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadFile of invalid YAML = %v", err)
	}
	if _, err := LoadFile(t.TempDir()); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadFile of a directory = %v", err)
	}
}

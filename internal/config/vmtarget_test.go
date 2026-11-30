package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pinUser(t *testing.T, name string, err error) {
	t.Helper()
	saved := currentUserName
	currentUserName = func() (string, error) { return name, err }
	t.Cleanup(func() { currentUserName = saved })
}

// TestLoadReadsVMTargetRemotes: the vm_target section loads from YAML,
// request_timeout as a Go duration string.
func TestLoadReadsVMTargetRemotes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`vm_target:
  default_remote: lab
  remotes:
    lab:
      ssh_host: kvm-lab
      remote_data_dir: /srv/pilot-remote
      vm_dir: /srv/vms
      name_prefix: alice
      max_parallel: 2
      request_timeout: 20m
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := cfg.VMTarget.Resolve("", false)
	if err != nil {
		t.Fatal(err)
	}
	want := ResolvedRemote{ID: "lab", SSHHost: "kvm-lab", RemoteDataDir: "/srv/pilot-remote", VMDir: "/srv/vms", NamePrefix: "alice", MaxParallel: 2, RequestTimeout: 20 * time.Minute}
	if r == nil || *r != want {
		t.Fatalf("resolved = %+v\nwant       %+v", r, want)
	}
}

// TestResolveSelectsRemoteByPrecedence: --remote, then default_remote, then
// the local host; `--remote ""` is an explicit local host.
func TestResolveSelectsRemoteByPrecedence(t *testing.T) {
	pinUser(t, "alice", nil)
	c := VMTargetConfig{DefaultRemote: "lab", Remotes: map[string]VMTargetRemote{"lab": {SSHHost: "kvm-lab"}, "other": {SSHHost: "kvm-other"}}}
	for _, tc := range []struct {
		name    string
		flag    string
		flagSet bool
		cfg     VMTargetConfig
		want    string // "" is the local host
	}{
		{name: "default_remote", cfg: c, want: "lab"},
		{name: "--remote wins", flag: "other", flagSet: true, cfg: c, want: "other"},
		{name: "--remote empty is local", flag: "", flagSet: true, cfg: c, want: ""},
		{name: "nothing configured", cfg: VMTargetConfig{}, want: ""},
		{name: "remotes without a default", cfg: VMTargetConfig{Remotes: c.Remotes}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := tc.cfg.Resolve(tc.flag, tc.flagSet)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if r != nil {
				got = r.ID
			}
			if got != tc.want {
				t.Fatalf("remote = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestResolveAppliesDefaults: an entry with only ssh_host gets the spec's
// defaults; remote_data_dir stays empty for the remote's $HOME.
func TestResolveAppliesDefaults(t *testing.T) {
	pinUser(t, "alice", nil)
	r, err := VMTargetConfig{Remotes: map[string]VMTargetRemote{"lab": {SSHHost: "kvm-lab"}}}.Resolve("lab", true)
	if err != nil {
		t.Fatal(err)
	}
	want := ResolvedRemote{ID: "lab", SSHHost: "kvm-lab", VMDir: "/var/lib/libvirt/images/pilot", NamePrefix: "alice", MaxParallel: 4, RequestTimeout: 15 * time.Minute}
	if *r != want {
		t.Fatalf("resolved = %+v\nwant       %+v", *r, want)
	}
}

// TestResolveRefusesInvalidRemotes: every validation rule refuses, with a
// message naming the field, and never resolves to the local host.
func TestResolveRefusesInvalidRemotes(t *testing.T) {
	pinUser(t, "alice", nil)
	ok := VMTargetRemote{SSHHost: "kvm-lab"}
	with := func(f func(*VMTargetRemote)) VMTargetRemote { r := ok; f(&r); return r }
	for _, tc := range []struct {
		name   string
		id     string
		remote VMTargetRemote
		want   string
	}{
		{name: "uppercase id", id: "Lab", remote: ok, want: `remote id "Lab"`},
		{name: "id too long", id: strings.Repeat("a", 32), remote: ok, want: "remote id"},
		{name: "id starting with a dash", id: "-lab", remote: ok, want: "remote id"},
		{name: "missing ssh_host", id: "lab", remote: VMTargetRemote{}, want: "vm_target.remotes.lab.ssh_host is required"},
		{name: "ssh_host that is an option", id: "lab", remote: with(func(r *VMTargetRemote) { r.SSHHost = "-oProxyCommand=sh" }), want: "ssh_host"},
		{name: "ssh_host with a space", id: "lab", remote: with(func(r *VMTargetRemote) { r.SSHHost = "kvm lab" }), want: "ssh_host"},
		{name: "ssh_host with a user", id: "lab", remote: with(func(r *VMTargetRemote) { r.SSHHost = "root@kvm" }), want: "ssh_host"},
		{name: "relative remote_data_dir", id: "lab", remote: with(func(r *VMTargetRemote) { r.RemoteDataDir = "pilot" }), want: "remote_data_dir"},
		{name: "remote_data_dir with ..", id: "lab", remote: with(func(r *VMTargetRemote) { r.RemoteDataDir = "/srv/../etc" }), want: "remote_data_dir"},
		{name: "remote_data_dir with a shell character", id: "lab", remote: with(func(r *VMTargetRemote) { r.RemoteDataDir = "/srv/$(id)" }), want: "remote_data_dir"},
		{name: "vm_dir with a space", id: "lab", remote: with(func(r *VMTargetRemote) { r.VMDir = "/srv/my vms" }), want: "vm_dir"},
		{name: "vm_dir with ~", id: "lab", remote: with(func(r *VMTargetRemote) { r.VMDir = "~/vms" }), want: "vm_dir"},
		{name: "name_prefix with an underscore", id: "lab", remote: with(func(r *VMTargetRemote) { r.NamePrefix = "a_b" }), want: "name_prefix"},
		{name: "max_parallel above the limit", id: "lab", remote: with(func(r *VMTargetRemote) { r.MaxParallel = 9 }), want: "max_parallel 9 must be between 1 and 8"},
		{name: "negative max_parallel", id: "lab", remote: with(func(r *VMTargetRemote) { r.MaxParallel = -1 }), want: "max_parallel"},
		{name: "negative request_timeout", id: "lab", remote: with(func(r *VMTargetRemote) { r.RequestTimeout = -time.Second }), want: "request_timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := VMTargetConfig{Remotes: map[string]VMTargetRemote{tc.id: tc.remote}}.Resolve(tc.id, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Resolve = %+v, %v; want an error containing %q", r, err, tc.want)
			}
			if r != nil {
				t.Fatalf("an invalid remote resolved to %+v", r)
			}
		})
	}
}

// TestResolveRefusesUnknownRemotes: a remote that is not configured is an
// error naming where the id came from, not the local host.
func TestResolveRefusesUnknownRemotes(t *testing.T) {
	c := VMTargetConfig{DefaultRemote: "gone", Remotes: map[string]VMTargetRemote{"lab": {SSHHost: "kvm-lab"}, "b": {SSHHost: "kvm-b"}}}
	if _, err := c.Resolve("", false); err == nil || !strings.Contains(err.Error(), `vm_target.default_remote "gone": no such remote in vm_target.remotes (have: b, lab)`) {
		t.Fatalf("unknown default_remote: %v", err)
	}
	if _, err := c.Resolve("nope", true); err == nil || !strings.Contains(err.Error(), `--remote "nope"`) {
		t.Fatalf("unknown --remote: %v", err)
	}
	if _, err := (VMTargetConfig{}).Resolve("lab", true); err == nil || !strings.Contains(err.Error(), "has no vm_target.remotes") {
		t.Fatalf("no remotes at all: %v", err)
	}
}

// TestResolveDefaultNamePrefix: the local user name is the prefix when it
// is a valid one; otherwise the entry must set name_prefix.
func TestResolveDefaultNamePrefix(t *testing.T) {
	c := VMTargetConfig{Remotes: map[string]VMTargetRemote{"lab": {SSHHost: "kvm-lab"}}}
	pinUser(t, "Alice.Smith", nil)
	if _, err := c.Resolve("lab", true); err == nil || !strings.Contains(err.Error(), `local user name "Alice.Smith" is not a valid prefix`) {
		t.Fatalf("invalid user name: %v", err)
	}
	pinUser(t, "", errors.New("no passwd entry"))
	if _, err := c.Resolve("lab", true); err == nil || !strings.Contains(err.Error(), "no passwd entry") {
		t.Fatalf("unreadable user: %v", err)
	}
	c.Remotes["lab"] = VMTargetRemote{SSHHost: "kvm-lab", NamePrefix: "ci"}
	if r, err := c.Resolve("lab", true); err != nil || r.NamePrefix != "ci" {
		t.Fatalf("explicit prefix: %+v, %v", r, err)
	}
}

func TestValidRemotePath(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/lib/libvirt/images/pilot":     true,
		"/home/u/.local/share/pilot-remote": true,
		"/":                                 false,
		"relative":                          false,
		"/a/../b":                           false,
		"/a/..":                             false,
		"/a/..b":                            true,
		"/a b":                              false,
		"/a;rm":                             false,
		"/a'b":                              false,
		"/a\nb":                             false,
		"":                                  false,
	} {
		if got := ValidRemotePath(p); got != want {
			t.Errorf("ValidRemotePath(%q) = %v, want %v", p, got, want)
		}
	}
}

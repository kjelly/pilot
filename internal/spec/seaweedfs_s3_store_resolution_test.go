package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Issue #473 PR 2, merge-gate round: "which S3 server is this member on" and
// "which members belong to THIS gateway" were decided in about ten places, each by
// its own string test (an alias substring, a raw target, a gathered fact). Now
// tasks/restic-repositories.yml decides it once, from inventory data only:
//
//	restic_repo_s3_names  every name the inventory gives each seaweedfs-s3 host
//	url_host              the one parser of a repository URL's host part
//	selfhosted            url_host equals the alias (not a substring)
//	store_host            the one seaweedfs-s3 host a self-hosted member uses ('' when unknown)
//	repo_key/store/store_id  the repository and its server, canonical
//
// These tests drive that resolver and every reader of it through real
// ansible-playbook.

const (
	s3BAddr = "10.50.50.50"
	// s3Elsewhere is a target that is the name of no seaweedfs-s3 host.
	s3NoHost = "10.9.9.9"
)

// withSecondGateway adds a second seaweedfs-s3 host, "s3-b", to a run.
func withSecondGateway(o *resticRunOpts) {
	o.Groups["seaweedfs-s3"] = append(o.Groups["seaweedfs-s3"], "s3-b")
	setHostVars(o, "s3-b", map[string]any{"ansible_host": s3BAddr})
}

// ---- the resolver, read through restic-backup's include ----

type resolvedMember struct {
	Host       string `json:"host"`
	RepoKey    string `json:"repo_key"`
	Store      string `json:"store"`
	StoreID    string `json:"store_id"`
	StoreHost  string `json:"store_host"`
	URLHost    string `json:"url_host"`
	Target     string `json:"target"`
	Selfhosted bool   `json:"selfhosted"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix"`
	Parsed     bool   `json:"parsed"`
}

type resolverProbe struct {
	Members []resolvedMember `json:"members"`
	Groups  []struct {
		RepoKey string   `json:"repo_key"`
		Hosts   []string `json:"hosts"`
	} `json:"groups"`
	Play []struct {
		RepoKey  string   `json:"repo_key"`
		InitHost string   `json:"init_host"`
		Hosts    []string `json:"hosts"`
	} `json:"play"`
}

func (p resolverProbe) member(host string) resolvedMember {
	for _, m := range p.Members {
		if m.Host == host {
			return m
		}
	}
	return resolvedMember{}
}

// resolve runs the shared resolver (and its gates) over an inventory with one
// seaweedfs-s3 host "s3srv" (ansible_host s3ServerAddr) and the restic-backup
// members localhost and host-b. It returns the run, and the resolved members when
// the run did not fail.
func resolve(t *testing.T, mutate func(o *resticRunOpts)) (resticRun, resolverProbe) {
	t.Helper()
	h := newResticHarness(t)
	o := resticBackupOpts(nil)
	// The shared options carry a global external repository; the resolver tests
	// decide each member's location themselves.
	delete(o.Extra, "restic_repository")
	delete(o.Extra, "restic_s3_target_host")
	o.Groups = map[string][]string{"restic-backup": {"localhost", "host-b"}, "seaweedfs-s3": {"s3srv"}}
	o.HostVars = map[string]map[string]any{
		"host-b": localHostVars(),
		"s3srv":  {"ansible_host": s3ServerAddr},
	}
	if mutate != nil {
		mutate(&o)
	}
	o.OnlyTasks = []string{
		"Resolve every member's repository location", "Resolve the effective repository",
		"Reset the repositories this run covers", "Resolve the repositories and buckets this run covers", "ZZ probe",
	}
	o.Transform = func(play map[string]any) {
		tasks := play["tasks"].([]any)
		play["tasks"] = append(tasks, map[string]any{
			"name": "ZZ probe the resolver",
			"ansible.builtin.debug": map[string]any{"msg": "RESOLVED={{ {'members': restic_repo_members, 'groups': restic_repo_groups, " +
				"'play': (restic_play_repo_groups | default([]))} | to_json }}"},
		})
	}
	run := h.run(o)
	var probe resolverProbe
	if !run.Failed() {
		task, ok := run.task("ZZ probe")
		if !ok {
			t.Fatalf("probe did not run:\n%s", run.Raw)
		}
		_, after, _ := strings.Cut(task.Msg, "RESOLVED=")
		if err := json.Unmarshal([]byte(after), &probe); err != nil {
			t.Fatalf("parse %q: %v", after, err)
		}
	}
	return run, probe
}

// The store of a self-hosted member is decided from the member's target and the
// names the inventory gives each seaweedfs-s3 host, not from how the target is
// spelled: any name of exactly one host places the member on it; a target that is
// no host's name (or is several hosts') leaves it unplaced.
func TestRegression_ResticStoreHostIsResolvedFromTheInventory(t *testing.T) {
	t.Parallel()
	named := func(extra map[string]any) func(o *resticRunOpts) {
		return func(o *resticRunOpts) {
			setHostVars(o, "s3srv", map[string]any{"freeipa_domain": "ipa.example.org", "ipa_client_fqdn": "Backup.IPA.Example.Org"})
			o.Groups["seaweedfs-s3"] = append(o.Groups["seaweedfs-s3"], "s3-b")
			setHostVars(o, "s3-b", map[string]any{"ansible_host": s3BAddr, "ipa_client_fqdn": "s3-b.ipa.example.org"})
			// "twin" is a name of BOTH hosts: it places nobody.
			setHostVars(o, "s3srv", map[string]any{"ipa_client_fqdn": "twin.example.org"})
			setHostVars(o, "s3-b", map[string]any{"freeipa_domain": "example.org", "ipa_client_fqdn": "twin.example.org"})
			setHostVars(o, "host-b", extra)
		}
	}
	for _, tc := range []struct {
		name      string
		target    string
		wantStore string // "" = unplaced
		wantAddr  string // the address the repository key carries
	}{
		{"no target: the first seaweedfs-s3 host", "", "s3srv", s3ServerAddr},
		{"its inventory name", "s3srv", "s3srv", s3ServerAddr},
		{"its ansible_host", s3ServerAddr, "s3srv", s3ServerAddr},
		{"the other host by its ansible_host", s3BAddr, "s3-b", s3BAddr},
		{"the other host by its inventory name, in capitals", "S3-B", "s3-b", s3BAddr},
		{"<inventory name>.<freeipa_domain>", "s3-b.example.org", "s3-b", s3BAddr},
		{"a name of both hosts places nobody", "twin.example.org", "", "twin.example.org"},
		{"a name of no host places nobody", s3NoHost, "", s3NoHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			extra := map[string]any{}
			if tc.target != "" {
				extra["restic_s3_target_host"] = tc.target
			}
			run, p := resolve(t, named(extra))
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			m := p.member("host-b")
			if m.StoreHost != tc.wantStore {
				t.Errorf("store_host = %q, want %q (%+v)", m.StoreHost, tc.wantStore, m)
			}
			if want := "s3:http://" + tc.wantAddr + ":8333/pilot-restic-backup"; m.RepoKey != want {
				t.Errorf("repo_key = %q, want %q: the key carries the store's address however the target was written", m.RepoKey, want)
			}
		})
	}
}

// The default inventory resolves to exactly what it did before the resolver:
// one shared repository, the repository string unchanged.
func TestRegression_ResticResolverDefaultIsByteForByteTheOldKey(t *testing.T) {
	t.Parallel()
	run, p := resolve(t, nil)
	if run.Failed() {
		t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
	}
	for _, host := range []string{"localhost", "host-b"} {
		m := p.member(host)
		if m.RepoKey != "s3:http://"+s3ServerAddr+":8333/pilot-restic-backup" || m.Store != "s3:http://"+s3ServerAddr+":8333" ||
			m.StoreHost != "s3srv" || !m.Selfhosted || m.URLHost != "s3-backup-server" {
			t.Errorf("%s: %+v", host, m)
		}
	}
	if len(p.Groups) != 1 || len(p.Groups[0].Hosts) != 2 {
		t.Errorf("one shared repository of both members: %+v", p.Groups)
	}
}

// G2 compares the canonical store: one server written two ways is ONE server, so
// a bucket-root repository next to a prefixed one (or a nested prefix) is refused
// however the second member wrote the server's name.
func TestRegression_ResticG2ComparesCanonicalStores(t *testing.T) {
	t.Parallel()
	cfg := func(s3 map[string]any, local, b map[string]any) func(o *resticRunOpts) {
		return func(o *resticRunOpts) {
			setHostVars(o, "s3srv", s3)
			setHostVars(o, "localhost", local)
			setHostVars(o, "host-b", b)
		}
	}
	both := map[string]any{"freeipa_domain": "ipa.example.org", "ipa_client_fqdn": "backup.ipa.example.org"}
	for _, tc := range []struct {
		name     string
		mutate   func(o *resticRunOpts)
		wantFail bool
	}{
		{"root next to a prefix, the second written as the inventory name",
			cfg(both, nil, map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_prefix": "data"}), true},
		{"root next to a prefix, the second written as <name>.<freeipa_domain>",
			cfg(both, nil, map[string]any{"restic_s3_target_host": "s3srv.ipa.example.org", "restic_s3_prefix": "data"}), true},
		{"root next to a prefix, the second written as ipa_client_fqdn",
			cfg(both, nil, map[string]any{"restic_s3_target_host": "backup.ipa.example.org", "restic_s3_prefix": "data"}), true},
		{"root next to a prefix, the second written as the explicit ansible_host",
			cfg(both, nil, map[string]any{"restic_s3_target_host": s3ServerAddr, "restic_s3_prefix": "data"}), true},
		{"a prefix inside another's, the inner written as the inventory name",
			cfg(both, map[string]any{"restic_s3_prefix": "a"}, map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_prefix": "a/b"}), true},
		{"the port is not compared: the same server on another port",
			cfg(both, nil, map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_port": 9000, "restic_s3_prefix": "data"}), true},
		{"two different servers do not conflict",
			func(o *resticRunOpts) {
				withSecondGateway(o)
				setHostVars(o, "host-b", map[string]any{"restic_s3_target_host": "s3-b", "restic_s3_prefix": "data"})
			}, false},
		{"a target that is no host's name is a store of its own (nothing proves it is the same server)",
			cfg(both, nil, map[string]any{"restic_s3_target_host": s3NoHost, "restic_s3_prefix": "data"}), false},
		{"non-overlapping prefixes on one server are fine",
			cfg(both, map[string]any{"restic_s3_prefix": "a"}, map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_prefix": "b"}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run, _ := resolve(t, tc.mutate)
			if tc.wantFail {
				if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_repository_layout)") {
					t.Fatalf("want FATAL(restic_repository_layout), failed=%v %q", run.Failed(), run.failureMsg())
				}
				return
			}
			if run.Failed() {
				t.Fatalf("this layout is valid: %s\n%s", run.failureMsg(), run.Raw)
			}
		})
	}
}

// One repository written two ways is one repository: one group, one init, one
// maintainer (two maintainers on it fail), and a different prefix is another.
func TestRegression_ResticOneRepositoryWrittenTwoWaysIsOne(t *testing.T) {
	t.Parallel()
	same := func(o *resticRunOpts) {
		setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "data"})
		setHostVars(o, "host-b", map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_prefix": "data"})
	}
	t.Run("one group and one init", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, same)
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		if len(p.Groups) != 1 || strings.Join(p.Groups[0].Hosts, ",") != "host-b,localhost" {
			t.Fatalf("both spellings are one repository: %+v", p.Groups)
		}
		if len(p.Play) != 1 || p.Play[0].InitHost == "" {
			t.Errorf("one repository is initialized once: %+v", p.Play)
		}
	})
	maintenance := func(prefixB string) resticRun {
		h := newResticHarness(t)
		o := resticMaintenanceOpts(h)
		o.Groups["restic-maintainer"] = []string{"localhost", "host-b"}
		o.Groups["seaweedfs-s3"] = []string{"s3srv"}
		setHostVars(&o, "s3srv", map[string]any{"ansible_host": s3ServerAddr})
		setHostVars(&o, "localhost", map[string]any{"restic_s3_prefix": "data"})
		setHostVars(&o, "host-b", map[string]any{"restic_s3_target_host": "s3srv", "restic_s3_prefix": prefixB})
		return h.run(o)
	}
	t.Run("two maintainers on it fail", func(t *testing.T) {
		t.Parallel()
		run := maintenance("data")
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_multiple_maintainers)") {
			t.Fatalf("want FATAL(restic_multiple_maintainers), failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
	t.Run("a different prefix is another repository with its own maintainer", func(t *testing.T) {
		t.Parallel()
		run := maintenance("other")
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
	})
}

// A repository URL whose host merely STARTS with the alias is an external
// server, not the self-hosted one: it must not be parsed as the alias form
// (FATAL(restic_repository_unparsable)), nor given an S3 identity or a pin.
func TestRegression_ResticExternalUrlContainingTheAliasIsNotSelfHosted(t *testing.T) {
	t.Parallel()
	const external = "s3:https://s3-backup-server.corp.example/ext"
	extra := func(o *resticRunOpts) {
		setHostVars(o, "host-b", map[string]any{"restic_repository": external})
	}
	t.Run("the resolver", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, extra)
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		m := p.member("host-b")
		if m.Selfhosted || m.StoreHost != "" || m.RepoKey != external || m.URLHost != "s3-backup-server.corp.example" || !m.Parsed {
			t.Errorf("an external URL is not self-hosted: %+v", m)
		}
	})
	t.Run("restic-maintenance", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		o := resticMaintenanceOpts(h)
		o.Groups["seaweedfs-s3"] = []string{"s3srv"}
		setHostVars(&o, "s3srv", map[string]any{"ansible_host": s3ServerAddr})
		setHostVars(&o, "host-b", map[string]any{"restic_repository": external})
		if run := h.run(o); run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
	})
	t.Run("seaweedfs-s3: no identity, no bucket, no refusal", func(t *testing.T) {
		t.Parallel()
		k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
		extKey, extSecret := randHex(t), randHex(t)
		h := newResticHarness(t)
		members := append(perRepoMembers(k1, s1, k2, s2), s3Member{host: "host-c"})
		o := s3ConsumerOpts(h, members, nil)
		setHostVars(&o, "host-c", map[string]any{"restic_repository": external, "restic_aws_access_key_id": extKey, "restic_aws_secret_access_key": extSecret})
		run := h.run(o)
		if run.Failed() {
			t.Fatalf("an external URL must not stop the apply: %s\n%s", run.failureMsg(), run.Raw)
		}
		cfg, raw := readS3Config(t, h)
		if _, ok := identityByKey(cfg, extKey); ok || strings.Contains(raw, extKey) {
			t.Fatalf("an external member got an identity on this gateway:\n%s", raw)
		}
	})
}

// restic-backup's auto-detect and the "destination must be resolvable" gate read
// the member's own `selfhosted`, not a substring of the repository: the default
// alias still auto-detects the seaweedfs-s3 host (so the /etc/hosts pin is
// unchanged), and an external URL that merely contains the alias gets neither the
// auto-detected target nor a pin.
func TestRegression_ResticBackupAutoDetectReadsSelfhosted(t *testing.T) {
	t.Parallel()
	probe := func(t *testing.T, repository string, withGroup bool) (resticRun, string) {
		t.Helper()
		h := newResticHarness(t)
		o := resticBackupOpts(nil)
		delete(o.Extra, "restic_repository")
		o.Groups = map[string][]string{"restic-backup": {"localhost"}}
		o.HostVars = map[string]map[string]any{}
		if withGroup {
			o.Groups["seaweedfs-s3"] = []string{"s3srv"}
			o.HostVars["s3srv"] = map[string]any{"ansible_host": s3ServerAddr}
		}
		if repository != "" {
			setHostVars(&o, "localhost", map[string]any{"restic_repository": repository})
		}
		delete(o.Extra, "restic_repository")
		delete(o.Extra, "restic_s3_target_host")
		o.OnlyTasks = []string{
			"Resolve every member's repository location", "Resolve the effective repository",
			"Auto-detect backup destination host", "Gate: backup destination must be resolvable", "ZZ probe",
		}
		o.Transform = func(play map[string]any) {
			tasks := play["tasks"].([]any)
			play["tasks"] = append(tasks, map[string]any{
				"name":                  "ZZ probe the target",
				"ansible.builtin.debug": map[string]any{"msg": "TARGET={{ restic_s3_target_host | default('') }}"},
			})
		}
		run := h.run(o)
		target := ""
		if tk, ok := run.task("ZZ probe"); ok {
			_, target, _ = strings.Cut(tk.Msg, "TARGET=")
		}
		return run, target
	}
	t.Run("the default alias auto-detects the seaweedfs-s3 host", func(t *testing.T) {
		t.Parallel()
		run, target := probe(t, "", true)
		if run.Failed() || target != s3ServerAddr {
			t.Fatalf("failed=%v target=%q, want %q: %s", run.Failed(), target, s3ServerAddr, run.failureMsg())
		}
	})
	t.Run("an external URL that contains the alias is not auto-detected and needs no target", func(t *testing.T) {
		t.Parallel()
		run, target := probe(t, "s3:https://s3-backup-server.corp.example/ext", true)
		if run.Failed() || target != "" {
			t.Fatalf("failed=%v target=%q, want no failure and no target: %s", run.Failed(), target, run.failureMsg())
		}
	})
	t.Run("the default alias with nowhere to go still fails the gate", func(t *testing.T) {
		t.Parallel()
		run, _ := probe(t, "", false)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "restic_s3_target_host is empty") {
			t.Fatalf("want the destination gate to fail, failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
}

// ---- seaweedfs-s3: only this gateway's members ----

// A member whose restic_s3_target_host names ANOTHER seaweedfs-s3 host is that
// gateway's: it gets no identity, no scope and no bucket on this one, even when
// its bucket and prefix are spelled exactly like a local member's.
func TestRegression_SeaweedS3OnlyItsOwnMembersGetIdentities(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		bucketB     string
		prefixB     string
		wantBuckets string
	}{
		{"the same bucket and prefix on both gateways", "", "x", "pilot-restic-backup"},
		{"another bucket", "other-bucket", "y", "pilot-restic-backup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
			h := newResticHarness(t)
			members := []s3Member{{host: "host-a", prefix: "x", key: k1, secret: s1}, {host: "host-b", prefix: tc.prefixB, bucket: tc.bucketB, key: k2, secret: s2}}
			o := s3ConsumerOpts(h, members, nil)
			withSecondGateway(&o)
			setHostVars(&o, "host-b", map[string]any{"restic_s3_target_host": s3BAddr})
			run := h.run(o)
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			cfg, raw := readS3Config(t, h)
			if _, ok := identityByKey(cfg, k2); ok || strings.Contains(raw, k2) || strings.Contains(raw, s2) {
				t.Fatalf("a member of the other gateway has a credential in this gateway's s3.json:\n%s", raw)
			}
			id, ok := identityByKey(cfg, k1)
			if !ok {
				t.Fatalf("the local member has no identity:\n%s", raw)
			}
			for _, a := range id.Actions {
				if !strings.HasSuffix(a, ":pilot-restic-backup/x/*") {
					t.Errorf("a local action must name only the local member's scope: %s", a)
				}
			}
			f := readS3Facts(t, run)
			if strings.Join(f.Buckets, ",") != tc.wantBuckets {
				t.Errorf("member buckets = %v, want only the local member's: %s", f.Buckets, tc.wantBuckets)
			}
			if strings.Join(f.Local, ",") != "host-a" {
				t.Errorf("local members = %v", f.Local)
			}
		})
	}
}

// A member of another gateway does not vote on THIS gateway's mode: with every
// local member in the shared layout (one key, bucket root) the gateway stays
// legacy and its s3.json and restart behavior are unchanged, whatever the other
// gateway's members use.
func TestRegression_SeaweedS3ForeignMembersDoNotFlipTheMode(t *testing.T) {
	t.Parallel()
	key, secret, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	members := []s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-b", prefix: "x", key: k2, secret: s2}}
	seaweed := map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}
	o := s3ConsumerOpts(h, members, seaweed)
	withSecondGateway(&o)
	setHostVars(&o, "host-b", map[string]any{"restic_s3_target_host": s3BAddr})
	want := seedLegacyS3JSON(h, key, secret)
	run := h.run(o)
	if run.Failed() {
		t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
	}
	if f := readS3Facts(t, run); f.Mode != "legacy" {
		t.Fatalf("mode = %q: another gateway's member flipped this one", f.Mode)
	}
	if got, _ := h.read("etc/seaweedfs/s3.json"); got != want {
		t.Fatalf("legacy s3.json must stay byte for byte:\n%s", got)
	}
	if tk, ok := run.task("SeaweedFS — render s3.json credentials"); !ok || tk.Changed || tk.Skipped {
		t.Errorf("the legacy render must run and report unchanged (no gateway restart): present=%v %+v", ok, tk)
	}
	if run.ran("SeaweedFS — render s3.json with one limited identity") {
		if tk, _ := run.task("SeaweedFS — render s3.json with one limited identity"); !tk.Skipped {
			t.Error("the per-repository render must be skipped")
		}
	}
}

// A self-hosted member that names no seaweedfs-s3 host cannot be placed on any
// gateway. It still votes for the mode (so it cannot keep the mode in legacy by
// hiding), and per-repository mode refuses it before anything is written. Legacy
// mode is untouched.
func TestRegression_SeaweedS3UnplacedMemberFailsClosed(t *testing.T) {
	t.Parallel()
	t.Run("per-repository mode refuses it", func(t *testing.T) {
		t.Parallel()
		k1, s1, k2, s2, kc, sc := randHex(t), randHex(t), randHex(t), randHex(t), randHex(t), randHex(t)
		h := newResticHarness(t)
		members := append(perRepoMembers(k1, s1, k2, s2), s3Member{host: "host-c", prefix: "c", key: kc, secret: sc})
		o := s3ConsumerOpts(h, members, nil)
		setHostVars(&o, "host-c", map[string]any{"restic_s3_target_host": s3NoHost})
		oldKey, oldSecret := randHex(t), randHex(t)
		before := seedLegacyS3JSON(h, oldKey, oldSecret)
		run := h.run(o)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(seaweedfs_s3_member_unresolved)") || !strings.Contains(run.failureMsg(), "host-c") {
			t.Fatalf("want FATAL(seaweedfs_s3_member_unresolved) naming host-c, failed=%v %q", run.Failed(), run.failureMsg())
		}
		if after, _ := h.read("etc/seaweedfs/s3.json"); after != before {
			t.Fatal("the refused run changed s3.json")
		}
		for _, secret := range []string{k1, s1, k2, s2, kc, sc, oldKey, oldSecret} {
			if strings.Contains(run.Raw, secret) {
				t.Fatalf("a key or secret is in the output of the refused run")
			}
		}
	})
	t.Run("it votes: a prefix on the unplaced member alone makes the gateway per-repository, so it is refused, not ignored", func(t *testing.T) {
		t.Parallel()
		key, secret, kc, sc := randHex(t), randHex(t), randHex(t), randHex(t)
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-c", prefix: "c", key: kc, secret: sc}}
		seaweed := map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}
		o := s3ConsumerOpts(h, members, seaweed)
		setHostVars(&o, "host-c", map[string]any{"restic_s3_target_host": s3NoHost})
		run := h.run(o)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(seaweedfs_s3_member_unresolved)") {
			t.Fatalf("want FATAL(seaweedfs_s3_member_unresolved), failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
	t.Run("legacy mode is byte for byte unchanged", func(t *testing.T) {
		t.Parallel()
		key, secret := randHex(t), randHex(t)
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-c", key: key, secret: secret}}
		seaweed := map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}
		o := s3ConsumerOpts(h, members, seaweed)
		setHostVars(&o, "host-c", map[string]any{"restic_s3_target_host": s3NoHost})
		before := seedLegacyS3JSON(h, key, secret)
		run := h.run(o)
		if run.Failed() {
			t.Fatalf("legacy mode must not refuse an unplaced member: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got, _ := h.read("etc/seaweedfs/s3.json"); got != before {
			t.Fatalf("legacy s3.json changed:\n%s", got)
		}
		if tk, ok := run.task("SeaweedFS — render s3.json credentials"); !ok || tk.Changed {
			t.Errorf("the legacy render must be unchanged: present=%v %+v", ok, tk)
		}
	})
}

// A member the inventory places on another gateway, whose target is ALSO an
// address this machine really has (read fresh), cannot be told apart: no
// identity is written for it on either side's say-so, the apply stops.
func TestRegression_SeaweedS3MemberAmbiguousBetweenGatewaysFailsClosed(t *testing.T) {
	t.Parallel()
	real := requireNonLoopbackAddress(t)
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	members := []s3Member{{host: "host-a", prefix: "x", key: k1, secret: s1}, {host: "host-b", prefix: "y", key: k2, secret: s2}}
	o := s3ConsumerOpts(h, members, nil)
	o.Groups["seaweedfs-s3"] = append(o.Groups["seaweedfs-s3"], "s3-b")
	// The inventory says this address is s3-b's; this machine reports it as its own.
	setHostVars(&o, "s3-b", map[string]any{"ansible_host": real})
	setHostVars(&o, "host-b", map[string]any{"restic_s3_target_host": real})
	run := h.run(o)
	if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(seaweedfs_s3_member_ambiguous)") || !strings.Contains(run.failureMsg(), "host-b") {
		t.Fatalf("want FATAL(seaweedfs_s3_member_ambiguous) naming host-b, failed=%v %q", run.Failed(), run.failureMsg())
	}
	if run.ran("Derive one S3 identity") {
		t.Error("an identity was derived although the apply was refused")
	}
}

// ---- one definition (AGENTS.md 5.10) ----

// A task or play-level block, with the keys that hold its own tasks removed, so
// what is scanned is what that one task says.
func s3ResolutionTaskTexts(t *testing.T, node any, file string, out *[]s3TaskText) {
	t.Helper()
	switch v := node.(type) {
	case []any:
		for _, item := range v {
			s3ResolutionTaskTexts(t, item, file, out)
		}
	case map[string]any:
		children := []string{"block", "rescue", "always", "pre_tasks", "tasks", "post_tasks", "handlers"}
		own := map[string]any{}
		for k, val := range v {
			own[k] = val
		}
		for _, k := range children {
			delete(own, k)
		}
		name, _ := v["name"].(string)
		_, hasBlock := v["block"]
		if name != "" || hasBlock {
			body, err := yaml.Marshal(own)
			if err != nil {
				t.Fatal(err)
			}
			*out = append(*out, s3TaskText{file: file, name: name, text: string(body)})
		}
		for _, k := range children {
			if child, ok := v[k]; ok {
				s3ResolutionTaskTexts(t, child, file, out)
			}
		}
	}
}

type s3TaskText struct{ file, name, text string }

var (
	s3SelfhostedRe = regexp.MustCompile(`(select|reject)attr\('selfhosted'`)
	s3GroupRe      = regexp.MustCompile(`groups(\.get\(|\[)\s*['"]seaweedfs-s3`)
	s3SubstringRe  = regexp.MustCompile(`\b(_alias|restic_s3_alias|thanos_s3_alias|restic_repo_alias)\s+(not\s+)?in\s`)
)

// s3GroupAllowlist: the tasks outside the resolver that read the seaweedfs-s3
// group, and why none of them decides "which server is this member on".
var s3GroupAllowlist = map[string]string{
	"prometheus-apply.yml|Step: Ensure Thanos S3 bucket exists on the SeaweedFS host (idempotent)":               "delegation target of a bucket create (not covered: single-server assumption, base behavior)",
	"thanos-query-apply.yml|Step: Ensure Thanos S3 bucket exists on the SeaweedFS host (idempotent)":             "delegation target of a bucket create (not covered: single-server assumption, base behavior)",
	"restic-backup-apply.yml|Step 2b: Ensure every destination bucket exists on the SeaweedFS host (idempotent)": "delegation target of a bucket create (D10, not covered)",
	"restic-backup-apply.yml|Auto-detect backup destination host from this inventory's seaweedfs-s3 group":       "the same first-seaweedfs-s3-host default as the resolver's store_host when no target is set",
}

// s3StoreResolutionProblems scans task texts for a decision about "which S3
// server" made outside the resolver: a selfhosted filter that does not read
// store_host, the seaweedfs-s3 group read outside the allowlist, or an `alias in`
// substring test.
func s3StoreResolutionProblems(tasks []s3TaskText) []string {
	var problems []string
	for _, tk := range tasks {
		base := filepath.Base(tk.file)
		where := fmt.Sprintf("%s: %q", tk.file, tk.name)
		if base == "restic-repositories.yml" {
			continue
		}
		if s3SelfhostedRe.MatchString(tk.text) && !strings.Contains(tk.text, "store_host") {
			problems = append(problems, where+" filters members by `selfhosted` without reading store_host (is this member on THIS gateway?)")
		}
		if s3GroupRe.MatchString(tk.text) {
			if _, ok := s3GroupAllowlist[base+"|"+tk.name]; !ok {
				problems = append(problems, where+" reads the seaweedfs-s3 group outside the resolver; resolve through restic_repo_members.store_host / restic_repo_s3_names")
			}
		}
		if s3SubstringRe.MatchString(tk.text) {
			problems = append(problems, where+" tests the alias by substring (`alias in …`); use restic_repo_members.selfhosted (url_host equality)")
		}
	}
	return problems
}

func TestRegression_S3StoreResolutionIsOneDefinition(t *testing.T) {
	var tasks []s3TaskText
	seen := map[string]bool{}
	err := filepath.Walk("../../playbooks/apply", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".yml") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil // a non-playbook yaml (a template) is not scanned
		}
		before := len(tasks)
		s3ResolutionTaskTexts(t, doc, path, &tasks)
		for _, tk := range tasks[before:] {
			seen[filepath.Base(tk.file)+"|"+tk.name] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s3StoreResolutionProblems(tasks) {
		t.Error(p)
	}
	// An allowlist entry for a task that no longer reads the group is stale.
	for key := range s3GroupAllowlist {
		if !seen[key] {
			t.Errorf("allowlist entry %q names a task that no longer exists", key)
			continue
		}
		var hit bool
		for _, tk := range tasks {
			if filepath.Base(tk.file)+"|"+tk.name == key && s3GroupRe.MatchString(tk.text) {
				hit = true
			}
		}
		if !hit {
			t.Errorf("allowlist entry %q no longer reads the seaweedfs-s3 group: remove it", key)
		}
	}
	// The consumers of the resolver are scanned at all (a walk that finds nothing passes).
	for _, want := range []string{"seaweedfs-s3-apply.yml|Decide the S3 identity mode", "seaweedfs-s3-consumers.yml|S3 consumers — restic-backup members that reach this server without the alias"} {
		if !seen[want] {
			t.Errorf("the scan did not reach %q", want)
		}
	}
}

// The negative control: each way to decide the question outside the resolver is
// found, and the resolver's own readers are not flagged.
func TestS3StoreResolutionCheckFires(t *testing.T) {
	clean := []s3TaskText{
		{"x/seaweedfs-s3-apply.yml", "ok", "set_fact: {a: \"{{ restic_repo_members | selectattr('selfhosted') | selectattr('store_host', 'equalto', inventory_hostname) | list }}\"}"},
		{"x/tasks/restic-repositories.yml", "the resolver", "set_fact: {a: \"{{ groups['seaweedfs-s3'][0] }} {{ x | selectattr('selfhosted') }} {{ _alias in _repo }}\"}"},
	}
	if p := s3StoreResolutionProblems(clean); len(p) != 0 {
		t.Fatalf("clean tasks flagged: %v", p)
	}
	for _, tc := range []struct{ name, text, want string }{
		{"identities from every self-hosted member", "set_fact: {a: \"{{ restic_repo_members | selectattr('selfhosted') | map(attribute='host') | list }}\"}", "store_host"},
		{"rejectattr of selfhosted", "set_fact: {a: \"{{ restic_repo_members | rejectattr('selfhosted') | list }}\"}", "store_host"},
		{"the seaweedfs-s3 group read", "set_fact: {a: \"{{ groups['seaweedfs-s3'] | first }}\"}", "seaweedfs-s3 group"},
		{"the group via groups.get", "when: groups.get('seaweedfs-s3', []) | length > 0", "seaweedfs-s3 group"},
		{"the alias as a substring", "when: restic_s3_alias in restic_repository_effective", "substring"},
		{"the alias as a substring, negated", "assert: {that: [\"_alias not in _repo\"]}", "substring"},
	} {
		got := s3StoreResolutionProblems([]s3TaskText{{"x/some-apply.yml", "task", tc.text}})
		if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), tc.want) {
			t.Errorf("%s went unnoticed: %v", tc.name, got)
		}
	}
}

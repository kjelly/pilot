package spec

import (
	"slices"
	"strings"
	"testing"
)

// Issue #473 PR 2, merge-gate round 5. A repository's identity is
// (scheme, canonical authority, path exactly as written) and every operation that
// collapses a set of repositories, keys or scopes must use that one equivalence:
//
//   - repo_key was built by replacing the alias in the WHOLE URL, so a bucket or
//     prefix that spells the alias (or the store's address) was rewritten too and two
//     different repositories got one key (P2-1);
//   - Jinja's unique/sort/groupby are case-insensitive by default, while the members
//     of a repository are selected by case-sensitive equality, so two prefixes (or
//     access key ids) that differ only in case lost one of the two (P2-2).
//
// Everything below drives real ansible-playbook, through the resolver and through
// each reader of it: restic-backup's init grouping, restic-maintenance's grouping,
// and seaweedfs-s3's identities.

// withGateway adds the seaweedfs-s3 host "s3srv" (ansible_host s3ServerAddr).
func withGateway(o *resticRunOpts) {
	o.Groups["seaweedfs-s3"] = []string{"s3srv"}
	setHostVars(o, "s3srv", map[string]any{"ansible_host": s3ServerAddr})
}

func repoURL(addr, bucket, prefix string) string {
	u := "s3:http://" + addr + ":8333/" + bucket
	if prefix != "" {
		u += "/" + prefix
	}
	return u
}

// probeKeys returns the repo_keys of a probe's groups.
func probeKeys(p resolverProbe) []string {
	var keys []string
	for _, g := range p.Groups {
		keys = append(keys, g.RepoKey)
	}
	slices.Sort(keys)
	return keys
}

// T1: only the authority is canonicalised; scheme, port, bucket and prefix are what
// the operator wrote.
func TestRegression_ResticRepoKeyCanonicalizesOnlyTheAuthority(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		vars      map[string]any
		wantKey   string
		wantStore string
	}{
		{"the default alias becomes the store's address", map[string]any{},
			"s3:http://" + s3ServerAddr + ":8333/pilot-restic-backup", "s3:http://" + s3ServerAddr + ":8333"},
		{"a prefix that spells the alias is data, not the alias", map[string]any{"restic_s3_prefix": "s3-backup-server"},
			repoURL(s3ServerAddr, "pilot-restic-backup", "s3-backup-server"), "s3:http://" + s3ServerAddr + ":8333"},
		{"a prefix that spells the store's address is data too", map[string]any{"restic_s3_prefix": s3ServerAddr},
			repoURL(s3ServerAddr, "pilot-restic-backup", s3ServerAddr), "s3:http://" + s3ServerAddr + ":8333"},
		{"a bucket that spells the alias", map[string]any{"restic_s3_bucket": "s3-backup-server"},
			repoURL(s3ServerAddr, "s3-backup-server", ""), "s3:http://" + s3ServerAddr + ":8333"},
		{"an explicit https repository keeps its scheme, port and the case of its prefix",
			map[string]any{"restic_repository": "s3:https://s3-backup-server:9000/pilot-restic-backup/Mixed/Case"},
			"s3:https://" + s3ServerAddr + ":9000/pilot-restic-backup/Mixed/Case", "s3:https://" + s3ServerAddr + ":9000"},
		{"an explicit repository without a port",
			map[string]any{"restic_repository": "s3:http://s3-backup-server/pilot-restic-backup/p"},
			"s3:http://" + s3ServerAddr + "/pilot-restic-backup/p", "s3:http://" + s3ServerAddr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run, p := resolve(t, func(o *resticRunOpts) {
				// localhost keeps its own bucket, so the layout gate has nothing to say.
				setHostVars(o, "localhost", map[string]any{"restic_s3_bucket": "other-bucket"})
				setHostVars(o, "host-b", tc.vars)
			})
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			m := p.member("host-b")
			if m.RepoKey != tc.wantKey || m.Store != tc.wantStore || !m.Selfhosted || !m.Parsed {
				t.Errorf("repo_key=%q store=%q, want %q and %q (%+v)", m.RepoKey, m.Store, tc.wantKey, tc.wantStore, m)
			}
		})
	}
}

// T2: two valid repositories whose bucket or prefix is spelled like the alias or the
// gateway's address are two repositories: two groups, two inits, two buckets, and G1
// accepts their different passwords. The same repository written two ways with
// different passwords is still refused.
func TestRegression_ResticAliasSpelledPathsAreSeparateRepositories(t *testing.T) {
	t.Parallel()
	pwA, pwB := randHex(t), randHex(t)
	cases := []struct {
		name       string
		local, b   map[string]any
		wantBucket []string
	}{
		{"prefix: the alias against the address",
			map[string]any{"restic_s3_prefix": "s3-backup-server", "restic_password": pwA},
			map[string]any{"restic_s3_prefix": s3ServerAddr, "restic_password": pwB},
			[]string{"pilot-restic-backup"}},
		{"bucket: the alias against the address",
			map[string]any{"restic_s3_bucket": "s3-backup-server", "restic_password": pwA},
			map[string]any{"restic_s3_bucket": s3ServerAddr, "restic_password": pwB},
			[]string{s3ServerAddr, "s3-backup-server"}},
	}
	for _, tc := range cases {
		t.Run("the resolver: "+tc.name, func(t *testing.T) {
			t.Parallel()
			run, p := resolve(t, func(o *resticRunOpts) {
				delete(o.Extra, "restic_password") // an extra var would hide the per-host passwords
				setHostVars(o, "localhost", tc.local)
				setHostVars(o, "host-b", tc.b)
			})
			if run.Failed() {
				t.Fatalf("two valid repositories with two passwords must not be refused: %s\n%s", run.failureMsg(), run.Raw)
			}
			if keys := probeKeys(p); len(keys) != 2 || keys[0] == keys[1] {
				t.Fatalf("two repositories, two keys: %v", keys)
			}
		})
		t.Run("restic-backup's init grouping: "+tc.name, func(t *testing.T) {
			t.Parallel()
			c := coverage(t, func(o *resticRunOpts) {
				withGateway(o)
				setHostVars(o, "localhost", tc.local)
				setHostVars(o, "host-b", tc.b)
				setHostVars(o, "host-c", tc.local)
			}, "restic-backup")
			if len(c.Groups) != 2 {
				t.Fatalf("two repositories, two inits: %+v", c.Groups)
			}
			var inits []string
			for _, g := range c.Groups {
				inits = append(inits, g.InitHost)
			}
			slices.Sort(inits)
			if inits[0] == inits[1] || inits[0] == "" {
				t.Errorf("each repository is initialized from a member of its own: %v", inits)
			}
			if !slices.Equal(c.Buckets, tc.wantBucket) {
				t.Errorf("buckets to create = %v, want %v", c.Buckets, tc.wantBucket)
			}
		})
	}
	t.Run("the same repository written two ways with two passwords is refused", func(t *testing.T) {
		t.Parallel()
		run, _ := resolve(t, func(o *resticRunOpts) {
			delete(o.Extra, "restic_password")
			setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "data", "restic_password": pwA})
			setHostVars(o, "host-b", map[string]any{"restic_repository": repoURL(s3ServerAddr, "pilot-restic-backup", "data"), "restic_password": pwB})
		})
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_password_mismatch)") {
			t.Fatalf("one repository, two passwords: want FATAL(restic_password_mismatch), failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
	t.Run("the same repository written two ways with one password is one group", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) {
			delete(o.Extra, "restic_password")
			setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "data", "restic_password": pwA})
			setHostVars(o, "host-b", map[string]any{"restic_repository": repoURL(s3ServerAddr, "pilot-restic-backup", "data"), "restic_password": pwA})
		})
		if run.Failed() || len(p.Groups) != 1 {
			t.Fatalf("failed=%v groups=%+v: %s", run.Failed(), p.Groups, run.failureMsg())
		}
	})
}

// maintenancePerRepo is restic-maintenance on `host`, four members in two repositories,
// the repository of each member given by its prefix; the seaweedfs-s3 host is s3srv.
func maintenancePerRepo(h *resticHarness, host string, prefix map[string]string) resticRunOpts {
	o := resticMaintenanceOpts(h)
	o.Host = host
	o.Groups = map[string][]string{
		"restic-backup":     {"localhost", "alpha-2", "maint-b", "beta-2"},
		"restic-maintainer": {"localhost", "maint-b"},
		"seaweedfs-s3":      {"s3srv"},
	}
	o.HostVars = map[string]map[string]any{"s3srv": {"ansible_host": s3ServerAddr}}
	for member, p := range prefix {
		setHostVars(&o, member, map[string]any{"restic_s3_prefix": p})
	}
	return o
}

// assertEachMaintainerPrunesItsOwn runs both maintainers of a two-repository inventory.
func assertEachMaintainerPrunesItsOwn(t *testing.T, prefix map[string]string) {
	t.Helper()
	for _, tc := range []struct {
		maintainer, own string
		foreign         []string
	}{
		{"localhost", "alpha-2", []string{"maint-b", "beta-2"}},
		{"maint-b", "beta-2", []string{"localhost", "alpha-2"}},
	} {
		h := newResticHarness(t)
		run := h.run(maintenancePerRepo(h, tc.maintainer, prefix))
		if run.Failed() {
			t.Fatalf("%s: one maintainer per repository must pass: %s\n%s", tc.maintainer, run.failureMsg(), run.Raw)
		}
		script, ok := h.read("usr/local/bin/pilot-restic-maintenance.sh")
		if !ok {
			t.Fatalf("%s: no maintenance script", tc.maintainer)
		}
		for _, want := range []string{"--host " + tc.maintainer + " ", "--host " + tc.own + " "} {
			if !strings.Contains(script, want) {
				t.Errorf("%s must prune %q:\n%s", tc.maintainer, want, script)
			}
		}
		for _, other := range tc.foreign {
			if strings.Contains(script, "--host "+other+" ") {
				t.Errorf("%s must not prune %s, a member of the other repository:\n%s", tc.maintainer, other, script)
			}
		}
		if n := strings.Count(script, "restic prune"); n != 1 {
			t.Errorf("%s: one prune of its own repository, got %d", tc.maintainer, n)
		}
	}
}

// T3: restic-maintenance groups by the same key, so two repositories whose prefixes
// spell the alias and the address each get a maintainer.
func TestRegression_ResticMaintainerPerRepositoryWithAliasSpelledPaths(t *testing.T) {
	t.Parallel()
	assertEachMaintainerPrunesItsOwn(t, map[string]string{
		"localhost": "s3-backup-server", "alpha-2": "s3-backup-server",
		"maint-b": s3ServerAddr, "beta-2": s3ServerAddr,
	})
}

// T4: prefixes that differ only in case are different S3 repositories (S3 keys are
// case-sensitive): two groups, two inits, a maintainer each, and the G2 layout check
// compares them case-sensitively too.
func TestRegression_ResticCaseDistinctPrefixesAreSeparateRepositories(t *testing.T) {
	t.Parallel()
	t.Run("the resolver: two groups, each with its own member", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) {
			setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "Workbench"})
			setHostVars(o, "host-b", map[string]any{"restic_s3_prefix": "workbench"})
		})
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		if len(p.Groups) != 2 {
			t.Fatalf("Workbench and workbench are two repositories: %+v", p.Groups)
		}
		for _, g := range p.Groups {
			if len(g.Hosts) != 1 {
				t.Errorf("each repository has exactly its own member: %+v", g)
			}
		}
		if a, b := p.member("localhost"), p.member("host-b"); a.RepoKey == b.RepoKey || a.Prefix != "Workbench" || b.Prefix != "workbench" {
			t.Errorf("the prefix is kept as written: %+v %+v", a, b)
		}
	})
	t.Run("restic-backup's init grouping", func(t *testing.T) {
		t.Parallel()
		c := coverage(t, func(o *resticRunOpts) {
			setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "Workbench"})
			setHostVars(o, "host-b", map[string]any{"restic_s3_prefix": "workbench"})
			setHostVars(o, "host-c", map[string]any{"restic_s3_prefix": "workbench"})
		}, "restic-backup")
		if len(c.Groups) != 2 {
			t.Fatalf("two repositories, two inits: %+v", c.Groups)
		}
		for _, g := range c.Groups {
			if g.InitHost == "" {
				t.Errorf("a repository without an init host: %+v", g)
			}
		}
	})
	t.Run("restic-maintenance: a maintainer per repository", func(t *testing.T) {
		t.Parallel()
		assertEachMaintainerPrunesItsOwn(t, map[string]string{
			"localhost": "Workbench", "alpha-2": "Workbench", "maint-b": "workbench", "beta-2": "workbench",
		})
	})
	t.Run("G2 compares the paths case-sensitively", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name         string
			local, b     string
			wantConflict bool
		}{
			{"Data against Data/x: one reaches the other", "Data", "Data/x", true},
			{"Data against data/x: another repository, not inside Data", "Data", "data/x", false},
			{"data/x against Data: not inside either", "data/x", "Data", false},
		} {
			run, _ := resolve(t, func(o *resticRunOpts) {
				setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": tc.local})
				setHostVars(o, "host-b", map[string]any{"restic_s3_prefix": tc.b})
			})
			if tc.wantConflict != (run.Failed() && strings.Contains(run.failureMsg(), "FATAL(restic_repository_layout)")) {
				t.Errorf("%s: want conflict=%v, failed=%v %q", tc.name, tc.wantConflict, run.Failed(), run.failureMsg())
			}
			if !tc.wantConflict && run.Failed() {
				t.Errorf("%s: this layout is valid: %s", tc.name, run.failureMsg())
			}
		}
	})
}

// T5: the S3 identities. Case-distinct scopes and case-distinct access key ids are
// different, however they are collected.
func TestRegression_SeaweedS3CaseDistinctScopesAndKeys(t *testing.T) {
	t.Parallel()
	x := randHex(t)
	s1, s2 := randHex(t), randHex(t)
	t.Run("two repositories whose prefixes differ in case, one key each: each key reaches its own", func(t *testing.T) {
		t.Parallel()
		k1, k2 := "k1-"+randHex(t), "k2-"+randHex(t)
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "Data", key: k1, secret: s1}, {host: "host-b", prefix: "data", key: k2, secret: s2}}
		if run := h.run(s3Opts(h, members, nil)); run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		cfg, raw := readS3Config(t, h)
		for _, tc := range []struct{ key, scope string }{{k1, "pilot-restic-backup/Data/*"}, {k2, "pilot-restic-backup/data/*"}} {
			id, ok := identityByKey(cfg, tc.key)
			if !ok || !slices.Equal(id.Actions, scopedActions(tc.scope)) {
				t.Errorf("want exactly %v for its key, got %+v\n%s", scopedActions(tc.scope), id, raw)
			}
		}
	})
	t.Run("one key over two repositories whose prefixes differ in case: both scopes, and the warning", func(t *testing.T) {
		t.Parallel()
		k := "k-" + randHex(t)
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "Data", key: k, secret: s1}, {host: "host-b", prefix: "data", key: k, secret: s1}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		cfg, raw := readS3Config(t, h)
		id, ok := identityByKey(cfg, k)
		if want := scopedActions("pilot-restic-backup/Data/*", "pilot-restic-backup/data/*"); !ok || len(credentialIdentities(cfg)) != 1 || !slices.Equal(id.Actions, want) {
			t.Fatalf("one identity with both scopes, want %v:\n%s", want, raw)
		}
		requireOneMarker(t, cfg, raw)
		if !strings.Contains(run.messages(), "WARN(restic_shared_key_across_repositories)") {
			t.Errorf("a key over two repositories is warned about, however the prefixes are spelled:\n%s", run.messages())
		}
	})
	t.Run("two access key ids that differ in case are two identities", func(t *testing.T) {
		t.Parallel()
		ka, kb := "Ab"+x, "ab"+x
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "a", key: ka, secret: s1}, {host: "host-b", prefix: "b", key: kb, secret: s2}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		cfg, raw := readS3Config(t, h)
		if len(credentialIdentities(cfg)) != 2 {
			t.Fatalf("two key ids, two identities:\n%s", raw)
		}
		requireOneMarker(t, cfg, raw)
		for _, tc := range []struct{ key, secret, scope string }{{ka, s1, "pilot-restic-backup/a/*"}, {kb, s2, "pilot-restic-backup/b/*"}} {
			id, ok := identityByKey(cfg, tc.key)
			if !ok || id.Credentials[0].SecretKey != tc.secret || !slices.Equal(id.Actions, scopedActions(tc.scope)) {
				t.Errorf("key %q: want its own secret and exactly %v, got %+v", tc.key, scopedActions(tc.scope), id)
			}
		}
	})
	t.Run("two key ids that differ in case, each over two repositories: the warning covers both keys", func(t *testing.T) {
		t.Parallel()
		ka, kb := "Ab"+x, "ab"+x
		h := newResticHarness(t)
		members := []s3Member{
			{host: "host-a", prefix: "p1", key: ka, secret: s1}, {host: "host-b", prefix: "p2", key: ka, secret: s1},
			{host: "host-c", prefix: "p3", key: kb, secret: s2}, {host: "host-d", prefix: "p4", key: kb, secret: s2},
		}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		msgs := run.messages()
		if !strings.Contains(msgs, "WARN(restic_shared_key_across_repositories)") {
			t.Fatalf("no warning:\n%s", msgs)
		}
		for _, host := range []string{"host-a, host-b", "host-c, host-d"} {
			if !strings.Contains(msgs, host) {
				t.Errorf("the warning must name %q (a key that differs only in case is another key):\n%s", host, msgs)
			}
		}
	})
	t.Run("G4: key ids that differ in case with different secrets are not one key", func(t *testing.T) {
		t.Parallel()
		ka, kb := "Ab"+x, "ab"+x
		h := newResticHarness(t)
		o := resticMaintenanceOpts(h)
		setHostVars(&o, "localhost", map[string]any{"restic_s3_prefix": "a", "restic_aws_access_key_id": ka, "restic_aws_secret_access_key": s1})
		setHostVars(&o, "host-b", map[string]any{"restic_s3_prefix": "b", "restic_aws_access_key_id": kb, "restic_aws_secret_access_key": s2})
		if run := h.run(o); run.Failed() {
			t.Fatalf("two different key ids must not trip G4: %s\n%s", run.failureMsg(), run.Raw)
		}
		// The control: the very same key id with two secrets still does.
		h2 := newResticHarness(t)
		o2 := resticMaintenanceOpts(h2)
		setHostVars(&o2, "localhost", map[string]any{"restic_s3_prefix": "a", "restic_aws_access_key_id": ka, "restic_aws_secret_access_key": s1})
		setHostVars(&o2, "host-b", map[string]any{"restic_s3_prefix": "b", "restic_aws_access_key_id": ka, "restic_aws_secret_access_key": s2})
		if run := h2.run(o2); !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_s3_key_mismatch)") {
			t.Fatalf("one key id, two secrets: want FATAL(restic_s3_key_mismatch), failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
}

// T6: the host of a URL is case-insensitive and an IPv6 literal is bracketed; the
// path is case-sensitive and never touched.
func TestRegression_ResticAuthorityCaseAndBracketsAreCanonical(t *testing.T) {
	t.Parallel()
	ext := func(url string) map[string]any { return map[string]any{"restic_repository": url} }
	t.Run("the host's case merges two spellings of one repository", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) {
			setHostVars(o, "localhost", ext("s3:http://s3.example.com:9000/bkt/p"))
			setHostVars(o, "host-b", ext("s3:http://S3.Example.COM:9000/bkt/p"))
		})
		if run.Failed() || len(p.Groups) != 1 {
			t.Fatalf("one repository: failed=%v groups=%+v %s", run.Failed(), p.Groups, run.failureMsg())
		}
		if got := p.member("host-b").RepoKey; got != "s3:http://s3.example.com:9000/bkt/p" {
			t.Errorf("repo_key = %q, want the lower-cased host and the path as written", got)
		}
	})
	t.Run("the path's case keeps two repositories apart", func(t *testing.T) {
		t.Parallel()
		_, p := resolve(t, func(o *resticRunOpts) {
			setHostVars(o, "localhost", ext("s3:http://s3.example.com:9000/bkt/P"))
			setHostVars(o, "host-b", ext("s3:http://S3.EXAMPLE.COM:9000/bkt/p"))
		})
		if len(p.Groups) != 2 {
			t.Fatalf("bkt/P and bkt/p are two repositories: %+v", p.Groups)
		}
	})
	t.Run("IPv6: brackets stay, so a port and an address do not collide", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) {
			// [2001:db8::1]:9000 is a host and a port; [2001:db8::1:9000] is another host.
			setHostVars(o, "localhost", ext("s3:http://[2001:db8::1]:9000/bkt"))
			setHostVars(o, "host-b", ext("s3:http://[2001:db8::1:9000]/bkt"))
		})
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		if len(p.Groups) != 2 {
			t.Fatalf("two different servers: %+v", p.Groups)
		}
		if got := p.member("localhost").RepoKey; got != "s3:http://[2001:db8::1]:9000/bkt" {
			t.Errorf("repo_key = %q, the brackets are part of the authority", got)
		}
		if got := p.member("host-b").RepoKey; got != "s3:http://[2001:db8::1:9000]/bkt" {
			t.Errorf("repo_key = %q", got)
		}
	})
	t.Run("a gateway with an IPv6 address: the key is a valid URL", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) { setHostVars(o, "s3srv", map[string]any{"ansible_host": "2001:DB8::5"}) })
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		m := p.member("host-b")
		if m.RepoKey != "s3:http://[2001:db8::5]:8333/pilot-restic-backup" || m.Store != "s3:http://[2001:db8::5]:8333" {
			t.Errorf("repo_key=%q store=%q", m.RepoKey, m.Store)
		}
	})
	t.Run("a target that names no host is lower-cased too", func(t *testing.T) {
		t.Parallel()
		run, p := resolve(t, func(o *resticRunOpts) {
			setHostVars(o, "host-b", map[string]any{"restic_s3_target_host": "Elsewhere.Example.ORG"})
		})
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		if got := p.member("host-b").RepoKey; got != "s3:http://elsewhere.example.org:8333/pilot-restic-backup" {
			t.Errorf("repo_key = %q", got)
		}
	})
	t.Run("an alias spelled in capitals is still refused (it is not the alias)", func(t *testing.T) {
		t.Parallel()
		run, _ := resolve(t, func(o *resticRunOpts) {
			setHostVars(o, "host-b", ext("s3:http://S3-Backup-Server:8333/bkt/p"))
		})
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_repository_unparsable)") {
			t.Fatalf("want FATAL(restic_repository_unparsable), failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
}

// T7: inventory host names that differ only in case are two members.
func TestRegression_ResticResolverListsCaseDistinctInventoryNames(t *testing.T) {
	t.Parallel()
	run, p := resolve(t, func(o *resticRunOpts) {
		o.Groups["restic-backup"] = []string{"localhost", "Web1", "web1"}
		setHostVars(o, "Web1", localHostVars())
		setHostVars(o, "web1", localHostVars())
		setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "lh"})
		setHostVars(o, "Web1", map[string]any{"restic_s3_prefix": "upper"})
		setHostVars(o, "web1", map[string]any{"restic_s3_prefix": "lower"})
	})
	if run.Failed() {
		t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
	}
	if len(p.Members) != 3 || p.member("Web1").Prefix != "upper" || p.member("web1").Prefix != "lower" {
		t.Fatalf("Web1 and web1 are two members: %+v", p.Members)
	}
	if len(p.Groups) != 3 {
		t.Errorf("three repositories: %+v", p.Groups)
	}
}

// T8: the default layout keeps its key byte for byte, whichever way the gateway is
// named, except that the key's host is lower-cased (a name in capitals).
func TestRegression_ResticResolverKeyForGatewayNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		gateway string
		vars    map[string]any
		wantKey string
	}{
		{"an inventory name only, in lower case: the old key byte for byte", "gateway-1", map[string]any{}, "s3:http://gateway-1:8333/pilot-restic-backup"},
		{"an inventory name in capitals: the host is lower-cased (the one intended change)", "Gateway-1", map[string]any{}, "s3:http://gateway-1:8333/pilot-restic-backup"},
		{"an ansible_host address: the old key byte for byte", "gateway-1", map[string]any{"ansible_host": "10.1.2.3"}, "s3:http://10.1.2.3:8333/pilot-restic-backup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run, p := resolve(t, func(o *resticRunOpts) {
				o.Groups["seaweedfs-s3"] = []string{tc.gateway}
				delete(o.HostVars, "s3srv")
				o.HostVars[tc.gateway] = tc.vars
			})
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			for _, host := range []string{"localhost", "host-b"} {
				if got := p.member(host).RepoKey; got != tc.wantKey {
					t.Errorf("%s: repo_key = %q, want %q", host, got, tc.wantKey)
				}
			}
			if len(p.Groups) != 1 {
				t.Errorf("one shared repository: %+v", p.Groups)
			}
		})
	}
}

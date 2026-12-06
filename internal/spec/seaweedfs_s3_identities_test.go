package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #473, PR 2: seaweedfs-s3-apply.yml derives its S3 identities from the
// restic-backup members. A deployment where every member uses one credential and
// a bucket root keeps the single `pilot` Admin identity byte for byte; anything
// else (a prefix per host, or more than one credential) gets one identity per
// access key id, limited to the bucket or bucket/prefix/* of the members that use
// it, with no Admin. These tests run the production tasks with real
// ansible-playbook; every value is generated per run.

// legacyS3JSON is what the pre-#473 render task wrote for one credential. The
// production template is unchanged by PR 2, so this is the byte-for-byte promise.
const legacyS3JSON = `{
  "identities": [
    {
      "name": "pilot",
      "credentials": [
        {
          "accessKey": "%s",
          "secretKey": "%s"
        }
      ],
      "actions": [
        "Admin",
        "Read",
        "Write"
      ]
    }
  ]
}
`

type s3Identity struct {
	Name        string `json:"name"`
	Credentials []struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	} `json:"credentials"`
	Actions []string `json:"actions"`
}

type s3Config struct {
	Identities []s3Identity `json:"identities"`
}

// s3Member is one restic-backup member's own variables.
type s3Member struct {
	host, prefix, bucket, key, secret string
}

func (m s3Member) vars() map[string]any {
	v := map[string]any{}
	if m.prefix != "" {
		v["restic_s3_prefix"] = m.prefix
	}
	if m.bucket != "" {
		v["restic_s3_bucket"] = m.bucket
	}
	if m.key != "" {
		v["restic_aws_access_key_id"] = m.key
		v["restic_aws_secret_access_key"] = m.secret
	}
	return v
}

// s3Opts builds a run of the production identity tasks: the S3 host is localhost,
// the members are the restic-backup group (in the given order).
func s3Opts(h *resticHarness, members []s3Member, seaweedHostVars map[string]any) resticRunOpts {
	_ = os.MkdirAll(h.p("etc/seaweedfs"), 0o755)
	hostNames := make([]string, 0, len(members))
	hv := map[string]map[string]any{}
	for _, m := range members {
		hostNames = append(hostNames, m.host)
		hv[m.host] = m.vars()
	}
	if len(seaweedHostVars) > 0 {
		hv["localhost"] = seaweedHostVars
	}
	return resticRunOpts{
		Playbook: "seaweedfs-s3-apply.yml",
		Groups:   map[string][]string{"seaweedfs-s3": {"localhost"}, "restic-backup": hostNames},
		HostVars: hv,
		Extra:    map[string]any{"seaweedfs_s3_config_path": h.p("etc/seaweedfs/s3.json")},
		OnlyTasks: []string{
			"Resolve which restic-backup members use this S3 server",
			"Reset the S3 identity state",
			"Find the s3.json this host serves",
			"Read the s3.json this host serves",
			"Parse the identity names of a marked s3.json",
			"Gate: a marked s3.json must be readable",
			"Decide whether pilot manages that s3.json per repository",
			"Decide the S3 identity mode",
			"Gate: per-repository mode needs every self-hosted member placed",
			"Find the other services that use this S3 server",
			"Gate: a member placed on another gateway",
			"Gate: per-repository mode must not take access away from another S3 user",
			"Derive one S3 identity per access key id",
			"Gate: per-repository mode has at least one credential",
			"Warn: this host stays in per-repository mode",
			"Find access keys that are shared across repositories",
			"Warn: an S3 access key is shared across different repositories",
			"Resolve the buckets the members need",
			"SeaweedFS — render s3.json credentials",
			"SeaweedFS — render s3.json with one limited identity",
			"ZZ cached facts",
			"ZZ probe",
		},
		Transform: func(play map[string]any) {
			// The container owns the file as uid 1000; the test cannot chown.
			var strip func([]any)
			strip = func(tasks []any) {
				for _, task := range tasks {
					m, _ := task.(map[string]any)
					if copyArgs, ok := m["ansible.builtin.copy"].(map[string]any); ok {
						delete(copyArgs, "owner")
						delete(copyArgs, "group")
					}
					if block, ok := m["block"].([]any); ok {
						strip(block)
					}
				}
			}
			for _, key := range []string{"pre_tasks", "tasks"} {
				if tasks, ok := play[key].([]any); ok {
					strip(tasks)
				}
			}
			// What the play reads from a bare ansible_all_ipv4_addresses BEFORE the gate
			// refreshes anything: the fact cache's, when a cache is on. (The gate's own
			// setup run replaces it for the rest of the play.)
			pre, _ := play["pre_tasks"].([]any)
			play["pre_tasks"] = append([]any{map[string]any{
				"name":                  "ZZ cached facts",
				"ansible.builtin.debug": map[string]any{"msg": "CACHEDV4={{ ansible_all_ipv4_addresses | default([]) | to_json }}"},
			}}, pre...)
			tasks := play["tasks"].([]any)
			play["tasks"] = append(tasks, map[string]any{
				"name":                  "ZZ probe the identity facts",
				"ansible.builtin.debug": map[string]any{"msg": "S3FACTS={{ {'mode': seaweedfs_s3_mode, 'buckets': seaweedfs_s3_member_buckets, 'names': (seaweedfs_s3_server_names | default([])), 'local': (seaweedfs_s3_local_hosts | default([])), 'uncertain': (seaweedfs_s3_uncertain_hosts | default([])), 'fresh': ((seaweedfs_s3_name_facts | default({})).ansible_facts | default({}))} | to_json }}"},
			})
		},
	}
}

type s3Facts struct {
	Mode      string   `json:"mode"`
	Buckets   []string `json:"buckets"`
	Names     []string `json:"names"`
	Local     []string `json:"local"`
	Uncertain []string `json:"uncertain"`
	// Fresh is the registered result of the gate's own network read.
	Fresh struct {
		V4       []string `json:"ansible_all_ipv4_addresses"`
		V6       []string `json:"ansible_all_ipv6_addresses"`
		FQDN     string   `json:"ansible_fqdn"`
		Hostname string   `json:"ansible_hostname"`
	} `json:"fresh"`
}

func readS3Config(t *testing.T, h *resticHarness) (s3Config, string) {
	t.Helper()
	raw, ok := h.read("etc/seaweedfs/s3.json")
	if !ok {
		t.Fatal("s3.json was not written")
	}
	var cfg s3Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("s3.json is not valid JSON (%v):\n%s", err, raw)
	}
	return cfg, raw
}

// readCachedV4 is the bare ansible_all_ipv4_addresses the play saw before the
// gate's own network read: the fact cache's value when a cache is on.
func readCachedV4(t *testing.T, run resticRun) []string {
	t.Helper()
	task, ok := run.task("ZZ cached facts")
	if !ok {
		t.Fatalf("cached-facts probe did not run:\n%s", run.Raw)
	}
	_, after, _ := strings.Cut(task.Msg, "CACHEDV4=")
	var v []string
	if err := json.Unmarshal([]byte(after), &v); err != nil {
		t.Fatalf("parse %q: %v", after, err)
	}
	return v
}

func readS3Facts(t *testing.T, run resticRun) s3Facts {
	t.Helper()
	task, ok := run.task("ZZ probe")
	if !ok {
		t.Fatalf("probe did not run:\n%s", run.Raw)
	}
	_, after, _ := strings.Cut(task.Msg, "S3FACTS=")
	var f s3Facts
	if err := json.Unmarshal([]byte(after), &f); err != nil {
		t.Fatalf("parse %q: %v", after, err)
	}
	return f
}

func identityName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "restic-" + hex.EncodeToString(sum[:])[:8]
}

func identityByKey(cfg s3Config, key string) (s3Identity, bool) {
	for _, id := range cfg.Identities {
		for _, c := range id.Credentials {
			if c.AccessKey == key {
				return id, true
			}
		}
	}
	return s3Identity{}, false
}

// s3ManagedMarker is the name of the marker identity, read from the playbook's
// play vars: the tests never carry a second copy of the literal (AGENTS.md 5.7).
func s3ManagedMarker(t *testing.T) string {
	t.Helper()
	vars, _ := loadFirstPlay(t, "seaweedfs-s3-apply.yml")["vars"].(map[string]any)
	marker, _ := vars["seaweedfs_s3_managed_marker"].(string)
	if marker == "" {
		t.Fatal("seaweedfs_s3_managed_marker is not a play var of seaweedfs-s3-apply.yml")
	}
	return marker
}

// credentialIdentities are the identities of cfg that carry a credential: the
// ones that can authenticate. The marker identity is not one of them.
func credentialIdentities(cfg s3Config) []s3Identity {
	var out []s3Identity
	for _, id := range cfg.Identities {
		if len(id.Credentials) > 0 {
			out = append(out, id)
		}
	}
	return out
}

// requireOneMarker asserts the file has exactly one marker identity and that it
// grants nothing: no credential and no action (so authentication stays on and
// nobody can use it).
func requireOneMarker(t *testing.T, cfg s3Config, raw string) {
	t.Helper()
	marker := s3ManagedMarker(t)
	n := 0
	for _, id := range cfg.Identities {
		if id.Name != marker {
			continue
		}
		n++
		if len(id.Credentials) != 0 || len(id.Actions) != 0 {
			t.Errorf("the marker identity must carry no credential and no action:\n%s", raw)
		}
	}
	if n != 1 {
		t.Errorf("want exactly one marker identity, got %d:\n%s", n, raw)
	}
}

func scopedActions(scopes ...string) []string {
	var out []string
	for _, verb := range []string{"List", "Read", "Write"} {
		for _, s := range scopes {
			out = append(out, verb+":"+s)
		}
	}
	slices.Sort(out)
	return out
}

func TestRegression_SeaweedS3LegacyKeepsTheSingleAdminIdentity(t *testing.T) {
	t.Parallel()
	key, secret := randHex(t), randHex(t)
	other, otherSecret := randHex(t), randHex(t)
	for _, tc := range []struct {
		name    string
		members []s3Member
		seaweed map[string]any
		wantKey string // the credential the legacy template renders (this host's own)
		wantSec string
	}{
		{"every member and the S3 host use one credential at a bucket root",
			[]s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-b", key: key, secret: secret}},
			map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}, key, secret},
		{"only the S3 host carries a credential (members get it elsewhere)",
			[]s3Member{{host: "host-a"}, {host: "host-b"}},
			map[string]any{"restic_aws_access_key_id": other, "restic_aws_secret_access_key": otherSecret}, other, otherSecret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			run := h.run(s3Opts(h, tc.members, tc.seaweed))
			if run.Failed() {
				t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			if f := readS3Facts(t, run); f.Mode != "legacy" {
				t.Fatalf("one credential at a bucket root keeps the legacy mode, got %q", f.Mode)
			}
			_, raw := readS3Config(t, h)
			if want := fmt.Sprintf(legacyS3JSON, tc.wantKey, tc.wantSec); raw != want {
				t.Fatalf("the legacy file must be byte-identical to what the single pilot identity always was.\nwant:\n%s\ngot:\n%s", want, raw)
			}
			if again := h.run(s3Opts(h, tc.members, tc.seaweed)); again.Failed() || again.anyChanged() {
				t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
			}
		})
	}
}

func TestRegression_SeaweedS3PerRepositoryIdentitiesAreScoped(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	own, ownSecret := randHex(t), randHex(t)

	t.Run("a prefix per host: one identity per key, limited to its prefix, no Admin", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "ipa-1", key: k1, secret: s1}, {host: "host-b", prefix: "ipa-2", key: k2, secret: s2}}
		// The S3 host's own credential is not a member's: it gets no identity.
		seaweed := map[string]any{"restic_aws_access_key_id": own, "restic_aws_secret_access_key": ownSecret}
		run := h.run(s3Opts(h, members, seaweed))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if f := readS3Facts(t, run); f.Mode != "per-repository" || strings.Join(f.Buckets, ",") != "pilot-restic-backup" {
			t.Fatalf("mode/buckets: %+v", f)
		}
		cfg, raw := readS3Config(t, h)
		if n := len(credentialIdentities(cfg)); n != 2 {
			t.Fatalf("want one identity per access key (2), got %d:\n%s", n, raw)
		}
		requireOneMarker(t, cfg, raw)
		for _, tc := range []struct{ key, secret, prefix string }{{k1, s1, "ipa-1"}, {k2, s2, "ipa-2"}} {
			id, ok := identityByKey(cfg, tc.key)
			if !ok {
				t.Fatalf("no identity for the key of %s", tc.prefix)
			}
			if id.Name != identityName(tc.key) || strings.Contains(id.Name, tc.key) {
				t.Errorf("the name is a hash of the key, never the key: %q", id.Name)
			}
			if id.Credentials[0].SecretKey != tc.secret {
				t.Errorf("the secret of %s is not the one the member has", tc.prefix)
			}
			if want := scopedActions("pilot-restic-backup/" + tc.prefix + "/*"); !slices.Equal(id.Actions, want) {
				t.Errorf("%s: actions %v, want exactly %v", tc.prefix, id.Actions, want)
			}
		}
		for _, banned := range []string{"Admin", "Tagging", own, ownSecret} {
			if strings.Contains(raw, banned) {
				t.Errorf("per-repository mode must not grant or carry %q:\n%s", banned, raw)
			}
		}
		if again := h.run(s3Opts(h, members, seaweed)); again.Failed() || again.anyChanged() {
			t.Fatalf("second apply must change nothing (no needless gateway restart): failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})

	t.Run("two buckets, each at its root, with their own keys", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", bucket: "bucket-one", key: k1, secret: s1}, {host: "host-b", bucket: "bucket-two", key: k2, secret: s2}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		f := readS3Facts(t, run)
		if f.Mode != "per-repository" || strings.Join(f.Buckets, ",") != "bucket-one,bucket-two" {
			t.Fatalf("two credentials mean per-repository identities, and the S3 server must create both buckets: %+v", f)
		}
		cfg, _ := readS3Config(t, h)
		for _, tc := range []struct{ key, bucket string }{{k1, "bucket-one"}, {k2, "bucket-two"}} {
			id, ok := identityByKey(cfg, tc.key)
			if !ok || !slices.Equal(id.Actions, scopedActions(tc.bucket)) {
				t.Errorf("%s: want exactly %v, got %+v", tc.bucket, scopedActions(tc.bucket), id)
			}
		}
	})

	t.Run("the order of the members does not change the file", func(t *testing.T) {
		t.Parallel()
		forward := []s3Member{{host: "host-a", prefix: "a", key: k2, secret: s2}, {host: "host-b", prefix: "b", key: k1, secret: s1}, {host: "host-c", prefix: "c", key: k1, secret: s1}}
		reversed := []s3Member{forward[2], forward[1], forward[0]}
		var files []string
		for _, members := range [][]s3Member{forward, reversed} {
			h := newResticHarness(t)
			if run := h.run(s3Opts(h, members, nil)); run.Failed() {
				t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			_, raw := readS3Config(t, h)
			files = append(files, raw)
		}
		if files[0] != files[1] {
			t.Fatalf("an unchanged inventory must render the same bytes whatever the group order:\n%s\n---\n%s", files[0], files[1])
		}
	})

	t.Run("hostile characters in a key or a secret stay data", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		key := `k"1\` + randHex(t)
		secret := `s"2\n$(touch /tmp/should-not-exist)` + "`id`" + randHex(t)
		members := []s3Member{{host: "host-a", prefix: "a", key: key, secret: secret}, {host: "host-b", prefix: "b", key: k2, secret: s2}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		cfg, _ := readS3Config(t, h)
		id, ok := identityByKey(cfg, key)
		if !ok || id.Credentials[0].SecretKey != secret {
			t.Fatalf("the key and secret must round-trip through the JSON unchanged: %+v", id)
		}
	})
}

func TestRegression_SeaweedS3SharedKeyAcrossRepositories(t *testing.T) {
	t.Parallel()
	k, s := randHex(t), randHex(t)
	t.Run("one key over two different repositories: the union, with a warning", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "a", key: k, secret: s}, {host: "host-b", prefix: "b", key: k, secret: s}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() {
			t.Fatalf("a shared key is a warning, not a failure: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !strings.Contains(run.messages(), "WARN(restic_shared_key_across_repositories)") || !strings.Contains(run.messages(), "host-a, host-b") {
			t.Fatalf("the warning must name the hosts:\n%s", run.messages())
		}
		cfg, raw := readS3Config(t, h)
		id, ok := identityByKey(cfg, k)
		if want := scopedActions("pilot-restic-backup/a/*", "pilot-restic-backup/b/*"); !ok || len(credentialIdentities(cfg)) != 1 || !slices.Equal(id.Actions, want) {
			t.Fatalf("one identity that is the union of both prefixes, want %v: %+v", want, cfg)
		}
		requireOneMarker(t, cfg, raw)
		if strings.Contains(run.messages(), k) || strings.Contains(run.messages(), s) {
			t.Fatal("the warning must not repeat the key or the secret")
		}
	})
	t.Run("one key over one shared repository: no warning", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", prefix: "shared", key: k, secret: s}, {host: "host-b", prefix: "shared", key: k, secret: s}}
		run := h.run(s3Opts(h, members, nil))
		if run.Failed() || strings.Contains(run.messages(), "WARN(restic_shared_key_across_repositories)") {
			t.Fatalf("members of one repository share its key without a warning: failed=%v\n%s", run.Failed(), run.messages())
		}
		cfg, raw := readS3Config(t, h)
		if id, _ := identityByKey(cfg, k); len(credentialIdentities(cfg)) != 1 || !slices.Equal(id.Actions, scopedActions("pilot-restic-backup/shared/*")) {
			t.Fatalf("one identity, one prefix: %+v", cfg)
		}
		requireOneMarker(t, cfg, raw)
	})
}

func TestRegression_SeaweedS3PerRepositoryNeedsACredential(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	members := []s3Member{{host: "host-a", prefix: "a"}, {host: "host-b", prefix: "b"}}
	run := h.run(s3Opts(h, members, nil))
	if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(seaweedfs_s3_no_identity)") {
		t.Fatalf("members with a prefix but no credential cannot be given an identity: failed=%v %q", run.Failed(), run.failureMsg())
	}
	if h.exists("etc/seaweedfs/s3.json") {
		t.Fatal("nothing may be written when no identity can be derived")
	}
}

// Removing a member, or rotating its key, removes the old identity from the next
// file: the old credential stops working once the gateway restarts.
func TestRegression_SeaweedS3RevokesWhatLeavesTheInventory(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2, k3, s3, rotated, rotatedSecret := randHex(t), randHex(t), randHex(t), randHex(t), randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	a := s3Member{host: "host-a", prefix: "a", key: k1, secret: s1}
	b := s3Member{host: "host-b", prefix: "b", key: k2, secret: s2}
	c := s3Member{host: "host-c", prefix: "c", key: k3, secret: s3}

	if run := h.run(s3Opts(h, []s3Member{a, b, c}, nil)); run.Failed() {
		t.Fatalf("first apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if cfg, raw := readS3Config(t, h); len(credentialIdentities(cfg)) != 3 {
		t.Fatalf("three members, three identities: %+v", cfg)
	} else {
		requireOneMarker(t, cfg, raw)
	}

	// host-c leaves the restic-backup group.
	run := h.run(s3Opts(h, []s3Member{a, b}, nil))
	if run.Failed() || !run.anyChanged() {
		t.Fatalf("a removed member must change the file: failed=%v changed=%v\n%s", run.Failed(), run.anyChanged(), run.Raw)
	}
	cfg, raw := readS3Config(t, h)
	if _, ok := identityByKey(cfg, k3); ok || strings.Contains(raw, k3) || len(credentialIdentities(cfg)) != 2 {
		t.Fatalf("the removed member's credential must be gone:\n%s", raw)
	}
	requireOneMarker(t, cfg, raw)

	// host-a rotates its key.
	a2 := s3Member{host: "host-a", prefix: "a", key: rotated, secret: rotatedSecret}
	if run := h.run(s3Opts(h, []s3Member{a2, b}, nil)); run.Failed() || !run.anyChanged() {
		t.Fatalf("a rotated key must change the file: failed=%v\n%s", run.Failed(), run.Raw)
	}
	cfg, raw = readS3Config(t, h)
	if _, ok := identityByKey(cfg, k1); ok || strings.Contains(raw, k1) || strings.Contains(raw, s1) {
		t.Fatalf("the old key must be gone after rotation:\n%s", raw)
	}
	if id, ok := identityByKey(cfg, rotated); !ok || id.Credentials[0].SecretKey != rotatedSecret {
		t.Fatalf("the new key must be present: %+v", cfg)
	}
}

// The pre-existing single Admin identity is revoked when the deployment moves to
// a prefix per host: the next file no longer has it.
func TestRegression_SeaweedS3MovingToPerHostDropsTheAdminIdentity(t *testing.T) {
	t.Parallel()
	k, s, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	seaweed := map[string]any{"restic_aws_access_key_id": k, "restic_aws_secret_access_key": s}

	legacy := []s3Member{{host: "host-a", key: k, secret: s}, {host: "host-b", key: k, secret: s}}
	if run := h.run(s3Opts(h, legacy, seaweed)); run.Failed() {
		t.Fatalf("legacy apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if _, raw := readS3Config(t, h); !strings.Contains(raw, `"Admin"`) {
		t.Fatalf("the legacy file has the Admin identity:\n%s", raw)
	}

	perHost := []s3Member{{host: "host-a", prefix: "a", key: k, secret: s}, {host: "host-b", prefix: "b", key: k2, secret: s2}}
	if run := h.run(s3Opts(h, perHost, seaweed)); run.Failed() || !run.anyChanged() {
		t.Fatalf("moving to per-repository identities must change the file: failed=%v\n%s", run.Failed(), run.Raw)
	}
	if _, raw := readS3Config(t, h); strings.Contains(raw, "Admin") || strings.Contains(raw, `"pilot"`) {
		t.Fatalf("the Admin identity must be gone:\n%s", raw)
	}
}

// The tasks that hold the members' secrets must hide their results. The behavior
// tests above drop no_log (they use throwaway values and read the facts), so the
// property is asserted on the production tasks themselves.
func TestRegression_SeaweedS3IdentityTasksHideTheirResults(t *testing.T) {
	t.Parallel()
	play := loadFirstPlay(t, "seaweedfs-s3-apply.yml")
	want := []string{
		"Reset the S3 identity state",
		"Read the s3.json this host serves (read-only)",
		"Parse the identity names of a marked s3.json (read-only)",
		"Decide whether pilot manages that s3.json per repository",
		"Decide the S3 identity mode",
		"Derive one S3 identity per access key id (per-repository mode)",
		"Find access keys that are shared across repositories",
		"SeaweedFS — render s3.json with one limited identity per access key (per-repository mode)",
		"SeaweedFS — render s3.json credentials (spec C6, C7)",
	}
	found := map[string]bool{}
	var walk func([]any)
	walk = func(tasks []any) {
		for _, task := range tasks {
			m, _ := task.(map[string]any)
			name, _ := m["name"].(string)
			if slices.Contains(want, name) {
				found[name] = true
				if m["no_log"] != true {
					t.Errorf("%q handles secrets and needs no_log: true", name)
				}
			}
			if block, ok := m["block"].([]any); ok {
				walk(block)
			}
		}
	}
	for _, key := range []string{"pre_tasks", "tasks"} {
		if tasks, ok := play[key].([]any); ok {
			walk(tasks)
		}
	}
	for _, name := range want {
		if !found[name] {
			t.Errorf("task %q not found: the test must follow a rename", name)
		}
	}
}

// evalTemplate renders an expression with real ansible and returns the text.
func evalTemplate(t *testing.T, tmpl string, vars map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	vb, _ := json.Marshal(vars)
	varsPath := filepath.Join(dir, "vars.json")
	if err := os.WriteFile(varsPath, vb, 0o600); err != nil {
		t.Fatal(err)
	}
	playPath := filepath.Join(dir, "play.yml")
	msg, _ := json.Marshal(tmpl)
	play := "- hosts: localhost\n  gather_facts: false\n  connection: local\n  tasks:\n    - name: probe\n      ansible.builtin.debug:\n        msg: " + string(msg) + "\n"
	if err := os.WriteFile(playPath, []byte(play), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", playPath, "-e", "@"+varsPath)
	cmd.Env = append(os.Environ(), "ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					Msg any `json:"msg"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(out, &cb); err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	// ansible turns a template that renders to True/False into a boolean.
	return strings.ToLower(strings.TrimSpace(fmt.Sprint(cb.Plays[0].Tasks[0].Hosts["localhost"].Msg)))
}

// A change to either rendered s3.json (the legacy single identity or the derived
// per-repository file) must restart the S3 gateway: SeaweedFS reads the file only
// at start, so without the restart a revoked credential keeps working. The
// container task itself needs docker, so the production `restart:` expression is
// evaluated here with real ansible.
func TestRegression_SeaweedS3RestartsOnEitherRenderedFile(t *testing.T) {
	t.Parallel()
	play := loadFirstPlay(t, "seaweedfs-s3-apply.yml")
	var restart string
	for _, task := range pickTasks(play, func(n string) bool { return n == "SeaweedFS — run pilot-seaweedfs container (server -s3 mode)" }) {
		args, _ := task.(map[string]any)["community.docker.docker_container"].(map[string]any)
		restart, _ = args["restart"].(string)
	}
	if restart == "" {
		t.Fatal("the container task's restart expression was not found")
	}
	changed := map[string]any{"changed": true}
	same := map[string]any{"changed": false}
	for _, tc := range []struct {
		name string
		vars map[string]any
		want string
	}{
		{"nothing rendered or changed", map[string]any{}, "false"},
		{"the legacy file changed", map[string]any{"seaweedfs_s3_json_result": changed}, "true"},
		{"the per-repository file changed", map[string]any{"seaweedfs_s3_json_repo_result": changed}, "true"},
		{"both rendered and unchanged", map[string]any{"seaweedfs_s3_json_result": same, "seaweedfs_s3_json_repo_result": same}, "false"},
		{"a file bind-mounted into the container drifted", map[string]any{"container_mount_drift_stale": true}, "true"},
	} {
		if got := evalTemplate(t, restart, tc.vars); got != tc.want {
			t.Errorf("%s: restart evaluates to %q, want %q", tc.name, got, tc.want)
		}
	}
}

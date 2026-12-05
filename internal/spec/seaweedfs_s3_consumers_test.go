package spec

import (
	"fmt"
	"strings"
	"testing"
)

// Issue #473, PR 2 review (P2-2): seaweedfs-s3-apply.yml is the only writer of
// s3.json. In per-repository mode it derives the identities from the restic-backup
// members alone, so the single `pilot` identity (Admin/Read/Write, no bucket
// limit) that Prometheus and Thanos share with restic in legacy mode disappears:
// they get Access Denied once the gateway restarts, and the apply is green (the
// buckets are made by `weed shell`, not through an identity). The apply now
// refuses that combination, FATAL(seaweedfs_s3_unmanaged_consumer), before it
// writes anything; legacy mode is not touched.
//
// These tests run the production pre_tasks (the include of
// tasks/seaweedfs-s3-consumers.yml and the gate) and the render tasks with real
// ansible-playbook. The S3 server is localhost with ansible_host s3ServerAddr;
// every credential is generated per run.

const s3ServerAddr = "10.20.30.40"

// s3Consumer is one non-restic S3 user host: an inventory host in `group` with
// its own inventory variables.
type s3Consumer struct {
	host, group string
	vars        map[string]any
}

// s3ConsumerOpts is s3Opts with consumer hosts added to their groups. The S3 host
// is given ansible_host s3ServerAddr, the address other hosts name it by.
func s3ConsumerOpts(h *resticHarness, members []s3Member, seaweed map[string]any, consumers ...s3Consumer) resticRunOpts {
	sv := map[string]any{"ansible_host": s3ServerAddr}
	for k, v := range seaweed {
		sv[k] = v
	}
	o := s3Opts(h, members, sv)
	for _, c := range consumers {
		o.Groups[c.group] = append(o.Groups[c.group], c.host)
		setHostVars(&o, c.host, c.vars)
	}
	return o
}

// seedLegacyS3JSON writes the file a legacy deployment already has, so a refused
// run can be shown not to have touched it.
func seedLegacyS3JSON(h *resticHarness, key, secret string) string {
	content := fmt.Sprintf(legacyS3JSON, key, secret)
	h.write("etc/seaweedfs/s3.json", content, 0o600)
	return content
}

func perRepoMembers(k1, s1, k2, s2 string) []s3Member {
	return []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}, {host: "host-b", prefix: "b", key: k2, secret: s2}}
}

const unmanagedConsumerTag = "FATAL(seaweedfs_s3_unmanaged_consumer)"

// TestRegression_SeaweedS3PerRepositoryRefusesAnUnmanagedConsumer: every shape of
// "another service uses this S3 server" refuses the per-repository file, names the
// host and its group, leaves the existing s3.json byte for byte, and carries no
// key or secret in its message.
func TestRegression_SeaweedS3PerRepositoryRefusesAnUnmanagedConsumer(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	thanosKey, thanosSecret := randHex(t), randHex(t)
	oldKey, oldSecret := randHex(t), randHex(t)
	thanosVars := func(extra map[string]any) map[string]any {
		v := map[string]any{"thanos_aws_access_key_id": thanosKey, "thanos_aws_secret_access_key": thanosSecret}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	prefixed := perRepoMembers(k1, s1, k2, s2)
	// Two keys and no prefix: legacy on base, per-repository now.
	twoKeys := []s3Member{{host: "host-a", key: k1, secret: s1}, {host: "host-b", key: k2, secret: s2}}

	cases := []struct {
		name      string
		members   []s3Member
		consumers []s3Consumer
		memberVar map[string]map[string]any
		wantHost  string // "host (group)" the message must name
		check     bool
		tags      []string
	}{
		{name: "prefix, Prometheus on the default alias endpoint",
			members: prefixed, consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(nil)}}, wantHost: "prometheus-1 (prometheus)"},
		{name: "prefix, thanos-query with thanos_s3_target_host set to this server",
			members:   prefixed,
			consumers: []s3Consumer{{"thanos-1", "thanos-query", thanosVars(map[string]any{"thanos_s3_target_host": s3ServerAddr})}},
			wantHost:  "thanos-1 (thanos-query)"},
		{name: "two keys and no prefix, Prometheus on the default alias endpoint",
			members: twoKeys, consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(nil)}}, wantHost: "prometheus-1 (prometheus)"},
		{name: "prefix, endpoint is this server's ansible_host",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": s3ServerAddr + ":8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, endpoint is this server's inventory name",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": "LOCALHOST:8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, a restic member reaches this server by its address instead of the alias",
			members: prefixed,
			memberVar: map[string]map[string]any{"host-c": {
				"restic_repository":            "s3:https://" + s3ServerAddr + ":8333/pilot-restic-backup",
				"restic_aws_access_key_id":     k1,
				"restic_aws_secret_access_key": s1,
			}},
			wantHost: "host-c (restic-backup)"},
		{name: "the refusal is not skipped by --check",
			members: prefixed, consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(nil)}}, wantHost: "prometheus-1 (prometheus)", check: true},
		{name: "the refusal is not skipped by --tags s3-C1",
			members: prefixed, consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(nil)}}, wantHost: "prometheus-1 (prometheus)", tags: []string{"s3-C1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			members := append([]s3Member{}, tc.members...)
			for host := range tc.memberVar {
				members = append(members, s3Member{host: host})
			}
			o := s3ConsumerOpts(h, members, nil, tc.consumers...)
			for host, v := range tc.memberVar {
				setHostVars(&o, host, v)
			}
			before := seedLegacyS3JSON(h, oldKey, oldSecret)
			o.Check, o.Tags = tc.check, tc.tags
			run := h.run(o)
			if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) {
				t.Fatalf("want %s, failed=%v: %q\n%s", unmanagedConsumerTag, run.Failed(), run.failureMsg(), run.Raw)
			}
			msg := run.failureMsg()
			if !strings.Contains(msg, tc.wantHost) {
				t.Errorf("the message must name %q: %s", tc.wantHost, msg)
			}
			if after, ok := h.read("etc/seaweedfs/s3.json"); !ok || after != before {
				t.Fatalf("the refused run must leave s3.json byte for byte as it was:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			// The refusal comes before the identities are derived or rendered.
			for _, name := range []string{"Derive one S3 identity", "SeaweedFS — render s3.json with one limited identity", "Resolve the buckets"} {
				if run.ran(name) {
					t.Errorf("%q ran although the apply was refused", name)
				}
			}
			// The message and everything printed up to the refusal carry no key or secret.
			// (The harness drops no_log, so a refusal after the identities are derived
			// would show them here as well.)
			for _, secret := range []string{k1, s1, k2, s2, thanosKey, thanosSecret, oldKey, oldSecret} {
				if strings.Contains(run.Raw, secret) {
					t.Fatalf("a key or secret is in the output of the refused run (%d bytes of %q...)", len(secret), secret[:4])
				}
			}
		})
	}
}

// TestRegression_SeaweedS3PerRepositoryAllowsWhatDoesNotUseThisServer: the gate
// is about use of THIS server, decided by the same host-part test the consumers
// use (issue #506), not by a substring.
func TestRegression_SeaweedS3PerRepositoryAllowsWhatDoesNotUseThisServer(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	thanosKey, thanosSecret := randHex(t), randHex(t)
	prefixed := perRepoMembers(k1, s1, k2, s2)
	prom := func(extra map[string]any) []s3Consumer {
		v := map[string]any{"thanos_aws_access_key_id": thanosKey, "thanos_aws_secret_access_key": thanosSecret}
		for k, x := range extra {
			v[k] = x
		}
		return []s3Consumer{{"prometheus-1", "prometheus", v}}
	}
	for _, tc := range []struct {
		name      string
		consumers []s3Consumer
		groups    map[string][]string // groups that exist with no host
		memberVar map[string]any      // an extra restic member host-c
	}{
		{name: "Prometheus on an external endpoint", consumers: prom(map[string]any{"thanos_s3_endpoint": "s3.example.net:443"})},
		{name: "Prometheus whose endpoint only contains the default alias (#506)",
			consumers: prom(map[string]any{"thanos_s3_endpoint": "thanos-s3-backend.example.net:443"})},
		{name: "an endpoint that only contains this server's address", consumers: prom(map[string]any{"thanos_s3_endpoint": "x" + s3ServerAddr + ".example.net:8333"})},
		{name: "the group exists and has no host", groups: map[string][]string{"prometheus": {}, "thanos-query": {}}},
		{name: "Prometheus on the alias with the target host set to another S3 server",
			consumers: prom(map[string]any{"thanos_s3_target_host": "10.99.99.99"})},
		{name: "a restic member whose repository is an external S3 server",
			memberVar: map[string]any{
				"restic_repository":            "s3:https://s3.example.net/pilot-restic-backup",
				"restic_aws_access_key_id":     randHex(t),
				"restic_aws_secret_access_key": randHex(t),
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			members := append([]s3Member{}, prefixed...)
			if tc.memberVar != nil {
				members = append(members, s3Member{host: "host-c"})
			}
			o := s3ConsumerOpts(h, members, nil, tc.consumers...)
			for group, hosts := range tc.groups {
				o.Groups[group] = hosts
			}
			if tc.memberVar != nil {
				setHostVars(&o, "host-c", tc.memberVar)
			}
			run := h.run(o)
			if run.Failed() {
				t.Fatalf("a service that does not use this server must not stop the apply: %s\n%s", run.failureMsg(), run.Raw)
			}
			if !run.ran("Gate: per-repository mode must not take access away from another S3 user") {
				t.Fatal("the gate did not run")
			}
			cfg, raw := readS3Config(t, h)
			if _, ok := identityByKey(cfg, k1); !ok {
				t.Fatalf("the per-repository file was not written:\n%s", raw)
			}
		})
	}
}

// TestRegression_SeaweedS3LegacyIgnoresOtherConsumers: legacy mode is untouched. The
// single `pilot` identity is rendered byte for byte, the gate runs and passes, and
// the consumers are not even looked at (D8).
func TestRegression_SeaweedS3LegacyIgnoresOtherConsumers(t *testing.T) {
	t.Parallel()
	key, secret := randHex(t), randHex(t)
	h := newResticHarness(t)
	members := []s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-b", key: key, secret: secret}}
	seaweed := map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}
	consumers := []s3Consumer{
		{"prometheus-1", "prometheus", nil},
		{"thanos-1", "thanos-query", map[string]any{"thanos_s3_target_host": s3ServerAddr}},
	}
	run := h.run(s3ConsumerOpts(h, members, seaweed, consumers...))
	if run.Failed() {
		t.Fatalf("legacy apply with both kinds of consumer failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if !run.ran("Gate: per-repository mode must not take access away from another S3 user") {
		t.Fatal("the gate must run (and pass) in legacy mode")
	}
	if run.ran("Find the other services that use this S3 server") {
		t.Error("legacy mode must not evaluate the consumers")
	}
	if f := readS3Facts(t, run); f.Mode != "legacy" {
		t.Fatalf("mode = %q, want legacy", f.Mode)
	}
	_, raw := readS3Config(t, h)
	if want := fmt.Sprintf(legacyS3JSON, key, secret); raw != want {
		t.Fatalf("the legacy file must stay byte for byte:\nwant:\n%s\ngot:\n%s", want, raw)
	}
	if again := h.run(s3ConsumerOpts(h, members, seaweed, consumers...)); again.Failed() || again.anyChanged() {
		t.Fatalf("second apply: failed=%v changed=%v", again.Failed(), again.anyChanged())
	}
}

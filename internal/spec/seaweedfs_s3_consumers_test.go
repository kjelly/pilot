package spec

import (
	"fmt"
	"slices"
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
// ansible-playbook. The S3 server is localhost with ansible_host s3ServerAddr and
// the other names a gathered play would have (the harness does not gather facts,
// so they are inventory variables here); every credential is generated per run.
//
// Review round 2 (P2-A): the gate used to know only inventory_hostname and
// ansible_host, so a consumer that names this server by its FQDN or by another
// of its addresses was waved through, and so was an alias consumer whose target
// host was this server under a name the gate could not match. The refusal cases
// below use each of those names; the allowed cases use values asserted not to be
// any of this server's names.

const (
	s3ServerAddr    = "10.20.30.40"
	s3ServerOtherIP = "10.20.30.41"
	s3ServerIPv6    = "fd00:20:30::40"
	s3ServerFQDN    = "s3.lab.example.com"
	s3ServerShort   = "s3box"
	s3ServerDomain  = "ipa.example.org"
	// s3ElsewhereIP is an address of no host in these inventories.
	s3ElsewhereIP = "10.99.99.99"
)

// s3Consumer is one non-restic S3 user host: an inventory host in `group` with
// its own inventory variables.
type s3Consumer struct {
	host, group string
	vars        map[string]any
}

// s3ConsumerOpts is s3Opts with consumer hosts added to their groups. The S3 host
// is given ansible_host s3ServerAddr, the address other hosts name it by, and the
// facts a gathered run would have.
func s3ConsumerOpts(h *resticHarness, members []s3Member, seaweed map[string]any, consumers ...s3Consumer) resticRunOpts {
	sv := map[string]any{
		"ansible_host":               s3ServerAddr,
		"ansible_fqdn":               s3ServerFQDN,
		"ansible_hostname":           s3ServerShort,
		"ansible_all_ipv4_addresses": []string{s3ServerAddr, s3ServerOtherIP},
		"ansible_all_ipv6_addresses": []string{s3ServerIPv6},
	}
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
		seaweed   map[string]any // extra variables of the S3 host
		wantHost  string         // "host (group)" the message must name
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
		{name: "prefix, Prometheus on the alias with thanos_s3_target_host the server's FQDN (not its ansible_host)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_target_host": s3ServerFQDN})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, Prometheus on the alias with a target host that is no name of this server (new: an alias consumer always counts)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_target_host": s3ElsewhereIP})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, thanos-query on the alias with a target host that is no name of this server",
			members:   prefixed,
			consumers: []s3Consumer{{"thanos-1", "thanos-query", thanosVars(map[string]any{"thanos_s3_target_host": s3ElsewhereIP})}},
			wantHost:  "thanos-1 (thanos-query)"},
		{name: "prefix, non-alias endpoint is this server's FQDN",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": s3ServerFQDN + ":8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, non-alias endpoint is another address of this server (ansible_all_ipv4_addresses)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": s3ServerOtherIP + ":8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, non-alias endpoint is a bracketed IPv6 address of this server",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": "[" + s3ServerIPv6 + "]:8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, non-alias endpoint is the server's short hostname (ansible_hostname)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": s3ServerShort + ":8333"})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, non-alias endpoint is <inventory name>.<freeipa_domain>",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": "localhost." + s3ServerDomain + ":8333"})}},
			seaweed:   map[string]any{"freeipa_domain": s3ServerDomain},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, a restic member reaches this server by its FQDN",
			members: prefixed,
			memberVar: map[string]map[string]any{"host-c": {
				"restic_repository":            "s3:https://" + s3ServerFQDN + ":8333/pilot-restic-backup",
				"restic_aws_access_key_id":     k1,
				"restic_aws_secret_access_key": s1,
			}},
			wantHost: "host-c (restic-backup)"},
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
			o := s3ConsumerOpts(h, members, tc.seaweed, tc.consumers...)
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
		notNames  []string            // values the case relies on not being a name of this server
	}{
		{name: "Prometheus on an external endpoint", consumers: prom(map[string]any{"thanos_s3_endpoint": "s3.example.net:443"}),
			notNames: []string{"s3.example.net"}},
		{name: "Prometheus whose endpoint only contains the default alias (#506)",
			consumers: prom(map[string]any{"thanos_s3_endpoint": "thanos-s3-backend.example.net:443"}),
			notNames:  []string{"thanos-s3-backend.example.net", "thanos-s3-backend"}},
		{name: "an endpoint that only contains this server's address", consumers: prom(map[string]any{"thanos_s3_endpoint": "x" + s3ServerAddr + ".example.net:8333"}),
			notNames: []string{"x" + s3ServerAddr + ".example.net"}},
		{name: "the group exists and has no host", groups: map[string][]string{"prometheus": {}, "thanos-query": {}}},
		{name: "a restic member whose repository is an external S3 server",
			memberVar: map[string]any{
				"restic_repository":            "s3:https://s3.example.net/pilot-restic-backup",
				"restic_aws_access_key_id":     randHex(t),
				"restic_aws_secret_access_key": randHex(t),
			},
			notNames: []string{"s3.example.net"}},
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
			// A permitted value must really not be a name of this server, or the case
			// proves nothing (the old allowed case used an address that the gate saw
			// the same way as a name it did not know).
			names := readS3Facts(t, run).Names
			if len(names) == 0 {
				t.Fatal("the probe read no names of this server")
			}
			for _, v := range tc.notNames {
				if slices.Contains(names, strings.ToLower(v)) {
					t.Errorf("the case relies on %q not being a name of this server, but the names are %v", v, names)
				}
			}
		})
	}
}

// TestRegression_SeaweedS3ServerNamesAreComplete: the names the gate compares an
// endpoint's host with. Each source is lower-cased and present, an unset fact
// is simply absent (a play with no gathered facts has none of the ansible_*),
// and the empty string is never a name.
func TestRegression_SeaweedS3ServerNamesAreComplete(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	members := perRepoMembers(k1, s1, k2, s2)
	probe := func(t *testing.T, seaweed map[string]any, drop ...string) []string {
		t.Helper()
		h := newResticHarness(t)
		o := s3ConsumerOpts(h, members, seaweed)
		for _, k := range drop {
			delete(o.HostVars["localhost"], k)
		}
		run := h.run(o)
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		return readS3Facts(t, run).Names
	}
	t.Run("every source, lower-cased", func(t *testing.T) {
		t.Parallel()
		got := probe(t, map[string]any{"ansible_fqdn": strings.ToUpper(s3ServerFQDN), "freeipa_domain": strings.ToUpper(s3ServerDomain)})
		for _, want := range []string{"localhost", s3ServerAddr, s3ServerOtherIP, s3ServerIPv6, s3ServerFQDN, s3ServerShort, "localhost." + s3ServerDomain} {
			if !slices.Contains(got, want) {
				t.Errorf("%q is missing from %v", want, got)
			}
		}
		if slices.Contains(got, "") {
			t.Errorf("the empty string is a name: %v", got)
		}
	})
	t.Run("no gathered facts and no domain", func(t *testing.T) {
		t.Parallel()
		got := probe(t, nil, "ansible_fqdn", "ansible_hostname", "ansible_all_ipv4_addresses", "ansible_all_ipv6_addresses")
		if want := []string{"localhost", s3ServerAddr}; !slices.Equal(got, want) {
			t.Errorf("names = %v, want %v", got, want)
		}
	})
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

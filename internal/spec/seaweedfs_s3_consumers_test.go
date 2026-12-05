package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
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
// tasks/seaweedfs-s3-consumers.yml and the gates) and the render tasks with real
// ansible-playbook. The S3 server is localhost with ansible_host s3ServerAddr;
// every credential is generated per run.
//
// Review round 2 (P2-A): the gate used to know only inventory_hostname and
// ansible_host. Round 3 (merge-gate P2-A): it then read the host's gathered
// facts, which the repo's Ansible config caches for an hour, so an address that
// appeared after the cache was written was missing and a consumer already using it
// lost its access. The refusal cases below use each kind of name; the allowed
// cases use values asserted not to be any of this server's names; the stale-cache
// tests put an out-of-date cache under the same play.

const (
	s3ServerAddr = "10.20.30.40"
	// s3ServerIPv6 is used as an S3 host's ansible_host in the IPv6 cases only.
	s3ServerIPv6   = "fd00:20:30::40"
	s3ServerFQDN   = "s3.lab.example.com"
	s3ServerDomain = "ipa.example.org"
	// s3ElsewhereIP is an address of no host in these inventories.
	s3ElsewhereIP = "10.99.99.99"
)

// The names of this S3 server come from two places, and the tests keep them
// apart: the inventory (ansible_host, <name>.<freeipa_domain>, ipa_client_fqdn:
// set as inventory variables here) and what the host reports when the gate asks
// (the real addresses, hostname and FQDN of the machine the tests run on, read by
// the gate's own setup run: s3RealNames). The harness does not inject facts as
// variables any more: a consumer test that names the server by an address or a
// hostname uses the machine's real ones.

var (
	s3RealOnce  sync.Once
	s3RealFacts s3Facts
	s3RealErr   string
)

// s3RealNames asks Ansible directly (not through the playbook under test) what
// this machine reports now: the same narrow setup call the gate makes. The
// oracle must not depend on the code being tested: a mutated gate that reads no
// address would otherwise make "the machine has no address" and skip the very
// test that should fail.
func s3RealNames(t *testing.T) s3Facts {
	t.Helper()
	s3RealOnce.Do(func() {
		ansible, err := exec.LookPath("ansible")
		if err != nil {
			s3RealErr = "ansible is not installed: " + err.Error()
			return
		}
		home, err := os.MkdirTemp("", "s3-real-names-")
		if err != nil {
			s3RealErr = err.Error()
			return
		}
		defer os.RemoveAll(home)
		cfg := home + "/ansible.cfg"
		if err := os.WriteFile(cfg, []byte("[defaults]\n"), 0o600); err != nil {
			s3RealErr = err.Error()
			return
		}
		args := `{"gather_subset":["!all","!min","network","platform"],"filter":["ansible_all_ipv4_addresses","ansible_all_ipv6_addresses","ansible_fqdn","ansible_hostname"]}`
		cmd := exec.Command(ansible, "localhost", "-i", "localhost,", "-c", "local", "-m", "ansible.builtin.setup", "-a", args)
		cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+home, "ANSIBLE_CONFIG="+cfg, "ANSIBLE_LOCAL_TEMP="+home+"/tmp", "ANSIBLE_NOCOLOR=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			s3RealErr = fmt.Sprintf("ansible setup failed: %v\n%s", err, out)
			return
		}
		text := string(out)
		i := strings.Index(text, "=> ")
		if i < 0 {
			s3RealErr = "no JSON in the ansible output: " + text
			return
		}
		var parsed struct {
			Facts struct {
				V4       []string `json:"ansible_all_ipv4_addresses"`
				V6       []string `json:"ansible_all_ipv6_addresses"`
				FQDN     string   `json:"ansible_fqdn"`
				Hostname string   `json:"ansible_hostname"`
			} `json:"ansible_facts"`
		}
		if err := json.Unmarshal([]byte(text[i+3:]), &parsed); err != nil {
			s3RealErr = "the ansible output is not JSON: " + err.Error()
			return
		}
		s3RealFacts.Fresh.V4, s3RealFacts.Fresh.V6 = parsed.Facts.V4, parsed.Facts.V6
		s3RealFacts.Fresh.FQDN, s3RealFacts.Fresh.Hostname = parsed.Facts.FQDN, parsed.Facts.Hostname
	})
	if s3RealErr != "" {
		t.Fatalf("could not read this machine's addresses: %s", s3RealErr)
	}
	return s3RealFacts
}

// nonLoopback returns the addresses that are not 127.0.0.0/8 and not ::1.
func nonLoopback(addrs []string) []string {
	var out []string
	for _, a := range addrs {
		if strings.HasPrefix(a, "127.") || a == "::1" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// requireNonLoopbackAddress returns a real, non-loopback IPv4 address of this
// machine. Like requireRestic: skipped locally when there is none, a failure under
// CI (a runner has one; a silent skip would leave the check unrun).
func requireNonLoopbackAddress(t *testing.T) string {
	t.Helper()
	addrs := nonLoopback(s3RealNames(t).Fresh.V4)
	if len(addrs) == 0 {
		if os.Getenv("CI") != "" {
			t.Fatal("this machine reports no non-loopback IPv4 address, which the CI runner has")
		}
		t.Skip("this machine reports no non-loopback IPv4 address")
	}
	return addrs[0]
}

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
		{name: "prefix, Prometheus on the alias with thanos_s3_target_host the server's <name>.<freeipa_domain> (alias consumers always count)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_target_host": "localhost." + s3ServerDomain})}},
			seaweed:   map[string]any{"freeipa_domain": s3ServerDomain},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, Prometheus on the alias with a target host that is no name of this server (an alias consumer always counts)",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_target_host": s3ElsewhereIP})}},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, thanos-query on the alias with a target host that is no name of this server",
			members:   prefixed,
			consumers: []s3Consumer{{"thanos-1", "thanos-query", thanosVars(map[string]any{"thanos_s3_target_host": s3ElsewhereIP})}},
			wantHost:  "thanos-1 (thanos-query)"},
		{name: "prefix, non-alias endpoint is the server's ipa_client_fqdn",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": s3ServerFQDN + ":8333"})}},
			seaweed:   map[string]any{"ipa_client_fqdn": strings.ToUpper(s3ServerFQDN)},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, non-alias endpoint is <inventory name>.<freeipa_domain>",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": "localhost." + s3ServerDomain + ":8333"})}},
			seaweed:   map[string]any{"freeipa_domain": s3ServerDomain},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, the server's ansible_host is an IPv6 literal and the endpoint is that address in brackets",
			members:   prefixed,
			consumers: []s3Consumer{{"prometheus-1", "prometheus", thanosVars(map[string]any{"thanos_s3_endpoint": "[" + s3ServerIPv6 + "]:8333"})}},
			seaweed:   map[string]any{"ansible_host": s3ServerIPv6},
			wantHost:  "prometheus-1 (prometheus)"},
		{name: "prefix, a restic member reaches this server by its ipa_client_fqdn",
			members: prefixed,
			memberVar: map[string]map[string]any{"host-c": {
				"restic_repository":            "s3:https://" + s3ServerFQDN + ":8333/pilot-restic-backup",
				"restic_aws_access_key_id":     k1,
				"restic_aws_secret_access_key": s1,
			}},
			seaweed:  map[string]any{"ipa_client_fqdn": s3ServerFQDN},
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
// endpoint's host with are the inventory's names for the host (inventory name,
// ansible_host, <name>.<freeipa_domain>, ipa_client_fqdn) plus what the host
// reports now (the registered result of the gate's own read), all lower-case, no
// empty name, and nothing from a bare ansible_* fact.
func TestRegression_SeaweedS3ServerNamesAreComplete(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	members := perRepoMembers(k1, s1, k2, s2)
	probe := func(t *testing.T, seaweed map[string]any) s3Facts {
		t.Helper()
		h := newResticHarness(t)
		run := h.run(s3ConsumerOpts(h, members, seaweed))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		return readS3Facts(t, run)
	}
	lower := func(in ...string) []string {
		var out []string
		for _, v := range in {
			if v != "" {
				out = append(out, strings.ToLower(v))
			}
		}
		return out
	}
	t.Run("every source, lower-cased", func(t *testing.T) {
		t.Parallel()
		f := probe(t, map[string]any{"freeipa_domain": strings.ToUpper(s3ServerDomain), "ipa_client_fqdn": strings.ToUpper(s3ServerFQDN)})
		real := s3RealNames(t).Fresh
		want := lower("localhost", s3ServerAddr, "localhost."+s3ServerDomain, s3ServerFQDN, real.FQDN, real.Hostname)
		want = append(want, lower(real.V4...)...)
		want = append(want, lower(real.V6...)...)
		for _, name := range want {
			if !slices.Contains(f.Names, name) {
				t.Errorf("%q is missing from the names %v", name, f.Names)
			}
		}
		for _, name := range f.Names {
			if name == "" || name != strings.ToLower(name) {
				t.Errorf("name %q is empty or not lower-case", name)
			}
		}
		if len(real.V4)+len(real.V6) == 0 {
			t.Fatal("this machine reports no address")
		}
	})
	t.Run("no domain and no ipa_client_fqdn: only the inventory name, ansible_host and the fresh read", func(t *testing.T) {
		t.Parallel()
		f := probe(t, nil)
		real := s3RealNames(t).Fresh
		want := lower("localhost", s3ServerAddr, real.FQDN, real.Hostname)
		want = append(want, lower(real.V4...)...)
		want = append(want, lower(real.V6...)...)
		slices.Sort(want)
		got := slices.Clone(f.Names)
		slices.Sort(got)
		if !slices.Equal(slices.Compact(want), got) {
			t.Errorf("names = %v, want %v", got, slices.Compact(want))
		}
	})
}

// TestRegression_SeaweedS3RefusesEveryRealNameOfThisServer: what the machine
// itself reports (a non-loopback address, its last address, its hostname, its
// FQDN, an IPv6 address) is a name of this server, whichever of them a consumer
// writes in its endpoint. Taken from the gate's own read, not typed in.
func TestRegression_SeaweedS3RefusesEveryRealNameOfThisServer(t *testing.T) {
	t.Parallel()
	_ = requireNonLoopbackAddress(t)
	f := s3RealNames(t)
	v4 := nonLoopback(f.Fresh.V4)
	var v6 []string
	for _, a := range nonLoopback(f.Fresh.V6) {
		v6 = append(v6, "["+a+"]")
	}
	type endpoint struct{ name, host string }
	eps := []endpoint{{"a non-loopback IPv4 address", v4[0]}, {"the last IPv4 address", v4[len(v4)-1]},
		{"ansible_hostname", f.Fresh.Hostname}, {"ansible_fqdn", f.Fresh.FQDN}}
	if len(v6) > 0 {
		eps = append(eps, endpoint{"an IPv6 address in brackets", v6[0]})
	}
	for _, ep := range eps {
		t.Run(ep.name, func(t *testing.T) {
			t.Parallel()
			if ep.host == "" {
				t.Skip("this machine does not report it")
			}
			k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
			h := newResticHarness(t)
			o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil,
				s3Consumer{"prometheus-1", "prometheus", map[string]any{"thanos_s3_endpoint": ep.host + ":8333"}})
			run := h.run(o)
			if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) || !strings.Contains(run.failureMsg(), "prometheus-1 (prometheus)") {
				t.Fatalf("an endpoint of %s (%s) is this server: want %s, failed=%v %q", ep.name, ep.host, unmanagedConsumerTag, run.Failed(), run.failureMsg())
			}
		})
	}
}

// staleCacheOpts is a per-repository run of the production gate with the
// repo's fact caching on and a stale cache for localhost: the cached
// ansible_all_ipv4_addresses holds only a sentinel, as a cache written before an
// address appeared would, and the cached IPv6 list is empty.
const staleSentinel = "10.200.200.200"

func staleCacheOpts(t *testing.T, h *resticHarness, consumers ...s3Consumer) resticRunOpts {
	t.Helper()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	dir := t.TempDir()
	seedFactCache(t, dir, map[string]any{"ansible_all_ipv4_addresses": []string{staleSentinel}, "ansible_all_ipv6_addresses": []string{}})
	o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil, consumers...)
	o.FactCacheDir = dir
	o.GatherFacts = true
	return o
}

// TestRegression_SeaweedS3ServerNamesComeFromAFreshRead (merge-gate P2-A): the
// facts cache of the repo's Ansible config is a stale source of "which addresses
// does this server have". An address that appeared after the cache was written,
// used by an existing consumer, must still be found: the gate asks the host now.
func TestRegression_SeaweedS3ServerNamesComeFromAFreshRead(t *testing.T) {
	t.Parallel()
	real := requireNonLoopbackAddress(t)
	// The control: with no consumer, the same stale cache is really loaded by the
	// play (the sentinel is what a bare ansible_all_ipv4_addresses reads), and the
	// names hold the fresh address, not the sentinel. If a future ansible-core
	// stops loading the seeded cache this fails here instead of passing vacuously.
	t.Run("the stale cache is loaded and is not the source of the names", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		run := h.run(staleCacheOpts(t, h))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		f := readS3Facts(t, run)
		if cached := readCachedV4(t, run); !slices.Equal(cached, []string{staleSentinel}) {
			t.Fatalf("the play did not see the stale cache (a bare ansible_all_ipv4_addresses is %v): the test would prove nothing", cached)
		}
		if slices.Contains(f.Names, staleSentinel) {
			t.Errorf("the names hold the cached sentinel: %v", f.Names)
		}
		if !slices.Contains(f.Names, real) {
			t.Errorf("the names lack the address the host reports now (%s): %v", real, f.Names)
		}
	})
	for _, tc := range []struct {
		name  string
		check bool
		tags  []string
	}{{"a plain apply", false, nil}, {"--check", true, nil}, {"--tags s3-C1", false, []string{"s3-C1"}}} {
		t.Run("a consumer on a new address is refused: "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			o := staleCacheOpts(t, h, s3Consumer{"prometheus-1", "prometheus", map[string]any{"thanos_s3_endpoint": real + ":8333"}})
			o.Check, o.Tags = tc.check, tc.tags
			run := h.run(o)
			if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) || !strings.Contains(run.failureMsg(), "prometheus-1 (prometheus)") {
				t.Fatalf("the consumer uses %s, an address this server has now: want %s, failed=%v %q", real, unmanagedConsumerTag, run.Failed(), run.failureMsg())
			}
		})
	}
}

// failingIPPath is a PATH whose first entry holds an `ip` that fails, so the
// host reports no address at all (what a host with a broken network tool does).
func failingIPPath(t *testing.T, h *resticHarness) []string {
	t.Helper()
	h.write("shim/failing-ip/ip", "#!/bin/sh\nexit 1\n", 0o755)
	return []string{"PATH=" + h.p("shim/failing-ip") + string(os.PathListSeparator) + h.bin + string(os.PathListSeparator) + os.Getenv("PATH")}
}

// TestRegression_SeaweedS3ServerNamesUnreadableFailsClosed: a host that reports
// no address at all gives an empty name set, which would let every consumer
// through. Per-repository mode stops instead; legacy mode never reads the names.
func TestRegression_SeaweedS3ServerNamesUnreadableFailsClosed(t *testing.T) {
	t.Parallel()
	t.Run("per-repository mode", func(t *testing.T) {
		t.Parallel()
		k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
		h := newResticHarness(t)
		oldKey, oldSecret := randHex(t), randHex(t)
		before := seedLegacyS3JSON(h, oldKey, oldSecret)
		o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil)
		o.Env = failingIPPath(t, h)
		run := h.run(o)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(seaweedfs_s3_server_names_unreadable)") {
			t.Fatalf("want FATAL(seaweedfs_s3_server_names_unreadable), failed=%v %q", run.Failed(), run.failureMsg())
		}
		if after, _ := h.read("etc/seaweedfs/s3.json"); after != before {
			t.Fatal("the refused run must leave s3.json as it was")
		}
		if run.ran("Derive one S3 identity") || run.ran("SeaweedFS — render s3.json with one limited identity") {
			t.Error("the identities were derived or rendered although the gate failed")
		}
	})
	t.Run("legacy mode never reads them", func(t *testing.T) {
		t.Parallel()
		key, secret := randHex(t), randHex(t)
		h := newResticHarness(t)
		members := []s3Member{{host: "host-a", key: key, secret: secret}, {host: "host-b", key: key, secret: secret}}
		seaweed := map[string]any{"restic_aws_access_key_id": key, "restic_aws_secret_access_key": secret}
		before := seedLegacyS3JSON(h, key, secret)
		o := s3ConsumerOpts(h, members, seaweed, s3Consumer{"prometheus-1", "prometheus", nil})
		o.Env = failingIPPath(t, h)
		run := h.run(o)
		if run.Failed() {
			t.Fatalf("legacy mode must not depend on the network read: %s\n%s", run.failureMsg(), run.Raw)
		}
		if run.ran("S3 consumers — read this host") {
			t.Error("the network read ran in legacy mode")
		}
		after, _ := h.read("etc/seaweedfs/s3.json")
		if after != before {
			t.Fatalf("legacy s3.json changed:\n%s", after)
		}
		for _, name := range []string{"SeaweedFS — render s3.json credentials"} {
			if tk, ok := run.task(name); !ok || tk.Changed {
				t.Errorf("%q: present=%v changed=%v, want present and unchanged (so no gateway restart)", name, ok, tk.Changed)
			}
		}
	})
}

// TestRegression_SeaweedS3LoopbackEndpointIsThisServerOnlyOnThisMachine: a
// consumer on the S3 machine that connects to 127.0.0.1, localhost or [::1] uses
// this server; the same endpoint on another machine is that machine's own.
func TestRegression_SeaweedS3LoopbackEndpointIsThisServerOnlyOnThisMachine(t *testing.T) {
	t.Parallel()
	// The harness names the S3 host "localhost", so "localhost" is also one of its
	// inventory names; it is a loopback case only on the S3 machine.
	for _, ep := range []string{"127.0.0.1:8333", "localhost:8333", "127.1.2.3:8333", "[::1]:8333"} {
		t.Run("on the S3 machine: "+ep, func(t *testing.T) {
			t.Parallel()
			k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
			h := newResticHarness(t)
			o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil)
			o.Groups["prometheus"] = []string{"localhost"}
			setHostVars(&o, "localhost", map[string]any{"thanos_s3_endpoint": ep})
			run := h.run(o)
			if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) || !strings.Contains(run.failureMsg(), "localhost (prometheus)") {
				t.Fatalf("a consumer on the S3 machine using %s uses this server: want %s, failed=%v %q", ep, unmanagedConsumerTag, run.Failed(), run.failureMsg())
			}
		})
		if ep == "localhost:8333" {
			// Not a case here: the S3 host is itself named "localhost" in this
			// harness, so "localhost" is one of this server's own names.
			continue
		}
		t.Run("a consumer on another machine: "+ep, func(t *testing.T) {
			t.Parallel()
			k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
			h := newResticHarness(t)
			o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil,
				s3Consumer{"prometheus-1", "prometheus", map[string]any{"thanos_s3_endpoint": ep}})
			run := h.run(o)
			if run.Failed() {
				t.Fatalf("%s on another machine is that machine's own S3: %s\n%s", ep, run.failureMsg(), run.Raw)
			}
		})
	}
	t.Run("a consumer whose ansible_host is this machine's address", func(t *testing.T) {
		t.Parallel()
		k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
		h := newResticHarness(t)
		o := s3ConsumerOpts(h, perRepoMembers(k1, s1, k2, s2), nil,
			s3Consumer{"prometheus-1", "prometheus", map[string]any{"thanos_s3_endpoint": "127.0.0.1:8333", "ansible_host": s3ServerAddr}})
		run := h.run(o)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "prometheus-1 (prometheus)") {
			t.Fatalf("a Prometheus host that is this machine by ansible_host uses its loopback: failed=%v %q", run.Failed(), run.failureMsg())
		}
	})
}

// TestRegression_SeaweedS3ResticMemberByBracketedIPv6: a restic member that is
// NOT self-hosted and whose repository URL names this server by a bracketed IPv6
// literal uses this server. The URL host parser (restic_repo_members.url_host)
// understands the brackets.
func TestRegression_SeaweedS3ResticMemberByBracketedIPv6(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	members := append(perRepoMembers(k1, s1, k2, s2), s3Member{host: "host-c"})
	o := s3ConsumerOpts(h, members, map[string]any{"ansible_host": s3ServerIPv6})
	setHostVars(&o, "host-c", map[string]any{
		"restic_repository":            "s3:http://[" + s3ServerIPv6 + "]:8333/pilot-restic-backup",
		"restic_aws_access_key_id":     randHex(t),
		"restic_aws_secret_access_key": randHex(t),
	})
	run := h.run(o)
	if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) || !strings.Contains(run.failureMsg(), "host-c (restic-backup)") {
		t.Fatalf("a member that reaches this server through [%s] uses it: want %s, failed=%v %q", s3ServerIPv6, unmanagedConsumerTag, run.Failed(), run.failureMsg())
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
	// Nor read the host's addresses: legacy mode must stay as it was, including on a
	// host whose network read would fail.
	if run.ran("S3 consumers — read this host's current addresses and names") || run.ran("S3 consumers — gate: the host reported at least one address") {
		t.Error("legacy mode must not run the fresh address read or its gate")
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

package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// fakeAnsibleExecutor is the in-package fake ansibleExecutor every test in
// this file substitutes for *internal/ansible.Runner — no real
// ansible-playbook binary or live host is ever touched (Phase 3a is
// fixture-only). fn inspects the exact args this provider built and
// returns canned stdout/exit codes, keyed on whatever substring the test
// cares about (the query kind passed via "pilot_decommission_query=...",
// or a playbook path) rather than a strict call-order queue, so tests stay
// readable as the provider's exact call sequence evolves.
type fakeAnsibleExecutor struct {
	fn    func(args []string) (*ansible.Result, error)
	calls [][]string
}

func (f *fakeAnsibleExecutor) Run(_ context.Context, args ...string) (*ansible.Result, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.fn == nil {
		return &ansible.Result{}, nil
	}
	return f.fn(args)
}

func argsContain(args []string, substr string) bool {
	if key, value, ok := strings.Cut(substr, "="); ok && strings.HasPrefix(key, "pilot_decommission_") {
		return strings.Contains(queryControl(args, key), value)
	}
	for _, a := range args {
		if strings.Contains(a, substr) {
			return true
		}
	}
	return false
}

func queryKind(args []string) string {
	return queryControl(args, "pilot_decommission_query")
}

func queryControl(args []string, key string) string {
	var value string
	for _, a := range args {
		if text, ok := strings.CutPrefix(a, key+"="); ok {
			value = text
		}
		var binding map[string]string
		if json.Unmarshal([]byte(a), &binding) == nil {
			if text, ok := binding[key]; ok {
				value = text
			}
		}
	}
	return value
}

func retirementReply(args []string, status string) string {
	observation := sshRetirementObservation{SchemaVersion: 1, Kind: "ssh_retirement",
		FQDN:  strings.ToLower(queryControl(args, "pilot_decommission_target_fqdn")),
		Alias: queryControl(args, "pilot_decommission_target_alias"),
		Stage: queryControl(args, "pilot_decommission_retirement_stage"), Status: status}
	raw, _ := json.Marshal(observation)
	return "PILOT_SSH_RETIREMENT_V1:" + base64.StdEncoding.EncodeToString(raw)
}

// These fixtures mirror the REAL combined HOST_INSPECT text
// freeipa-identity-apply.yml's "Print live host inspection" task now
// prints (Phase 3b live-target testing bug fix): plain (non-raw) `ipa
// host-show` output — which always carries its OWN "Principal name:
// host/<fqdn>@REALM" line — concatenated with a separate `ipa
// service-find --man-by-hosts=<fqdn>` result. There is no
// "managedby_service:"/"memberof_hostgroup:"/"memberof_netgroup:"
// attribute in real output at all; those never matched anything before
// this fix (see freeipa_client.go's package/pattern doc comments).
const hostShowClean = `
  Host name: web1.ipa.pilot.internal
  Principal name: host/web1.ipa.pilot.internal@IPA.PILOT.INTERNAL
----------------------
0 services matched
----------------------
`

const hostShowUnknownService = `
  Host name: web1.ipa.pilot.internal
  Principal name: host/web1.ipa.pilot.internal@IPA.PILOT.INTERNAL
-----------------
1 service matched
-----------------
  Principal name: HTTP/web1.ipa.pilot.internal@IPA.PILOT.INTERNAL
`

const hostShowNotFound = `ipa: ERROR: web1.ipa.pilot.internal: host not found`

const hostShowWithMembership = `
  Host name: web1.ipa.pilot.internal
  Principal name: host/web1.ipa.pilot.internal@IPA.PILOT.INTERNAL
  Member of host-groups: web-servers
  Member of netgroups: ng-web
----------------------
0 services matched
----------------------
`

// Bodies of a host_dns HOST_INSPECT message (dnsrecord-show stdout, a
// space, stderr, with the debug callback's literal `\n`), transcribed from
// FreeIPA 4.13.4 captures on 2026-10-27; the full playbook runs they come
// from are in testdata/host-dns.
const (
	dnsShowRecord   = `  dn: idnsname=i105-cap,idnsname=ipa.pilot.internal.,cn=dns,dc=ipa,dc=pilot,dc=internal\n  idnsname: i105-cap\n  arecord: 192.168.122.251\n  objectClass: top\n  objectClass: idnsrecord `
	dnsShowNotFound = ` ipa: ERROR: i105-missing: DNS resource record not found`
)

func testProvider(t *testing.T, fn func(args []string) (*ansible.Result, error)) (*FreeIPAClientProvider, *fakeAnsibleExecutor) {
	t.Helper()
	// Legacy field fixtures contain the IPA body alone. The production
	// boundary now requires the playbook's envelope too; already-captured
	// Ansible output keeps its original bytes and target markers.
	exec := &fakeAnsibleExecutor{fn: func(args []string) (*ansible.Result, error) {
		if queryKind(args) == "gateway_scope" {
			return &ansible.Result{Stdout: "HOST_INSPECT[" + queryControl(args, "pilot_decommission_target_fqdn") + "]: GATEWAY_SCOPE_READY=true"}, nil
		}
		// Existing central residue fixtures model a completed journal lifecycle.
		// Retirement-specific tests below use the executor directly so missing,
		// pending and erroneous observations cannot acquire this default.
		if queryKind(args) == "ssh_retirement" {
			return &ansible.Result{Stdout: retirementReply(args, "settled")}, nil
		}
		res, err := fn(args)
		if err == nil && res != nil && queryKind(args) != "" && !hostInspectMarkerPattern.MatchString(res.Stdout) {
			copy := *res
			body := copy.Stdout
			if strings.TrimSpace(body) == "" {
				body = "Number of entries returned 0"
			}
			copy.Stdout = "HOST_INSPECT[" + queryControl(args, "pilot_decommission_target_fqdn") + "]: " + body
			res = &copy
		}
		return res, err
	}}
	p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{
		Executor:              exec,
		ClientInventory:       "inventory.yml",
		ServerInventory:       "inventory.yml",
		DecommissionPlaybook:  "playbooks/decommission/freeipa-client-decommission.yml",
		IdentityApplyPlaybook: "playbooks/apply/freeipa-identity-apply.yml",
	})
	return p, exec
}

// ---- HD9: TestFreeIPAProvider_ClientEnrollmentRemoved ---------------------

func TestFreeIPAProvider_ClientEnrollmentRemoved(t *testing.T) {
	p, exec := testProvider(t, func(args []string) (*ansible.Result, error) {
		if argsContain(args, "freeipa-client-decommission.yml") {
			if !argsContain(args, "inspect") {
				t.Fatalf("Inspect() must restrict to a read-only tag, got args=%v", args)
			}
			return &ansible.Result{Stdout: "IPA_CLIENT_ENROLLED=true", ExitCode: 0}, nil
		}
		// Plan()'s service-principal discovery: no unknown principal.
		return &ansible.Result{Stdout: hostShowClean, ExitCode: 0}, nil
	})

	insp, err := p.Inspect(context.Background(), InspectInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if !insp.Found {
		t.Fatalf("Inspect() = %+v, want Found=true (host reported as currently enrolled)", insp)
	}

	steps, err := p.Plan(context.Background(), PlanInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
	if err != nil {
		t.Fatalf("Plan() error = %v", err)
	}
	if len(steps) == 0 {
		t.Fatal("Plan() returned no steps")
	}
	first := steps[0]
	if first.Phase != "local_cleanup" || first.Action != ActionFreeIPAClientUninstall || first.TargetIdentity != "web1" {
		t.Fatalf("Plan() first step = %+v, want the established uninstall mechanism scheduled as local_cleanup", first)
	}

	// The decommission playbook must have been invoked for the local
	// uninstall mechanism at least once (via Inspect above); confirm it
	// was never invoked WITHOUT the read-only "inspect" tag restriction
	// in this test (Inspect must never trigger the real uninstall task).
	sawDecommissionPlaybook := false
	for _, call := range exec.calls {
		if argsContain(call, "freeipa-client-decommission.yml") {
			sawDecommissionPlaybook = true
			if !argsContain(call, "inspect") {
				t.Fatalf("a call to the decommission playbook was not tag-restricted to inspect: %v", call)
			}
		}
	}
	if !sawDecommissionPlaybook {
		t.Fatal("expected at least one call to the decommission playbook (via Inspect)")
	}
}

// ---- HD10: TestFreeIPAProvider_HostObjectAndDNSAbsent ---------------------

func TestFreeIPAProvider_HostObjectAndDNSAbsent(t *testing.T) {
	cases := []struct {
		name           string
		hostStdout     string
		dnsStdout      string
		wantHostStatus string
		wantDNSStatus  string
	}{
		{
			name:           "clean after cleanup",
			hostStdout:     hostShowNotFound,
			dnsStdout:      dnsShowNotFound,
			wantHostStatus: "pass",
			wantDNSStatus:  "pass",
		},
		{
			name:           "host object still present blocks",
			hostStdout:     hostShowClean,
			dnsStdout:      dnsShowNotFound,
			wantHostStatus: "active_residue",
			wantDNSStatus:  "pass",
		},
		{
			name:           "DNS A record still present blocks (never a broad cascade — presence alone is residue)",
			hostStdout:     hostShowNotFound,
			dnsStdout:      dnsShowRecord,
			wantHostStatus: "pass",
			wantDNSStatus:  "active_residue",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
				switch queryKind(args) {
				case "host_dns":
					return &ansible.Result{Stdout: tc.dnsStdout}, nil
				default:
					return &ansible.Result{Stdout: tc.hostStdout}, nil
				}
			})
			results, err := p.Verify(context.Background(), VerifyInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			gotHost := findVerification(t, results, "host_object")
			if gotHost.Status != tc.wantHostStatus {
				t.Fatalf("host_object status = %q, want %q (%+v)", gotHost.Status, tc.wantHostStatus, gotHost)
			}
			gotDNS := findVerification(t, results, "host_dns")
			if gotDNS.Status != tc.wantDNSStatus {
				t.Fatalf("host_dns status = %q, want %q (%+v)", gotDNS.Status, tc.wantDNSStatus, gotDNS)
			}
		})
	}
}

// ---- HD11: TestFreeIPAProvider_DirectReferencesAbsent ---------------------

func TestFreeIPAProvider_DirectReferencesAbsent(t *testing.T) {
	cases := []struct {
		name          string
		fqdn          string // default web1.ipa.pilot.internal
		hostStdout    string
		hbacStdout    string
		sudoStdout    string
		wantHostgroup string
		wantNetgroup  string
		wantHBAC      string
		wantSudo      string
	}{
		{
			name:          "all direct references pruned",
			hostStdout:    hostShowNotFound,
			hbacStdout:    "",
			sudoStdout:    "",
			wantHostgroup: "pass", wantNetgroup: "pass", wantHBAC: "pass", wantSudo: "pass",
		},
		{
			name:          "residual hostgroup/netgroup membership blocks",
			hostStdout:    hostShowWithMembership,
			hbacStdout:    "",
			sudoStdout:    "",
			wantHostgroup: "active_residue", wantNetgroup: "active_residue", wantHBAC: "pass", wantSudo: "pass",
		},
		{
			name:          "residual HBAC/sudo direct reference blocks",
			fqdn:          "pwr-host3.ipa.pilot.internal",
			hostStdout:    hostShowNotFound,
			hbacStdout:    ruleReferencesFixture(t, "hbac-member-in-list"),
			sudoStdout:    ruleReferencesFixture(t, "sudo-member"),
			wantHostgroup: "pass", wantNetgroup: "pass", wantHBAC: "active_residue", wantSudo: "active_residue",
		},
		{
			name:          "rules that name other hosts only",
			fqdn:          "gone-host.ipa.pilot.internal",
			hostStdout:    hostShowNotFound,
			hbacStdout:    ruleReferencesFixture(t, "hbac-none"),
			sudoStdout:    mustInspectionFor(t, ruleReferencesFixture(t, "sudo-no-rules"), "pwr-host3.ipa.pilot.internal"),
			wantHostgroup: "pass", wantNetgroup: "pass", wantHBAC: "pass", wantSudo: "pass",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
				switch queryKind(args) {
				case "hbac_references":
					return &ansible.Result{Stdout: tc.hbacStdout}, nil
				case "sudo_references":
					return &ansible.Result{Stdout: tc.sudoStdout}, nil
				case "host_dns":
					return &ansible.Result{Stdout: dnsShowNotFound}, nil
				default:
					return &ansible.Result{Stdout: tc.hostStdout}, nil
				}
			})
			fqdn := tc.fqdn
			if fqdn == "" {
				fqdn = "web1.ipa.pilot.internal"
			}
			results, err := p.Verify(context.Background(), VerifyInput{HostName: strings.SplitN(fqdn, ".", 2)[0], FQDN: fqdn})
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			if got := findVerification(t, results, "hostgroup_membership").Status; got != tc.wantHostgroup {
				t.Fatalf("hostgroup_membership = %q, want %q", got, tc.wantHostgroup)
			}
			if got := findVerification(t, results, "netgroup_membership").Status; got != tc.wantNetgroup {
				t.Fatalf("netgroup_membership = %q, want %q", got, tc.wantNetgroup)
			}
			if got := findVerification(t, results, "hbac_direct").Status; got != tc.wantHBAC {
				t.Fatalf("hbac_direct = %q, want %q", got, tc.wantHBAC)
			}
			if got := findVerification(t, results, "sudo_direct").Status; got != tc.wantSudo {
				t.Fatalf("sudo_direct = %q, want %q", got, tc.wantSudo)
			}
		})
	}
}

// ---- HD12: TestFreeIPAProvider_UnknownServicePrincipalBlocks --------------

func TestFreeIPAProvider_UnknownServicePrincipalBlocks(t *testing.T) {
	t.Run("unknown service principal hard-blocks", func(t *testing.T) {
		p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
			return &ansible.Result{Stdout: hostShowUnknownService}, nil
		})
		steps, err := p.Plan(context.Background(), PlanInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
		if err == nil {
			t.Fatalf("Plan() = %+v, want an error (unknown service principal must hard-block, HD12)", steps)
		}
		if !errors.Is(err, ErrUnknownServicePrincipal) {
			t.Fatalf("Plan() error = %v, want it to wrap ErrUnknownServicePrincipal", err)
		}
		if steps != nil {
			t.Fatalf("Plan() steps = %+v, want nil — the central-cleanup steps must not be scheduled at all", steps)
		}
	})

	t.Run("only the host's own principal is present -- not blocked", func(t *testing.T) {
		p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
			return &ansible.Result{Stdout: hostShowClean}, nil
		})
		steps, err := p.Plan(context.Background(), PlanInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
		if err != nil {
			t.Fatalf("Plan() error = %v, want success (host/<fqdn> alone is never unknown)", err)
		}
		if len(steps) != 3 {
			t.Fatalf("Plan() steps = %+v, want all 3 steps scheduled", steps)
		}
	})

	// Found live 2026-09-13: a hosts.yml keyed by a short inventory name
	// (e.g. "client-vm", the natural/common authoring pattern) rather than
	// the FQDN convention this provider's own FQDN resolution
	// (planner.providerFQDN) assumes causes PlanInput.FQDN to be the short
	// name too. `ipa host-show` tolerates and resolves a bare short name
	// fine, so the query still succeeds and returns the REAL fqdn's
	// principal — but the short name alone must never be mistaken for an
	// unknown service principal just because it differs textually from
	// that real principal.
	t.Run("caller-supplied FQDN is only a short inventory name -- still not blocked", func(t *testing.T) {
		p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
			return &ansible.Result{Stdout: hostShowClean}, nil
		})
		steps, err := p.Plan(context.Background(), PlanInput{HostName: "web1", FQDN: "web1"})
		if err != nil {
			t.Fatalf("Plan() error = %v, want success (a short-name FQDN input must not be misread as an unknown principal)", err)
		}
		if len(steps) != 3 {
			t.Fatalf("Plan() steps = %+v, want all 3 steps scheduled", steps)
		}
	})

	// Verify() must independently surface the same finding as
	// unknown_ownership (never simply "active_residue", so a caller can
	// tell "needs investigation" from "definitely mine, still there").
	t.Run("Verify reports unknown_ownership for the same finding", func(t *testing.T) {
		p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
			switch queryKind(args) {
			case "host_dns":
				return &ansible.Result{Stdout: dnsShowNotFound}, nil
			case "hbac_references", "sudo_references":
				return &ansible.Result{Stdout: ""}, nil
			default:
				return &ansible.Result{Stdout: hostShowUnknownService}, nil
			}
		})
		results, err := p.Verify(context.Background(), VerifyInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"})
		if err != nil {
			t.Fatalf("Verify() error = %v", err)
		}
		got := findVerification(t, results, "service_principal")
		if got.Status != "unknown_ownership" {
			t.Fatalf("service_principal status = %q, want unknown_ownership (%+v)", got.Status, got)
		}
		if !got.Active {
			t.Fatal("expected Active=true for an unresolved service principal finding")
		}
	})
}

// ---- Extra coverage: roster-absent step targets the FQDN, not hostName ----

// Found live 2026-09-13: the roster's hosts[] entries are always
// FQDN-keyed (spec/roster convention), but a workspace's hosts.yml key —
// PlanInput.HostName — is only guaranteed to BE the FQDN when the
// workspace author chose that convention; a short inventory name like
// "client-vm" is common and legitimate. Plan() used to build the
// freeipa_roster_host_absent step's TargetIdentity from the bare
// HostName, so SimulateRemoveRosterHost/RosterHostAbsentAndUnreferenced/
// SetRosterHostAbsent all silently matched nothing against the real
// FQDN-keyed roster entry (found=false, treated as benign at Plan time) —
// the roster host was NEVER converged to absent, even though the rest of
// decommission proceeded and later blocked on permanent active_residue
// that could never be resolved by retrying.
func TestFreeIPAProvider_RosterAbsentStepTargetsFQDNNotHostName(t *testing.T) {
	dir := t.TempDir()
	rosterPath := filepath.Join(dir, "roster.yaml")
	const fixture = `---
schema_version: 2
freeipa:
  domain: ipa.pilot.internal
hosts:
  - name: web1.ipa.pilot.internal
    state: present
    ip_address: "10.0.0.5"
`
	if err := os.WriteFile(rosterPath, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}

	p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
		return &ansible.Result{Stdout: hostShowClean}, nil
	})
	steps, err := p.Plan(context.Background(), PlanInput{
		HostName:   "web1",
		FQDN:       "web1.ipa.pilot.internal",
		RosterPath: rosterPath,
	})
	if err != nil {
		t.Fatalf("Plan() error = %v", err)
	}
	var rosterStep *Step
	for i := range steps {
		if steps[i].Action == ActionFreeIPARosterHostAbsent {
			rosterStep = &steps[i]
		}
	}
	if rosterStep == nil {
		t.Fatalf("Plan() steps = %+v, want a %s step", steps, ActionFreeIPARosterHostAbsent)
	}
	if rosterStep.TargetIdentity != "web1.ipa.pilot.internal" {
		t.Fatalf("%s step TargetIdentity = %q, want the FQDN %q (not the bare hostName) so it actually matches the roster's FQDN-keyed entry",
			ActionFreeIPARosterHostAbsent, rosterStep.TargetIdentity, "web1.ipa.pilot.internal")
	}
}

// ---- Extra coverage: executor plumbing ------------------------------------

func TestFreeIPAProvider_ExecutorErrorPropagates(t *testing.T) {
	wantErr := errors.New("boom")
	p, _ := testProvider(t, func(args []string) (*ansible.Result, error) {
		return nil, wantErr
	})
	if _, err := p.Inspect(context.Background(), InspectInput{HostName: "web1"}); !errors.Is(err, wantErr) {
		t.Fatalf("Inspect() error = %v, want it to wrap the executor error", err)
	}
	if _, err := p.Plan(context.Background(), PlanInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"}); !errors.Is(err, wantErr) {
		t.Fatalf("Plan() error = %v, want it to wrap the executor error", err)
	}
	if _, err := p.Verify(context.Background(), VerifyInput{HostName: "web1", FQDN: "web1.ipa.pilot.internal"}); !errors.Is(err, wantErr) {
		t.Fatalf("Verify() error = %v, want it to wrap the executor error", err)
	}
}

func TestFreeIPAClientProvider_NoExecutorConfiguredErrors(t *testing.T) {
	p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{})
	if _, err := p.Inspect(context.Background(), InspectInput{HostName: "web1"}); err == nil {
		t.Fatal("expected an error with no executor configured")
	}
}

func TestFreeIPAClientProvider_ID(t *testing.T) {
	p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{})
	if p.ID() != "freeipa-client" {
		t.Fatalf("ID() = %q, want freeipa-client", p.ID())
	}
}

func findVerification(t *testing.T, results []Verification, kind string) Verification {
	t.Helper()
	for _, r := range results {
		if r.Kind == kind {
			return r
		}
	}
	t.Fatalf("no verification result with Kind=%q in %+v", kind, results)
	return Verification{}
}

// ruleReferencesFixture returns ansible-playbook stdout captured from a
// real decommission reference query (`--tags freeipa_host_absent_inspect
// -e pilot_decommission_query=hbac_references|sudo_references`) against a
// disposable FreeIPA 4.13.4 server on 2026-10-15. On that server the HBAC
// rule pwr-hbac and the sudo rule pwr-sudo had member hosts
// ipa1.ipa.pilot.internal and pwr-host3.ipa.pilot.internal, and pwr-sudo
// also had the external hosts gone-host.ipa.pilot.internal and
// pwr-host.ipa.pilot.internal; sudo-no-rules was taken with no sudo rule
// at all. The stdout also carries the inspection of the roster's absent
// host pwc-host2, as a real decommission query would.
func ruleReferencesFixture(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "rule-references", name+".stdout"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Issue #104: the queries used `--host=`, which FreeIPA reads as
// `--hostcat`, so they never matched; with the old parser (count "Rule
// name:" lines) the real listings below would count every rule.
func TestRulesNamingHost_RealOutput(t *testing.T) {
	for _, tc := range []struct {
		fixture, fqdn string
		want          []string
	}{
		{"hbac-member-in-list", "pwr-host3.ipa.pilot.internal", []string{"pwr-hbac"}},
		{"hbac-member-in-list", "ipa1.ipa.pilot.internal", []string{"pwr-hbac"}},
		{"hbac-member-in-list", "PWR-HOST3.IPA.PILOT.INTERNAL", []string{"pwr-hbac"}},
		{"hbac-member-in-list", "pwr-host3", []string{"pwr-hbac"}},
		{"hbac-none", "gone-host.ipa.pilot.internal", nil},
		{"hbac-none", "pwc-host2.ipa.pilot.internal", nil},
		{"sudo-member", "pwr-host3.ipa.pilot.internal", []string{"pwr-sudo"}},
		{"sudo-external", "pwr-host.ipa.pilot.internal", []string{"pwr-sudo"}},
		{"sudo-external", "gone-host.ipa.pilot.internal", []string{"pwr-sudo"}},
		{"sudo-none", "pwc-host2.ipa.pilot.internal", nil},
		{"sudo-none", "pwr-host3.ipa", nil},
		{"sudo-no-rules", "pwr-host3.ipa.pilot.internal", nil},
	} {
		t.Run(tc.fixture+"/"+tc.fqdn, func(t *testing.T) {
			if got := rulesNamingHost(ruleReferencesFixture(t, tc.fixture), tc.fqdn); !slices.Equal(got, tc.want) {
				t.Fatalf("rulesNamingHost = %v, want %v", got, tc.want)
			}
		})
	}
}

// inspectFixture returns ansible-playbook stdout captured on 2026-10-15
// from a real decommission query against a disposable FreeIPA 4.13.4
// server whose roster had a tombstone: pwc-host2.ipa.pilot.internal,
// `state: absent`, already deleted. Besides the target's HOST_INSPECT the
// stdout carries the tombstone's, with "host not found".
//   - host-object-present-with-tombstone: host_object for
//     pwr-host3.ipa.pilot.internal, which exists and manages
//     HTTP/pwr-host3.ipa.pilot.internal.
//   - host-dns-present-with-tombstone: host_dns for
//     pwr-host.ipa.pilot.internal, whose A record 192.168.122.253 remains.
func inspectFixture(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "inspect", name+".stdout"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Issue #108: another host's "host not found" in the same stdout must not
// stand for the target.
func TestInspectionFor_ReadsOnlyTheTargetsBlocks(t *testing.T) {
	out := inspectFixture(t, "host-object-present-with-tombstone")
	target := mustInspectionFor(t, out, "pwr-host3.ipa.pilot.internal")
	if !strings.Contains(target, "HTTP/pwr-host3.ipa.pilot.internal") || notFoundPattern.MatchString(target) {
		t.Fatalf("target block wrong: %q", target)
	}
	if strings.Contains(target, "pwc-host2") || strings.Contains(target, "PLAY RECAP") {
		t.Fatalf("target block reaches past its message: %q", target)
	}
	if tomb := mustInspectionFor(t, out, "PWC-HOST2.ipa.pilot.internal"); !notFoundPattern.MatchString(tomb) {
		t.Fatalf("tombstone block wrong: %q", tomb)
	}
	if plain := mustInspectionFor(t, hostShowNotFound, "web1.ipa.pilot.internal"); plain != hostShowNotFound {
		t.Fatalf("text without markers changed: %q", plain)
	}
}

func TestFreeIPAProvider_TombstoneDoesNotHideTheTarget(t *testing.T) {
	hostObject := inspectFixture(t, "host-object-present-with-tombstone")
	hostDNS := inspectFixture(t, "host-dns-present-with-tombstone")
	exec := func(args []string) (*ansible.Result, error) {
		switch queryKind(args) {
		case "host_dns":
			if argsContain(args, "pilot_decommission_target_fqdn=pwr-host3.") {
				return &ansible.Result{Stdout: dnsShowNotFound}, nil
			}
			return &ansible.Result{Stdout: hostDNS}, nil
		case "hbac_references", "sudo_references":
			return &ansible.Result{Stdout: mustInspectionFor(t, ruleReferencesFixture(t, "sudo-no-rules"), "pwr-host3.ipa.pilot.internal")}, nil
		default:
			if argsContain(args, "pilot_decommission_target_fqdn=pwr-host.") {
				return &ansible.Result{Stdout: hostShowNotFound}, nil
			}
			return &ansible.Result{Stdout: hostObject}, nil
		}
	}

	t.Run("converge step is not done while the host exists", func(t *testing.T) {
		p, _ := testProvider(t, exec)
		ex, err := p.ExecutorForStep(Step{Provider: FreeIPAClientProviderID, Action: ActionFreeIPAIdentityApplyConverge, TargetIdentity: "pwr-host3.ipa.pilot.internal", Params: map[string]string{"inventory_alias": "pwr-host3"}})
		if err != nil {
			t.Fatal(err)
		}
		if done, err := ex.Inspect(context.Background()); err != nil || done {
			t.Fatalf("Inspect() = %v, %v; want not converged", done, err)
		}
	})

	t.Run("Plan still blocks on the unknown service principal", func(t *testing.T) {
		p, _ := testProvider(t, exec)
		_, err := p.Plan(context.Background(), PlanInput{HostName: "pwr-host3", FQDN: "pwr-host3.ipa.pilot.internal"})
		if !errors.Is(err, ErrUnknownServicePrincipal) {
			t.Fatalf("Plan() error = %v, want ErrUnknownServicePrincipal", err)
		}
	})

	t.Run("Verify reports the host object", func(t *testing.T) {
		p, _ := testProvider(t, exec)
		results, err := p.Verify(context.Background(), VerifyInput{HostName: "pwr-host3", FQDN: "pwr-host3.ipa.pilot.internal"})
		if err != nil {
			t.Fatal(err)
		}
		if got := findVerification(t, results, "host_object").Status; got != "active_residue" {
			t.Fatalf("host_object = %q, want active_residue", got)
		}
		if got := findVerification(t, results, "service_principal").Status; got != "unknown_ownership" {
			t.Fatalf("service_principal = %q, want unknown_ownership", got)
		}
	})

	t.Run("Verify reports the DNS record", func(t *testing.T) {
		p, _ := testProvider(t, exec)
		results, err := p.Verify(context.Background(), VerifyInput{HostName: "pwr-host", FQDN: "pwr-host.ipa.pilot.internal"})
		if err != nil {
			t.Fatal(err)
		}
		if got := findVerification(t, results, "host_dns").Status; got != "active_residue" {
			t.Fatalf("host_dns = %q, want active_residue", got)
		}
	})
}

// mustInspectionFor is inspectionFor for an output these tests know is not masked.
func mustInspectionFor(t *testing.T, stdout, fqdn string) string {
	t.Helper()
	text, err := inspectionFor(stdout, fqdn)
	if err != nil {
		t.Fatalf("inspectionFor(%q): %v", fqdn, err)
	}
	return text
}

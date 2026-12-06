package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Issue #473 PR 2, merge-gate round 4: a per-repository s3.json that pilot wrote
// stays per-repository, with authentication on, when the last prefix or the last
// member leaves the inventory and the S3 host has no credential of its own.
// Without that, the mode went back to legacy, the legacy renderer (which needs
// this host's own credential) skipped, the per-repository renderer skipped in
// legacy mode, and the removed member's identity stayed active behind a green
// apply (and an unset path recreated the container without -s3.config, which is
// anonymous access to the repository objects).
//
// These tests run the production tasks (the identity tasks, both renderers and the
// production container command and mount expressions) with real ansible-playbook.
// Every credential is generated per run. The marker's name is read from the
// playbook, never typed here.

const (
	s3RenderPerRepoTask = "SeaweedFS — render s3.json with one limited identity"
	s3ContainerTask     = "SeaweedFS — run pilot-seaweedfs container (server -s3 mode)"
	s3KeptWarning       = "WARN(seaweedfs_s3_per_repository_kept)"
	s3UnreadableTag     = "FATAL(seaweedfs_s3_file_unreadable)"
)

// trProbe is what the probes read from one run.
type trProbe struct {
	Mode    string `json:"mode"`
	Sticky  bool   `json:"sticky"`
	Managed bool   `json:"managed"`
	Path    string `json:"path"`
	Command string `json:"-"`
	Volumes []string
}

// trOpts is s3Opts plus probes of the mode decision and of the production
// container command and volumes expressions. explicitPath false leaves the path
// unset (the production default applies) and redirects the default into the
// harness through the play var that is its one definition.
func trOpts(h *resticHarness, members []s3Member, seaweed map[string]any, explicitPath bool) resticRunOpts {
	o := s3Opts(h, members, seaweed)
	if !explicitPath {
		delete(o.Extra, "seaweedfs_s3_config_path")
		o.Extra["seaweedfs_s3_default_config_path"] = h.p("etc/seaweedfs/s3.json")
	}
	command, volumes := productionContainerArgs(h.t)
	inner := o.Transform
	o.Transform = func(play map[string]any) {
		inner(play)
		tasks := play["tasks"].([]any)
		probe := func(name, msg string) map[string]any {
			return map[string]any{"name": name, "tags": []string{"always"}, "ansible.builtin.debug": map[string]any{"msg": msg}}
		}
		play["tasks"] = append(tasks,
			probe("ZZ tr decision", "TR={{ {'mode': seaweedfs_s3_mode, 'sticky': seaweedfs_s3_mode_sticky | default(false), 'managed': seaweedfs_s3_file_managed | default(false), 'path': seaweedfs_s3_config_path} | to_json }}"),
			// The production strings, templated by ansible exactly as the container task would.
			probe("ZZ tr command", "CMD="+command),
			probe("ZZ tr volumes", "VOLS={{ ("+volumes+") | to_json }}"),
		)
	}
	o.OnlyTasks = append(o.OnlyTasks, "ZZ tr")
	return o
}

// productionContainerArgs reads the container task's command and volumes
// expressions from the playbook (the volumes one reduced to its inner expression).
func productionContainerArgs(t *testing.T) (command, volumes string) {
	t.Helper()
	play := loadFirstPlay(t, "seaweedfs-s3-apply.yml")
	for _, task := range pickTasks(play, func(n string) bool { return n == s3ContainerTask }) {
		args, _ := task.(map[string]any)["community.docker.docker_container"].(map[string]any)
		command, _ = args["command"].(string)
		volumes, _ = args["volumes"].(string)
	}
	volumes = strings.TrimSpace(volumes)
	if command == "" || !strings.HasPrefix(volumes, "{{") || !strings.HasSuffix(volumes, "}}") {
		t.Fatalf("the container task's command/volumes expressions were not found as expected: %q %q", command, volumes)
	}
	return command, strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(volumes, "{{"), "}}"))
}

func readTRProbe(t *testing.T, run resticRun) trProbe {
	t.Helper()
	var p trProbe
	after := func(name, tag string) string {
		task, ok := run.task(name)
		if !ok {
			t.Fatalf("probe %q did not run:\n%s", name, run.Raw)
		}
		_, v, _ := strings.Cut(task.Msg, tag)
		return v
	}
	if err := json.Unmarshal([]byte(after("ZZ tr decision", "TR=")), &p); err != nil {
		t.Fatalf("decision probe: %v\n%s", err, run.Raw)
	}
	p.Command = strings.TrimSpace(after("ZZ tr command", "CMD="))
	if err := json.Unmarshal([]byte(after("ZZ tr volumes", "VOLS=")), &p.Volumes); err != nil {
		t.Fatalf("volumes probe: %v\n%s", err, run.Raw)
	}
	return p
}

func (p trProbe) hasS3Config() bool {
	if !strings.Contains(p.Command, "-s3.config=") {
		return false
	}
	for _, v := range p.Volumes {
		if strings.HasSuffix(v, ":/etc/seaweedfs/s3.json:ro") {
			return true
		}
	}
	return false
}

// trApply applies and fails the test when the play fails.
func trApply(t *testing.T, h *resticHarness, o resticRunOpts, step string) (resticRun, trProbe) {
	t.Helper()
	run := h.run(o)
	if run.Failed() {
		t.Fatalf("%s: apply failed: %s\n%s", step, run.failureMsg(), run.Raw)
	}
	return run, readTRProbe(t, run)
}

func renderPerRepoChanged(run resticRun) bool {
	task, ok := run.task(s3RenderPerRepoTask)
	return ok && task.Changed
}

// requireNothingChanged is the idempotency assertion of every transition test.
func requireNothingChanged(t *testing.T, run resticRun, step string) {
	t.Helper()
	if run.anyChanged() {
		t.Fatalf("%s: a second apply must change nothing (no needless gateway restart):\n%s", step, run.Raw)
	}
}

func requireNoCredential(t *testing.T, h *resticHarness, secrets ...string) (s3Config, string) {
	t.Helper()
	cfg, raw := readS3Config(t, h)
	if n := len(credentialIdentities(cfg)); n != 0 {
		t.Fatalf("no identity with a credential may remain, got %d:\n%s", n, raw)
	}
	for _, s := range secrets {
		if strings.Contains(raw, s) {
			t.Fatalf("a removed credential is still in the file:\n%s", raw)
		}
	}
	requireOneMarker(t, cfg, raw)
	return cfg, raw
}

// TR1: the last per-repository member leaves; an explicit path; the S3 host has no
// credential of its own. Kills (each fails this test): removing the sticky
// condition from the mode (nothing renders, the old identity stays); rendering
// `{'identities': []}` for the managed file without the marker (the marker check
// and, on a real gateway, authentication are gone).
func TestRegression_SeaweedS3LastMemberLeavesRevokesItsIdentity(t *testing.T) {
	t.Parallel()
	k1, s1 := randHex(t), randHex(t)
	a := s3Member{host: "host-a", prefix: "a", key: k1, secret: s1}
	h := newResticHarness(t)

	run, p := trApply(t, h, trOpts(h, []s3Member{a}, nil, true), "first apply")
	if p.Mode != "per-repository" || p.Sticky || strings.Contains(run.messages(), s3KeptWarning) {
		t.Fatalf("an ordinary per-repository apply is not a kept mode: %+v\n%s", p, run.messages())
	}
	if cfg, raw := readS3Config(t, h); len(credentialIdentities(cfg)) != 1 {
		t.Fatalf("first file: %s", raw)
	} else {
		requireOneMarker(t, cfg, raw)
	}

	// The member leaves the restic-backup group.
	run, p = trApply(t, h, trOpts(h, nil, nil, true), "last member removed")
	if p.Mode != "per-repository" || !p.Sticky || !p.Managed || !p.hasS3Config() {
		t.Fatalf("the mode must stay per-repository and keep authentication on: %+v", p)
	}
	if !renderPerRepoChanged(run) {
		t.Fatalf("removing the last member must change the file:\n%s", run.Raw)
	}
	requireNoCredential(t, h, k1, s1)
	if msg := run.messages(); !strings.Contains(msg, s3KeptWarning) || strings.Contains(msg, k1) || strings.Contains(msg, s1) {
		t.Fatalf("the kept mode is announced, without any credential:\n%s", msg)
	}

	again, _ := trApply(t, h, trOpts(h, nil, nil, true), "reapply")
	requireNothingChanged(t, again, "reapply")
	requireNoCredential(t, h, k1, s1)

	// The member comes back: its identity is rendered again.
	trApply(t, h, trOpts(h, []s3Member{a}, nil, true), "member back")
	cfg, raw := readS3Config(t, h)
	if id, ok := identityByKey(cfg, k1); !ok || id.Credentials[0].SecretKey != s1 || len(credentialIdentities(cfg)) != 1 {
		t.Fatalf("the returning member must get its identity back:\n%s", raw)
	}
	requireOneMarker(t, cfg, raw)
}

// TR2: no path set (the production default applies), no credential of the host's
// own, the last member leaves. The container command must still carry -s3.config
// and its mount: a path that fell back to "" recreated the container without it,
// which is anonymous access. Kills: removing the sticky condition from the mode.
func TestRegression_SeaweedS3LastMemberLeavesKeepsAuthenticationWithoutAPath(t *testing.T) {
	t.Parallel()
	k1, s1 := randHex(t), randHex(t)
	h := newResticHarness(t)

	_, p := trApply(t, h, trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, false), "first apply")
	if !p.hasS3Config() || p.Path != h.p("etc/seaweedfs/s3.json") {
		t.Fatalf("the default path is mounted with -s3.config: %+v", p)
	}
	_, p = trApply(t, h, trOpts(h, nil, nil, false), "last member removed")
	if p.Mode != "per-repository" || !p.hasS3Config() || p.Path != h.p("etc/seaweedfs/s3.json") {
		t.Fatalf("the container must still be started with -s3.config and the file mounted (anonymous otherwise): %+v", p)
	}
	requireNoCredential(t, h, k1, s1)
}

// TR3: every prefix is removed and the members share one key; the S3 host has no
// credential of its own. The file is rewritten to the one root-scoped identity
// of the remaining key: the removed key is gone and the member's own key works.
// Kills: removing the sticky condition (the file is not updated: the removed key
// stays valid and the remaining key is... not even rendered).
func TestRegression_SeaweedS3PrefixesRemovedWithOneKeyLeftRewritesTheFile(t *testing.T) {
	t.Parallel()
	k1, s1, k2, s2 := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	a := s3Member{host: "host-a", prefix: "a", key: k1, secret: s1}
	b := s3Member{host: "host-b", prefix: "b", key: k2, secret: s2}
	trApply(t, h, trOpts(h, []s3Member{a, b}, nil, true), "first apply")

	aRoot := s3Member{host: "host-a", key: k1, secret: s1}
	bRoot := s3Member{host: "host-b", key: k1, secret: s1}
	run, p := trApply(t, h, trOpts(h, []s3Member{aRoot, bRoot}, nil, true), "prefixes removed")
	if p.Mode != "per-repository" || !p.Sticky {
		t.Fatalf("kept per-repository by the marker: %+v", p)
	}
	if !renderPerRepoChanged(run) {
		t.Fatalf("the file must be rewritten:\n%s", run.Raw)
	}
	cfg, raw := readS3Config(t, h)
	id, ok := identityByKey(cfg, k1)
	if !ok || len(credentialIdentities(cfg)) != 1 || id.Credentials[0].SecretKey != s1 {
		t.Fatalf("exactly one credential identity, the remaining key:\n%s", raw)
	}
	if want := scopedActions("pilot-restic-backup"); fmt.Sprint(id.Actions) != fmt.Sprint(want) {
		t.Fatalf("the remaining key is scoped to the bucket root, want %v:\n%s", want, raw)
	}
	if strings.Contains(raw, k2) || strings.Contains(raw, s2) {
		t.Fatalf("the removed key must be gone:\n%s", raw)
	}
	requireOneMarker(t, cfg, raw)
	again, _ := trApply(t, h, trOpts(h, []s3Member{aRoot, bRoot}, nil, true), "reapply")
	requireNothingChanged(t, again, "reapply")
}

// TR4: a member moves to another gateway; this gateway keeps only the marker.
// Kills: removing the sticky condition.
func TestRegression_SeaweedS3MemberMovingToAnotherGatewayIsRevokedHere(t *testing.T) {
	t.Parallel()
	k1, s1 := randHex(t), randHex(t)
	h := newResticHarness(t)
	two := func(target string) resticRunOpts {
		o := trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, true)
		o.HostVars["host-a"]["restic_s3_target_host"] = target
		o.Groups["seaweedfs-s3"] = []string{"localhost", "gw2"}
		return o
	}
	trApply(t, h, two("localhost"), "member on this gateway")
	if cfg, raw := readS3Config(t, h); len(credentialIdentities(cfg)) != 1 {
		t.Fatalf("this gateway carries the member:\n%s", raw)
	}
	run, _ := trApply(t, h, two("gw2"), "member moved")
	if !renderPerRepoChanged(run) {
		t.Fatalf("the file must change:\n%s", run.Raw)
	}
	requireNoCredential(t, h, k1, s1)
}

// TR5: --check predicts the change and writes nothing. Kills: giving the read
// tasks `when: not ansible_check_mode` (they skip, the mode falls back to legacy,
// the render task reports changed=false and --check promises "nothing to do").
func TestRegression_SeaweedS3CheckModePredictsTheRevocation(t *testing.T) {
	t.Parallel()
	k1, s1 := randHex(t), randHex(t)
	h := newResticHarness(t)
	trApply(t, h, trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, true), "first apply")
	before, _ := h.read("etc/seaweedfs/s3.json")

	o := trOpts(h, nil, nil, true)
	o.Check = true
	run, p := trApply(t, h, o, "--check")
	if !p.Managed || p.Mode != "per-repository" {
		t.Fatalf("the read tasks run in --check: %+v", p)
	}
	if !renderPerRepoChanged(run) {
		t.Fatalf("--check must report the file as changed:\n%s", run.Raw)
	}
	if after, _ := h.read("etc/seaweedfs/s3.json"); after != before {
		t.Fatalf("--check wrote the file:\n%s", after)
	}
}

// TR6: tag-scoped runs. The decision tasks are always, so --tags s3-C1 keeps
// -s3.config in the container command; --tags seaweedfs-s3 rewrites the file.
// Kills: dropping `always` from the read/decision tasks (under --tags s3-C1 the
// managed fact stays at the reset value false, the path falls back to "" and the
// container loses -s3.config). The AlwaysTag lints do not see this, because Reset
// sets the fact first.
func TestRegression_SeaweedS3TaggedRunsKeepAuthentication(t *testing.T) {
	t.Parallel()
	k1, s1 := randHex(t), randHex(t)
	for _, tc := range []struct {
		name, tag string
		rewrites  bool
	}{
		{"seaweedfs-s3 rewrites the file to the marker", "seaweedfs-s3", true},
		{"s3-C1 keeps -s3.config and leaves the file to the full run", "s3-C1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, explicit := range []bool{true, false} {
				h := newResticHarness(t)
				trApply(t, h, trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, explicit), "first apply")
				o := trOpts(h, nil, nil, explicit)
				o.Tags = []string{tc.tag}
				run, p := trApply(t, h, o, "tagged apply")
				if p.Mode != "per-repository" || !p.hasS3Config() {
					t.Fatalf("explicit=%v: -s3.config must stay: %+v", explicit, p)
				}
				if tc.rewrites {
					requireNoCredential(t, h, k1, s1)
				} else if _, raw := readS3Config(t, h); !strings.Contains(raw, k1) || run.anyChanged() {
					t.Fatalf("explicit=%v: only the full run (or --tags seaweedfs-s3) rewrites the file:\n%s", explicit, raw)
				}
			}
		})
	}
}

// PS1: a hand-written file is never overwritten and never parsed into a new
// failure mode: no member, no credential of the host's own, no marker. Kills:
// deciding "managed" from the file's existence; deciding it from an identity name
// that looks like pilot's (restic-<8 hex>).
func TestRegression_SeaweedS3HandWrittenFileIsNeverTakenOver(t *testing.T) {
	t.Parallel()
	key, secret := randHex(t), randHex(t)
	for _, tc := range []struct{ name, content string }{
		{"a legacy-shaped file", fmt.Sprintf(legacyS3JSON, key, secret)},
		{"a file with an identity named like pilot's per-key ones, no marker",
			fmt.Sprintf(`{"identities":[{"name":%q,"credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Read","Write"]}]}`+"\n", identityName(key), key, secret)},
		{"a file that is not JSON at all", "# written by hand, key " + key + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			h.write("etc/seaweedfs/s3.json", tc.content, 0o600)
			run, p := trApply(t, h, trOpts(h, nil, nil, true), "apply")
			if p.Managed || p.Mode != "legacy" {
				t.Fatalf("a hand-written file is not managed: %+v", p)
			}
			if got, _ := h.read("etc/seaweedfs/s3.json"); got != tc.content {
				t.Fatalf("a hand-written file must be left byte for byte:\n%s", got)
			}
			requireNothingChanged(t, run, "hand-written file")
		})
	}
}

// PS2: pilot manages the file and the S3 host now has a credential of its own: the
// mode goes back to legacy, the file is the legacy file exactly, the marker is
// gone. Kills: a sticky condition without `not gateway_has_credentials`.
func TestRegression_SeaweedS3OwnCredentialHandsTheFileBackToLegacy(t *testing.T) {
	t.Parallel()
	k1, s1, g, gs := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	trApply(t, h, trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, true), "first apply")

	own := map[string]any{"restic_aws_access_key_id": g, "restic_aws_secret_access_key": gs}
	run, p := trApply(t, h, trOpts(h, nil, own, true), "own credential")
	if p.Mode != "legacy" || p.Sticky {
		t.Fatalf("a host with its own credential is legacy again: %+v", p)
	}
	if got, _ := h.read("etc/seaweedfs/s3.json"); got != fmt.Sprintf(legacyS3JSON, g, gs) {
		t.Fatalf("the file must be exactly the legacy file:\n%s", got)
	}
	if !run.anyChanged() {
		t.Fatalf("the file changed:\n%s", run.Raw)
	}
	again, _ := trApply(t, h, trOpts(h, nil, own, true), "reapply")
	requireNothingChanged(t, again, "reapply")
}

// PS4: a fresh host (no file, no credential, no member) is still anonymous with
// nothing rendered. Kills: a sticky condition that does not require the marker.
func TestRegression_SeaweedS3FreshHostStaysAnonymous(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	run, p := trApply(t, h, trOpts(h, nil, nil, false), "fresh host")
	if p.Mode != "legacy" || p.Path != "" || p.hasS3Config() || strings.Contains(p.Command, "-s3.config") {
		t.Fatalf("a host that never had a file is anonymous, as before: %+v", p)
	}
	if h.exists("etc/seaweedfs/s3.json") || run.anyChanged() {
		t.Fatalf("nothing may be rendered:\n%s", run.Raw)
	}
}

// PS6: with another S3 user present, the refusal of a kept per-repository mode
// names the real exits (the host's own credential, or deleting the file); removing
// the prefixes alone is no exit. Kills: leaving the old message.
func TestRegression_SeaweedS3KeptModeConsumerRefusalNamesTheRealExit(t *testing.T) {
	t.Parallel()
	k1, s1, tk, ts := randHex(t), randHex(t), randHex(t), randHex(t)
	h := newResticHarness(t)
	trApply(t, h, trOpts(h, []s3Member{{host: "host-a", prefix: "a", key: k1, secret: s1}}, nil, true), "first apply")
	before, _ := h.read("etc/seaweedfs/s3.json")

	o := s3ConsumerOpts(h, nil, nil, s3Consumer{"prometheus-1", "prometheus", map[string]any{"thanos_aws_access_key_id": tk, "thanos_aws_secret_access_key": ts}})
	run := h.run(o)
	if !run.Failed() || !strings.Contains(run.failureMsg(), unmanagedConsumerTag) {
		t.Fatalf("an alias consumer is refused under the kept mode: failed=%v %q", run.Failed(), run.failureMsg())
	}
	msg := run.failureMsg()
	for _, want := range []string{"S3 host its own restic_aws_access_key_id", "delete the s3.json on this host"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal must name the real exit %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, k1) || strings.Contains(msg, tk) || strings.Contains(msg, ts) {
		t.Errorf("no credential in the message")
	}
	if got, _ := h.read("etc/seaweedfs/s3.json"); got != before {
		t.Fatalf("a refused run leaves the file alone")
	}
}

// A file that carries the marker but is not valid JSON fails closed with the
// reason and without the content, and is not rewritten. A secret in the file never
// reaches the output (the read and parse tasks keep no_log here, as in production).
func TestRegression_SeaweedS3MarkedButUnreadableFileFailsClosed(t *testing.T) {
	t.Parallel()
	secret := randHex(t)
	h := newResticHarness(t)
	content := `{"identities": [ {"name": "` + s3ManagedMarker(t) + `"}, {"secretKey": "` + secret + `" ` + "\n"
	h.write("etc/seaweedfs/s3.json", content, 0o600)
	o := trOpts(h, nil, nil, true)
	o.KeepNoLog = []string{"Read the s3.json this host serves", "Parse the identity names"}
	run := h.run(o)
	gate, ok := run.task("Gate: a marked s3.json must be readable")
	if !run.Failed() || !ok || !gate.Failed || !strings.Contains(gate.Msg, s3UnreadableTag) {
		t.Fatalf("a marked file that cannot be read fails closed: failed=%v gate=%+v\n%s", run.Failed(), gate, run.Raw)
	}
	if strings.Contains(run.Raw, secret) {
		t.Fatalf("the file content must never reach the output")
	}
	if got, _ := h.read("etc/seaweedfs/s3.json"); got != content {
		t.Fatalf("the file must be left alone")
	}
}

// §5.7: the marker name, the default path and the has-credentials expression are
// each defined once. Anything else reads the play var or the fact.
func s3SingleDefinitionProblems(raw, marker, defaultPath string) []string {
	var problems []string
	if n := strings.Count(raw, marker); n != 1 {
		problems = append(problems, fmt.Sprintf("the marker name %q must be written once (as the play var), found %d times", marker, n))
	}
	// The default path outside the container's own fixed mount point and -s3.config.
	stripped := strings.ReplaceAll(strings.ReplaceAll(raw, "-s3.config="+defaultPath, ""), ":"+defaultPath+":ro", "")
	if n := strings.Count(stripped, defaultPath); n != 1 {
		problems = append(problems, fmt.Sprintf("the default path %q must be written once (as the play var), found %d times outside the container mount", defaultPath, n))
	}
	for _, name := range []string{"restic_aws_access_key_id", "restic_aws_secret_access_key"} {
		// A read of this host's own credential as a decision: `name | …` or `name is …`.
		re := regexp.MustCompile(`\b` + name + `\s*(\||is\b)`)
		if n := len(re.FindAllString(raw, -1)); n != 1 {
			problems = append(problems, fmt.Sprintf("this host's %s is decided on once (the seaweedfs_s3_gateway_has_credentials fact), found %d reads", name, n))
		}
	}
	return problems
}

func TestRegression_SeaweedS3ManagedMarkerAndDefaultsHaveOneDefinition(t *testing.T) {
	t.Parallel()
	rawBytes, err := os.ReadFile("../../playbooks/apply/seaweedfs-s3-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)
	play := loadFirstPlay(t, "seaweedfs-s3-apply.yml")
	vars, _ := play["vars"].(map[string]any)
	marker, _ := vars["seaweedfs_s3_managed_marker"].(string)
	defaultPath, _ := vars["seaweedfs_s3_default_config_path"].(string)
	if marker == "" || defaultPath == "" {
		t.Fatalf("both play vars must exist: %q %q", marker, defaultPath)
	}
	if marker == "anonymous" {
		t.Fatal("anonymous has special meaning in SeaweedFS and must not be the marker")
	}
	if problems := s3SingleDefinitionProblems(raw, marker, defaultPath); len(problems) != 0 {
		t.Fatalf("%s", strings.Join(problems, "\n"))
	}

	// Who reads what: the mode, the path default and the legacy renderer read the
	// one has-credentials fact; the per-repository file carries the marker var.
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if !strings.Contains(text(vars["seaweedfs_s3_config_path"]), "seaweedfs_s3_gateway_has_credentials") ||
		!strings.Contains(text(vars["seaweedfs_s3_config_path"]), "seaweedfs_s3_default_config_path") {
		t.Errorf("the path default reads the credential fact and the default path var")
	}
	for name, want := range map[string]string{
		"Decide the S3 identity mode":                              "seaweedfs_s3_gateway_has_credentials",
		"SeaweedFS — render s3.json credentials (spec C6, C7)":     "seaweedfs_s3_gateway_has_credentials",
		s3RenderPerRepoTask:                                        "seaweedfs_s3_managed_marker",
		"Parse the identity names of a marked s3.json (read-only)": "seaweedfs_s3_managed_marker",
		"Decide whether pilot manages that s3.json per repository": "seaweedfs_s3_managed_marker",
	} {
		found := false
		for _, task := range pickTasks(play, func(n string) bool { return strings.HasPrefix(n, name) }) {
			found = true
			if !strings.Contains(text(task), want) {
				t.Errorf("task %q must read %s", name, want)
			}
		}
		if !found {
			t.Errorf("task %q not found: follow a rename", name)
		}
	}
	// The three decision tasks are always: a tag-scoped run must decide the same.
	for _, name := range []string{
		"Find the s3.json this host serves (read-only)", "Read the s3.json this host serves (read-only)",
		"Parse the identity names of a marked s3.json (read-only)", "Gate: a marked s3.json must be readable",
		"Decide whether pilot manages that s3.json per repository",
	} {
		for _, task := range pickTasks(play, func(n string) bool { return n == name }) {
			if tags := text(task.(map[string]any)["tags"]); tags != `["always"]` {
				t.Errorf("task %q must be tagged always, got %s", name, tags)
			}
			if _, skipsCheck := task.(map[string]any)["check_mode"]; skipsCheck {
				t.Errorf("task %q must run in --check too", name)
			}
		}
	}
}

// The single-definition lint fires on a second copy of each (negative control).
func TestS3SingleDefinitionLintFires(t *testing.T) {
	t.Parallel()
	rawBytes, err := os.ReadFile("../../playbooks/apply/seaweedfs-s3-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)
	vars, _ := loadFirstPlay(t, "seaweedfs-s3-apply.yml")["vars"].(map[string]any)
	marker, defaultPath := vars["seaweedfs_s3_managed_marker"].(string), vars["seaweedfs_s3_default_config_path"].(string)
	for _, tc := range []struct{ name, add string }{
		{"a second copy of the marker", "\n# x: '" + marker + "'\n"},
		{"a second copy of the default path", "\n# x: '" + defaultPath + "'\n"},
		{"a second decision on the host's own key id", "\n# x: {{ restic_aws_access_key_id | default('') }}\n"},
		{"a second decision on the host's own secret", "\n# x: {{ restic_aws_secret_access_key is defined }}\n"},
	} {
		if len(s3SingleDefinitionProblems(raw+tc.add, marker, defaultPath)) == 0 {
			t.Errorf("%s must be flagged", tc.name)
		}
	}
}

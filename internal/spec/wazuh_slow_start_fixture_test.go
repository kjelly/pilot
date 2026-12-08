package spec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	slowStartFixturePath = "../../playbooks/test/fixtures/wazuh-fim-slow-start-fixture.yml"
	versionWrapperPath   = "../../playbooks/test/fixtures/wazuh-version-topology.yml"
	slowWrapperPath      = "../../playbooks/test/fixtures/wazuh-version-slow-start-topology.yml"
)

// validateSlowStartWrapper checks wazuh-version-slow-start-topology.yml (Issue #475) against the wrapper of the version
// contract it extends: the same imports in the same order with the same keys, plus exactly one more, the slow-start
// fixture, immediately before the agents' apply with the agents' tag. A fixture that ran after the apply, or anywhere
// else, would slow nothing down that the apply starts, and any other difference would make a slow-start arm test a
// different chain than the version contract does.
func validateSlowStartWrapper(version, slow []byte) error {
	var v, s []map[string]any
	if err := yaml.Unmarshal(version, &v); err != nil {
		return err
	}
	if err := yaml.Unmarshal(slow, &s); err != nil {
		return err
	}
	const fim = "../../apply/wazuh-fim-apply.yml"
	at := -1
	for i, imp := range s {
		if imp["ansible.builtin.import_playbook"] == fim {
			at = i
		}
	}
	if at < 1 {
		return fmt.Errorf("the wrapper no longer imports %s after another playbook", fim)
	}
	fixture := s[at-1]
	if fixture["ansible.builtin.import_playbook"] != "wazuh-fim-slow-start-fixture.yml" {
		return fmt.Errorf("the import right before the agents' apply is %v, want wazuh-fim-slow-start-fixture.yml", fixture["ansible.builtin.import_playbook"])
	}
	if !reflect.DeepEqual(fixture["tags"], []any{"wazuh-fim"}) || fixture["when"] != nil || fixture["vars"] != nil || len(fixture) != 3 {
		return fmt.Errorf("the fixture import must carry the agents' tag [wazuh-fim] and no when or vars of its own, got %v", fixture)
	}
	rest := append(append([]map[string]any{}, s[:at-1]...), s[at:]...)
	if !reflect.DeepEqual(rest, v) {
		return fmt.Errorf("apart from the fixture import the wrapper must equal wazuh-version-topology.yml (same imports, order, tags, conditions); got %v want %v", rest, v)
	}
	return nil
}

func TestWazuhVersionSlowStartTopologyWrapper(t *testing.T) {
	version, err := os.ReadFile(versionWrapperPath)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := os.ReadFile(slowWrapperPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSlowStartWrapper(version, slow); err != nil {
		t.Fatal(err)
	}
	// The real wrapper must also be a valid version wrapper chain once the fixture import is removed, and the fixture it
	// imports must be the committed one.
	if _, err := os.Stat(slowStartFixturePath); err != nil {
		t.Fatal(err)
	}

	text := string(slow)
	fixtureImport := "- name: Make wazuh-agent.service slow (or failing) to start before the agents are applied\n  ansible.builtin.import_playbook: wazuh-fim-slow-start-fixture.yml\n  tags: [wazuh-fim]\n\n"
	agents := "- name: Deploy compatible Wazuh agents last\n  ansible.builtin.import_playbook: ../../apply/wazuh-fim-apply.yml\n  tags: [wazuh-fim]\n"
	if !strings.Contains(text, fixtureImport+agents) {
		t.Fatalf("test input: the fixture import is not directly before the agents' apply in the wrapper")
	}
	for name, mutated := range map[string]string{
		"the fixture runs after the agents":                strings.Replace(strings.Replace(text, fixtureImport+agents, agents+"\n"+fixtureImport, 1), "\n\n\n", "\n\n", 1),
		"the fixture is missing":                           strings.Replace(text, fixtureImport, "", 1),
		"the fixture has another tag":                      strings.Replace(text, fixtureImport, strings.Replace(fixtureImport, "tags: [wazuh-fim]", "tags: [wazuh-delivery]", 1), 1),
		"the fixture is limited":                           strings.Replace(text, fixtureImport, strings.Replace(fixtureImport, "tags: [wazuh-fim]", "tags: [wazuh-fim]\n  when: not ansible_check_mode", 1), 1),
		"the fixture sits before the manager":              strings.Replace(strings.Replace(text, fixtureImport, "", 1), "- name: Deploy the central Wazuh stack first\n", fixtureImport+"- name: Deploy the central Wazuh stack first\n", 1),
		"an import of the version chain is gone":           strings.Replace(text, "- name: Deploy the actual independent SIEM receiver before forwarding\n  ansible.builtin.import_playbook: ../../apply/log-server-apply.yml\n  tags: [log-server]\n", "", 1),
		"another import is added":                          text + "\n- name: another\n  ansible.builtin.import_playbook: ../../apply/dns-apply.yml\n  tags: [dns]\n",
		"the alert-delivery fixture is no longer deferred": strings.Replace(text, "  when: not ansible_check_mode\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if mutated == text {
				t.Fatal("test input: the mutation changed nothing")
			}
			if validateSlowStartWrapper(version, []byte(mutated)) == nil {
				t.Fatal("the wrapper checker accepted a wrapper that no longer matches the version chain plus the fixture")
			}
		})
	}
}

// slowStartRun is one run of the production fixture tasks against a temporary drop-in directory.
type slowStartRun struct {
	dir     string
	log     string // one line per `daemon-reload` the fixture asked for
	playbk  string
	t       *testing.T
	changed int
}

// newSlowStartHarness builds a play out of the fixture's REAL tasks and vars (read from the committed file), with exactly
// two substitutions that are not what is under test: the drop-in paths point into a temp directory (the fixture's own
// variables, overridden with -e), and the `ansible.builtin.systemd` task, which needs a live systemd and root, becomes a
// recorder that keeps the task's own `when:`, so what is verified is WHEN the fixture asks systemd to reload. owner and group
// are dropped for the same reason (the test does not run as root); mode and content are untouched.
func newSlowStartHarness(t *testing.T) *slowStartRun {
	t.Helper()
	requireAnsible(t)
	plays, _ := loadYAML(t, slowStartFixturePath).([]any)
	if len(plays) != 1 {
		t.Fatalf("the fixture must stay one play, has %d", len(plays))
	}
	fixture := plays[0].(map[string]any)
	dir := t.TempDir()
	h := &slowStartRun{dir: dir, log: filepath.Join(dir, "reloads"), t: t}
	var tasks []any
	replaced := 0
	for _, raw := range fixture["tasks"].([]any) {
		task := raw.(map[string]any)
		if _, ok := task["ansible.builtin.systemd"]; ok {
			replaced++
			task = map[string]any{
				"name":                  task["name"],
				"ansible.builtin.shell": "echo reload >> '" + h.log + "'",
				"when":                  task["when"],
				"changed_when":          false,
				"check_mode":            false, // would run in check mode too; the `when` is what must keep it from doing so
			}
		} else {
			for _, module := range []string{"ansible.builtin.file", "ansible.builtin.copy"} {
				if args, ok := task[module].(map[string]any); ok {
					delete(args, "owner")
					delete(args, "group")
				}
			}
		}
		tasks = append(tasks, task)
	}
	if replaced != 1 {
		t.Fatalf("the fixture must have exactly one systemd task, has %d", replaced)
	}
	play := []any{map[string]any{
		"hosts": "localhost", "connection": "local", "gather_facts": false,
		"vars": fixture["vars"], "tasks": tasks,
	}}
	raw, err := yaml.Marshal(play)
	if err != nil {
		t.Fatal(err)
	}
	h.playbk = filepath.Join(dir, "play.yml")
	if err := os.WriteFile(h.playbk, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *slowStartRun) slow() string {
	return filepath.Join(h.dir, "d", "zz-pilot-test-slow-start.conf")
}
func (h *slowStartRun) fail() string {
	return filepath.Join(h.dir, "d", "zz-pilot-test-fail-start.conf")
}

// run applies the fixture with the given extra vars and returns (combined output, exit error); h.changed is the PLAY RECAP's changed count.
func (h *slowStartRun) run(check bool, extra ...string) (string, error) {
	h.t.Helper()
	args := []string{"-i", "localhost,", h.playbk,
		"-e", "slow_start_dropin_dir=" + filepath.Join(h.dir, "d"),
		"-e", "slow_start_dropin=" + h.slow(),
		"-e", "slow_start_fail_dropin=" + h.fail()}
	for _, e := range extra {
		args = append(args, "-e", e)
	}
	if check {
		args = append(args, "--check")
	}
	cmd := exec.Command("ansible-playbook", args...)
	cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+filepath.Join(h.dir, "home"), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1")
	out, err := cmd.CombinedOutput()
	if m := regexp.MustCompile(`localhost\s*: ok=\d+\s+changed=(\d+)`).FindStringSubmatch(string(out)); m != nil {
		n, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			h.t.Fatalf("the PLAY RECAP's changed count %q is not a number: %v", m[1], convErr)
		}
		h.changed = n
	} else {
		h.changed = -1
	}
	return string(out), err
}

func (h *slowStartRun) reloads() int {
	raw, err := os.ReadFile(h.log)
	if err != nil {
		return 0
	}
	return strings.Count(string(raw), "reload")
}

func (h *slowStartRun) read(path string) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// TestRegression_WazuhFimSlowStartFixtureModes runs the fixture's production tasks and checks, for every mode, what ends
// up on disk, that a second run changes nothing and asks systemd for nothing, that switching modes leaves exactly one
// test drop-in, that check mode neither writes nor reloads, and that a bad input is refused before anything is written.
func TestRegression_WazuhFimSlowStartFixtureModes(t *testing.T) {
	const slowText = "[Service]\nExecStartPre=/bin/sleep 150\n"
	const failText = "[Service]\nExecStartPre=/bin/false\n"

	expect := func(t *testing.T, h *slowStartRun, wantSlow, wantFail string) {
		t.Helper()
		got, ok := h.read(h.slow())
		if wantSlow == "" && ok || wantSlow != "" && got != wantSlow {
			t.Fatalf("slow drop-in is %q (present=%v), want %q", got, ok, wantSlow)
		}
		got, ok = h.read(h.fail())
		if wantFail == "" && ok || wantFail != "" && got != wantFail {
			t.Fatalf("fail drop-in is %q (present=%v), want %q", got, ok, wantFail)
		}
	}
	apply := func(t *testing.T, h *slowStartRun, wantChange bool, extra ...string) {
		t.Helper()
		before := h.reloads()
		if out, err := h.run(false, extra...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if wantChange {
			if h.changed < 1 || h.reloads() != before+1 {
				t.Fatalf("a run that changed the host must report changes (changed=%d) and ask for exactly one daemon-reload (reloads %d -> %d)", h.changed, before, h.reloads())
			}
		} else if h.changed != 0 || h.reloads() != before {
			t.Fatalf("a run that changes nothing must be changed=0 (got %d) and ask for no daemon-reload (reloads %d -> %d)", h.changed, before, h.reloads())
		}
	}

	t.Run("present is the default and is idempotent", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, true)
		expect(t, h, slowText, "")
		apply(t, h, false)
	})
	t.Run("present with another delay rewrites only the delay", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, true, "slow_start_seconds=400")
		expect(t, h, "[Service]\nExecStartPre=/bin/sleep 400\n", "")
		apply(t, h, false, "slow_start_seconds=400")
		apply(t, h, true, "slow_start_seconds=150")
		expect(t, h, slowText, "")
	})
	t.Run("fail writes the failing drop-in only and is idempotent", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, true, "slow_start_mode=fail")
		expect(t, h, "", failText)
		apply(t, h, false, "slow_start_mode=fail")
	})
	t.Run("switching modes leaves exactly one test drop-in", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, true, "slow_start_mode=present")
		apply(t, h, true, "slow_start_mode=fail")
		expect(t, h, "", failText)
		apply(t, h, true, "slow_start_mode=present")
		expect(t, h, slowText, "")
	})
	t.Run("absent removes both and is idempotent", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, true, "slow_start_mode=present")
		apply(t, h, true, "slow_start_mode=absent")
		expect(t, h, "", "")
		apply(t, h, false, "slow_start_mode=absent")
		apply(t, h, true, "slow_start_mode=fail")
		apply(t, h, true, "slow_start_mode=absent")
		expect(t, h, "", "")
	})
	t.Run("absent on a host that never had either is a no-op", func(t *testing.T) {
		t.Parallel()
		h := newSlowStartHarness(t)
		apply(t, h, false, "slow_start_mode=absent")
	})
	t.Run("check mode neither writes nor reloads, in every mode", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"present", "fail", "absent"} {
			h := newSlowStartHarness(t)
			if out, err := h.run(true, "slow_start_mode="+mode); err != nil {
				t.Fatalf("mode %s in check mode: %v\n%s", mode, err, out)
			}
			expect(t, h, "", "")
			if h.reloads() != 0 {
				t.Fatalf("mode %s in check mode asked for a daemon-reload", mode)
			}
		}
		// Check mode on a host that has the drop-ins must not remove them either.
		h := newSlowStartHarness(t)
		apply(t, h, true, "slow_start_mode=present")
		before := h.reloads()
		if out, err := h.run(true, "slow_start_mode=absent"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		expect(t, h, slowText, "")
		if h.reloads() != before {
			t.Fatal("check mode asked for a daemon-reload while removing")
		}
	})
	t.Run("a bad input is refused before anything is written", func(t *testing.T) {
		t.Parallel()
		for _, extra := range [][]string{{"slow_start_mode=bogus"}, {"slow_start_seconds=0"}, {"slow_start_seconds=3601"}, {"slow_start_seconds=abc"}, {"slow_start_seconds=-5"}, {"slow_start_mode=fail", "slow_start_seconds=abc"}} {
			h := newSlowStartHarness(t)
			if _, err := h.run(false, extra...); err == nil {
				t.Fatalf("%v was accepted", extra)
			}
			expect(t, h, "", "")
			if h.reloads() != 0 {
				t.Fatalf("%v: a refused run asked for a daemon-reload", extra)
			}
		}
	})
}

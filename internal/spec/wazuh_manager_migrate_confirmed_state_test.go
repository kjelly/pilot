package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Class confirmed-state-not-rechecked-under-lock, third occurrence (kjelly/pilot#532 P2; before it kjelly/pilot#488 for
// the manager upgrade and #522 for the agent skew). Play A observed the source and the operator confirmed what it
// showed; `stop-source` runs under Play B's writer claim and re-reads the confirmed state before the first change. The
// helper's own behaviour (every refusal with its passing twin, and that nothing on the source changed) is run by
// TestWazuhManagerMigratePythonControls; what is locked here is the part only the playbook can do: hand the confirmed
// values to the helper, the same images string to both actions, and recover correctly when the helper refuses.
//
// The helper is a fake that logs its argv and answers from the scenario: these tests prove the parameters and the rescue
// path. That the source is not stopped, no journal is written and no restart policy changes is proven by the helper's
// controls (StackFake) and by the VM run, not by a fake.

const (
	migrateTestImages  = "wazuh/wazuh-manager:4.14.1=sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1" + ",wazuh/wazuh-indexer:4.14.1=sha256:" + "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2" + ",wazuh/wazuh-dashboard:4.14.1=sha256:" + "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
	migrateSourceMoved = "its state changed after the plan was shown"
)

func flagValue(argv []string, flag string) (string, bool) {
	i := slices.Index(argv, flag)
	if i < 0 || i+1 >= len(argv) {
		return "", false
	}
	return argv[i+1], true
}

func (r rescueRun) argvOf(action string) [][]string {
	var out [][]string
	for _, a := range r.Argv {
		if len(a) > 0 && a[0] == action {
			out = append(out, a)
		}
	}
	return out
}

// The production `Stop the source stack` and `Pull the three images` tasks hand the helper the version the operator
// confirmed (or, when no confirmation came, the version Play A observed) and ONE images string, the very string
// inspect-source reported. Each case has its twin: the confirmed value wins over the observed one, and the observed one is
// used only when there is none.
func TestRegression_WazuhManagerMigrateStopSourceIsHandedTheConfirmedState(t *testing.T) {
	stop, pull := bkTask(t, "Stop the source stack"), bkTask(t, "Pull the three images")
	cases := []struct {
		name      string
		confirmed string
		observed  string
		want      string
	}{
		{"pilot hotfix confirmed 4.14.1 and Play A saw the same", "4.14.1", "4.14.1", "4.14.1"},
		{"the confirmed value wins over what Play A saw", "4.14.1", "4.14.9", "4.14.1"},
		{"no confirmation (the vm-target chain): the version Play A observed is the confirmed one", "", "4.14.9", "4.14.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runRescueScenario(t, rescueScenario{Tasks: []any{pull, stop}, Confirmed: tc.confirmed, ObservedVersion: tc.observed, Images: migrateTestImages})
			if r.RC != 0 {
				t.Fatalf("rc = %d:\n%s", r.RC, r.Out)
			}
			stops, pulls := r.argvOf("stop-source"), r.argvOf("pull-images")
			if len(stops) != 1 || len(pulls) != 1 {
				t.Fatalf("stop-source ran %d times and pull-images %d times, want once each: %v", len(stops), len(pulls), r.Argv)
			}
			if got, ok := flagValue(stops[0], "--confirmed-version"); !ok || got != tc.want {
				t.Errorf("stop-source --confirmed-version = %q (present %v), want %q: %v", got, ok, tc.want, stops[0])
			}
			stopImages, ok1 := flagValue(stops[0], "--images")
			pullImages, ok2 := flagValue(pulls[0], "--images")
			if !ok1 || !ok2 || stopImages != pullImages || stopImages != migrateTestImages {
				t.Errorf("the two actions must read the same images string, byte for byte, from Play A's migrate_info.images: stop-source %q, pull-images %q, recorded %q", stopImages, pullImages, migrateTestImages)
			}
			if owner, ok := flagValue(stops[0], "--owner"); !ok || owner == "" {
				t.Errorf("stop-source lost its --owner: %v", stops[0])
			}
		})
	}
}

// The images string is written in one place and read by both actions: neither task may rebuild it from migrate_info
// (the old task zipped refs and image ids in Jinja next to the helper that parses them).
func TestRegression_WazuhManagerMigrateImagesStringHasOneDefinition(t *testing.T) {
	expressions := map[string]string{}
	for _, prefix := range []string{"Stop the source stack", "Pull the three images"} {
		text := taskText(t, bkTask(t, prefix))
		// The expression handed to --images is the same text in both tasks: a filter added to one of them (a case
		// change, a join) would make the two actions read different strings while a lowercase test fixture hides it.
		m := imagesExpression.FindStringSubmatch(text)
		if m == nil {
			t.Errorf("%q does not hand the helper --images {{ ... }}", prefix)
		} else {
			expressions[prefix] = strings.Join(strings.Fields(m[1]), " ")
		}
		if !strings.Contains(text, "migrate_info.images") {
			t.Errorf("%q does not read migrate_info.images", prefix)
		}
		for _, rebuilt := range []string{"containers.values()", "map(attribute='ref')", "map(attribute='image_id')", "zip("} {
			if strings.Contains(text, rebuilt) {
				t.Errorf("%q builds the images string itself (%s); the helper reports it once, in inspect-source", prefix, rebuilt)
			}
		}
	}
	if expressions["Stop the source stack"] != expressions["Pull the three images"] {
		t.Errorf("the two tasks hand the helper different images expressions: stop-source %q, pull-images %q",
			expressions["Stop the source stack"], expressions["Pull the three images"])
	}
}

var imagesExpression = regexp.MustCompile(`--images\s+(\{\{.*?\}\})`)

// When the helper refuses under the claim, before it changed anything (the source is not what was confirmed), the rescue
// must leave a source that never stopped exactly as it is and release the claims. The rescue is unchanged: resume-source
// with no journal of this run starts nothing and changes no policy, cleanup-target removes only what the target got
// before the claim, and the marker tells the operator A is running and answering. Every assertion has the passing twin
// in the last case: the same block with the helper accepting continues.
func TestRegression_WazuhManagerMigrateARefusalUnderTheClaimRecoversWithoutStoppingAnything(t *testing.T) {
	stop := bkTask(t, "Stop the source stack")
	typed := `{"error": "the source manager is at 4.14.11 now, the confirmed plan showed 4.14.1; ` + migrateSourceMoved +
		`. Nothing on the source was changed. Rerun pilot hotfix wazuh-manager-migrate to plan and confirm again.", "error_kind": "refused"}`
	r := runRescueScenario(t, rescueScenario{
		Tasks:     []any{stop},
		Confirmed: "4.14.1", ObservedVersion: "4.14.1", Images: migrateTestImages,
		Helper: map[string]rescueAnswer{"stop-source": {RC: 1, Out: typed}},
	})
	if r.RC != 2 {
		t.Fatalf("a refusal must fail the run (rc 2), got %d:\n%s", r.RC, r.Out)
	}
	for _, want := range []string{migrateSourceMoved, "4.14.11", "Nothing on the source was changed"} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("the output must carry the typed refusal; %q is missing:\n%s", want, r.Out)
		}
	}
	for _, never := range []string{"source-facts", "backup", "send", "restore", "start-target", "finish-source", "write-result"} {
		if r.count(never) != 0 {
			t.Errorf("%s ran after the source refused: %v", never, r.Events)
		}
	}
	order := []string{"stop-source", "stop-target", "resume-source", "cleanup-target"}
	for i, a := range order {
		if r.count(a) != 1 {
			t.Fatalf("%s ran %d times, want 1: %v", a, r.count(a), r.Events)
		}
		if i > 0 && r.index(order[i-1]) > r.index(a) {
			t.Errorf("%s ran before %s: %v", a, order[i-1], r.Events)
		}
	}
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "yes", "target_cleaned": "yes", "claims_kept": "no"})
	if r.count("writer-release") != 2 || r.count("key-remove") != 2 {
		t.Errorf("both claims are released and both keys removed after the proven recovery: %v", r.Events)
	}

	ok := runRescueScenario(t, rescueScenario{Tasks: []any{stop}, Confirmed: "4.14.1", ObservedVersion: "4.14.1", Images: migrateTestImages})
	if ok.RC != 0 || ok.Marker != nil || ok.count("resume-source") != 0 || ok.count("stop-target") != 0 {
		t.Errorf("the passing twin (the helper accepts): rc %d marker %v events %v\n%s", ok.RC, ok.Marker, ok.Events, ok.Out)
	}
}

// Play A's gate: the plan the operator confirmed must still be the state of the source. It needs both cases against a
// real ansible-playbook, each as the production task: equal passes; different refuses, says why and that nothing was
// changed; and it applies only in apply mode and only when pilot hotfix passed a confirmation.
func TestRegression_WazuhManagerMigratePlayAConfirmedVersionGate(t *testing.T) {
	migrateAnsiblePlaybook(t)
	gate := rescuePlayTask(t, migratePlays(t)[0], "Gate: the plan the operator confirmed is still the state of the source", false)
	run := func(observed string, extra ...string) (string, int) {
		dir := t.TempDir()
		play, err := yaml.Marshal([]any{map[string]any{
			"name": "confirmed", "hosts": "localhost", "connection": "local", "gather_facts": false,
			"vars":  map[string]any{"pilot_migrate_source": "localhost"},
			"tasks": []any{map[string]any{"ansible.builtin.set_fact": map[string]any{"migrate_version": observed}}, gate},
		}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "play.yml")
		if err := os.WriteFile(path, play, 0o644); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-i", "localhost,", path}, extra...)
		cmd := exec.Command("ansible-playbook", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"),
			"ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_INVENTORY_UNPARSED_WARNING=False")
		out, err := cmd.CombinedOutput()
		rc := 0
		if exit, ok := err.(*exec.ExitError); ok {
			rc = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("ansible-playbook did not run: %v\n%s", err, out)
		}
		return string(out), rc
	}
	if out, rc := run("4.14.1", "-e", "pilot_migrate_confirmed_version=4.14.1"); rc != 0 {
		t.Errorf("the confirmed version equal to the source's must pass (rc %d):\n%s", rc, out)
	}
	out, rc := run("4.14.11", "-e", "pilot_migrate_confirmed_version=4.14.1")
	if rc == 0 {
		t.Fatalf("a source at 4.14.11 against a confirmed 4.14.1 must refuse:\n%s", out)
	}
	for _, want := range []string{"4.14.11", "showed 4.14.1", migrateSourceMoved, "Nothing was changed"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("the refusal must say %q:\n%s", want, out)
		}
	}
	if out, rc := run("4.14.11"); rc != 0 {
		t.Errorf("without a confirmation (the vm-target chain) the gate is skipped (rc %d):\n%s", rc, out)
	}
	if out, rc := run("4.14.11", "-e", "pilot_migrate_confirmed_version=4.14.1", "-e", "pilot_migrate_mode=observe"); rc != 0 {
		t.Errorf("observe mode changes nothing and the gate is skipped (rc %d):\n%s", rc, out)
	}
}

// The one sentence every "the source is not what the operator confirmed" refusal carries is written once, in the
// helper (SOURCE_CHANGED), and quoted by Play A's gate, the runbook and the spec; a rewording in one place that the others
// do not follow is caught here (AGENTS.md section 5.7).
func TestRegression_WazuhManagerMigrateSourceChangedSentenceIsOneText(t *testing.T) {
	helper := readHotfixFile(t, migrateHelperPath)
	sentence := strings.Trim(pyConst(t, helper, "SOURCE_CHANGED"), "'")
	if sentence != migrateSourceMoved {
		t.Fatalf("the helper's SOURCE_CHANGED = %q, want %q", sentence, migrateSourceMoved)
	}
	flat := func(path string) string { return strings.Join(strings.Fields(readHotfixFile(t, path)), " ") }
	if !strings.Contains(flat(migratePlaybookPath), sentence+".") {
		t.Errorf("Play A's gate does not say %q", sentence)
	}
	for _, path := range []string{"../../docs/runbooks/hotfix-wazuh-manager-migrate.md", migrateSpecPath} {
		if !strings.Contains(flat(path), sentence) {
			t.Errorf("%s does not quote %q", path, sentence)
		}
	}
}

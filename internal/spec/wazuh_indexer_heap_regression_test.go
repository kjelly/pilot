package spec

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Indexer JVM heap (Issue #505, spec C13). The official bundle hard-codes
// -Xms1g -Xmx1g for the indexer; BASE had no inventory input, no validation
// and no verify row for it. These tests run the production tasks of
// wazuh-manager-apply.yml (picked out by name, run by real ansible-playbook
// against a real docker-compose.yml, see wazuh_indexer_heap_testlib_test.go).

// fakeDockerHealthy is a docker stand-in for the read tasks of a gate that
// passes: `compose config` answers what the upstream fixture resolves to.
const fakeDockerIndexerOneGiB = `echo '{"services":{"wazuh.indexer":{"environment":{"OPENSEARCH_JAVA_OPTS":"-Xms1g -Xmx1g"}}}}'`

// TestRegression_WazuhIndexerHeapInputGate: the input is validated before
// any task that touches Docker or the compose file. Accepted: a decimal whole
// number of MiB from 1024 to 31744, given as an integer or a string of digits;
// unset, "" and null mean "not managed". Everything else is refused by the gate
// with a sentinel task after it never reached and the (fake) Docker CLI never
// called; the accepted managed values do reach both, so the oracle can see.
func TestRegression_WazuhIndexerHeapInputGate(t *testing.T) {
	t.Parallel()
	type accept struct {
		name    string
		value   any // nil with set=false means unset
		set     bool
		managed bool
		mib     int
		opts    string
	}
	accepted := []accept{
		{name: "1024 renders as the upstream text", value: 1024, set: true, managed: true, mib: 1024, opts: "-Xms1g -Xmx1g"},
		{name: "string of digits", value: "4096", set: true, managed: true, mib: 4096, opts: "-Xms4g -Xmx4g"},
		{name: "31744 is the top of the range", value: 31744, set: true, managed: true, mib: 31744, opts: "-Xms31g -Xmx31g"},
		{name: "not a whole GiB renders in MiB", value: 3000, set: true, managed: true, mib: 3000, opts: "-Xms3000m -Xmx3000m"},
		{name: "1536 is not a whole GiB either", value: "1536", set: true, managed: true, mib: 1536, opts: "-Xms1536m -Xmx1536m"},
		{name: "unset", managed: false},
		{name: "empty string", value: "", set: true, managed: false},
		{name: "null", value: nil, set: true, managed: false},
	}
	for _, tc := range accepted {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			t.Parallel()
			vars := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB}
			if tc.set {
				vars["wazuh_indexer_heap_mb"] = tc.value
			}
			res := runHeap(t, heapCase{vars: vars, compose: heapFixtureText(t), fakeDocker: fakeDockerIndexerOneGiB,
				tasks:    heapConcat(heapInputTasks, heapReadTasks),
				sentinel: true,
				show:     "{'managed': wazuh_indexer_heap_managed | bool, 'mib': wazuh_indexer_heap_mib | int, 'opts': wazuh_indexer_java_opts | string}"})
			if res.failedName != "" {
				t.Fatalf("an accepted value was refused at %q: %s", res.failedName, res.failedMsg)
			}
			if !res.ran(heapSentinelTask) {
				t.Fatal("the sentinel after the gates did not run")
			}
			if got := res.show["managed"]; got != tc.managed {
				t.Errorf("managed = %v, want %v", got, tc.managed)
			}
			if tc.managed {
				if !jsonEqual(res.show["mib"], tc.mib) || res.show["opts"] != tc.opts {
					t.Errorf("derived mib=%v opts=%q, want %d %q", res.show["mib"], res.show["opts"], tc.mib, tc.opts)
				}
				// The oracle can see: a managed host that gets past the gates does call Docker.
				if len(res.dockerLog) == 0 {
					t.Error("a managed host passed the gates but the Docker CLI was never called, so the refusal cases below prove nothing")
				}
			} else if len(res.dockerLog) != 0 {
				t.Errorf("a host that does not manage the heap called Docker: %v", res.dockerLog)
			}
		})
	}

	refused := []struct {
		name  string
		value any
	}{
		{"zero", 0},
		{"negative", -1},
		{"below the minimum", 1023},
		{"above 31744", 31745},
		{"five digits above the range", 99999},
		{"six digits", 100000},
		{"4g", "4g"},
		{"4096m", "4096m"},
		{"leading zero", "04096"},
		{"float", 4096.5},
		{"decimal string", "4096.0"},
		{"true", true},
		{"false", false},
		{"text", "abc"},
		{"hex", "0x1000"},
		{"leading space", " 4096"},
		{"trailing space", "4096 "},
		{"plus sign", "+4096"},
		{"list", []any{4096}},
		{"mapping", map[string]any{"mb": 4096}},
	}
	for _, tc := range refused {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			t.Parallel()
			res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": tc.value},
				compose: heapFixtureText(t), fakeDocker: fakeDockerIndexerOneGiB,
				tasks:    heapConcat(heapInputTasks, heapReadTasks),
				sentinel: true})
			if res.failedName != heapInputGate {
				t.Fatalf("value %v: failed task = %q (%s), want the input gate", tc.value, res.failedName, res.failedMsg)
			}
			if res.ran(heapSentinelTask) {
				t.Error("the sentinel after the gate ran")
			}
			if len(res.dockerLog) != 0 {
				t.Errorf("Docker was called before the gate refused the value: %v", res.dockerLog)
			}
			if got := res.readCompose(t); got != heapFixtureText(t) {
				t.Error("the compose file changed")
			}
		})
	}
}

// TestRegression_WazuhIndexerHeapHeadroom: more than 75% of MemTotal is
// refused, more than 50% is a warning that changes nothing, and missing host
// facts fail closed. MemTotal is a little below the nominal size of the VM
// (#257): the boundary is on MemTotal as the kernel reports it.
func TestRegression_WazuhIndexerHeapHeadroom(t *testing.T) {
	t.Parallel()
	// 7940 MiB is what an 8 GiB guest typically reports: 75% is 5955, 50% is 3970.
	for _, tc := range []struct {
		name         string
		mem          any // nil: facts missing
		heap         int
		refused      bool
		warned       bool
		wantMessages []string
	}{
		{name: "exactly 75 percent passes", mem: 8192, heap: 6144, warned: true},
		{name: "one MiB over 75 percent is refused", mem: 8192, heap: 6145, refused: true, wantMessages: []string{"75% of MemTotal", "6145", "8192"}},
		{name: "guest MemTotal below nominal: 5955 passes", mem: 7940, heap: 5955, warned: true},
		{name: "guest MemTotal below nominal: 5956 is refused", mem: 7940, heap: 5956, refused: true},
		{name: "nominal 8 GiB would have allowed 6144 but MemTotal does not", mem: 7940, heap: 6144, refused: true},
		{name: "exactly 50 percent is not warned", mem: 7940, heap: 3970},
		{name: "one MiB over 50 percent is warned", mem: 7940, heap: 3971, warned: true},
		{name: "well under half: no warning", mem: 65536, heap: 4096},
		{name: "the default 1g on a 2 GiB host passes without a warning", mem: 2048, heap: 1024},
		{name: "1g on a 1 GiB host is refused", mem: 1024, heap: 1024, refused: true},
		{name: "facts missing fail closed", mem: nil, heap: 4096, refused: true, wantMessages: []string{"facts must be gathered"}},
		{name: "zero MemTotal fails closed", mem: 0, heap: 4096, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vars := map[string]any{"wazuh_indexer_heap_mb": tc.heap}
			if tc.mem != nil {
				vars["ansible_memtotal_mb"] = tc.mem
			}
			res := runHeap(t, heapCase{vars: vars, tasks: heapInputTasks, sentinel: true})
			if tc.refused {
				if res.failedName != heapHeadroomGate {
					t.Fatalf("failed task = %q (%s), want the headroom gate", res.failedName, res.failedMsg)
				}
				if res.ran(heapSentinelTask) {
					t.Error("the sentinel after the headroom gate ran")
				}
				for _, want := range tc.wantMessages {
					if !strings.Contains(res.failedMsg, want) {
						t.Errorf("gate message %q lacks %q", res.failedMsg, want)
					}
				}
				return
			}
			if res.failedName != "" {
				t.Fatalf("refused at %q: %s", res.failedName, res.failedMsg)
			}
			if got := res.ran(heapHeadroomWarn); got != tc.warned {
				t.Errorf("warning shown = %v, want %v", got, tc.warned)
			}
			// A warning is not a change: nothing in the input phase may report changed.
			for name, o := range res.by {
				if o.Changed {
					t.Errorf("%q reported changed", name)
				}
			}
			if tc.warned && !strings.Contains(res.by[heapHeadroomWarn].Msg, "WARN(wazuh_indexer_heap_over_half)") {
				t.Errorf("the warning has no stable code: %q", res.by[heapHeadroomWarn].Msg)
			}
		})
	}
}

// composeResolved returns what Compose resolves for the compose file in dir.
func composeResolved(t *testing.T, dir string) map[string]any {
	t.Helper()
	out, err := exec.Command("docker", "compose", "--project-name", "single-node", "--project-directory", dir,
		"-f", filepath.Join(dir, "docker-compose.yml"), "config", "--format", "json").Output()
	if err != nil {
		t.Fatalf("docker compose config: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// composeIndexerHeap is the OPENSEARCH_JAVA_OPTS Compose resolves for the
// indexer service.
func composeIndexerHeap(t *testing.T, dir string) string {
	t.Helper()
	services, _ := composeResolved(t, dir)["services"].(map[string]any)
	indexer, _ := services["wazuh.indexer"].(map[string]any)
	env, _ := indexer["environment"].(map[string]any)
	value, _ := env["OPENSEARCH_JAVA_OPTS"].(string)
	return value
}

// composeServiceHash is Compose's own config hash of one service: the value
// it compares with the running container to decide whether to recreate it.
func composeServiceHash(t *testing.T, dir, service string) string {
	t.Helper()
	out, err := exec.Command("docker", "compose", "--project-name", "single-node", "--project-directory", dir,
		"-f", filepath.Join(dir, "docker-compose.yml"), "config", "--hash", service).Output()
	if err != nil {
		t.Fatalf("docker compose config --hash %s: %v", service, err)
	}
	return strings.TrimSpace(string(out))
}

// heapRenderTasks is every production task of the heap's read and write side.
var heapRenderTasks = heapConcat(heapInputTasks, heapReadTasks, heapWriteTasks)

// TestRegression_WazuhIndexerHeapRendersIntoCompose runs the production read
// and write tasks against the real upstream compose file with the real
// `docker compose config`: the value lands on exactly the indexer line, the
// effective Compose configuration agrees, a rerun changes nothing, and a host
// that does not set the input is left byte for byte alone.
func TestRegression_WazuhIndexerHeapRendersIntoCompose(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	run := func(t *testing.T, dir, compose string, heap any) heapResult {
		t.Helper()
		vars := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB}
		if heap != nil {
			vars["wazuh_indexer_heap_mb"] = heap
		}
		return runHeap(t, heapCase{vars: vars, dir: dir, compose: compose, tasks: heapRenderTasks})
	}
	assertOnlyLine := func(t *testing.T, before, after, wantLine string) {
		t.Helper()
		b, a := strings.Split(before, "\n"), strings.Split(after, "\n")
		if len(a) != len(b) {
			t.Fatalf("line count %d -> %d", len(b), len(a))
		}
		changed := 0
		for i := range a {
			if a[i] != b[i] {
				changed++
				if a[i] != wantLine {
					t.Errorf("line %d = %q, want %q", i+1, a[i], wantLine)
				}
			}
		}
		if changed != 1 {
			t.Errorf("%d lines changed, want exactly the one indexer JVM options line", changed)
		}
	}

	t.Run("unset leaves the file alone", func(t *testing.T) {
		t.Parallel()
		res := run(t, "", heapFixtureText(t), nil)
		if res.failedName != "" {
			t.Fatalf("failed at %q: %s", res.failedName, res.failedMsg)
		}
		if res.ran(heapRewriteTask) {
			t.Error("the rewrite ran on a host that does not manage the heap")
		}
		for name, o := range res.by {
			if o.Changed {
				t.Errorf("%q changed an unmanaged host", name)
			}
		}
		if res.readCompose(t) != heapFixtureText(t) {
			t.Error("the compose file is not byte for byte the upstream file")
		}
	})

	for _, tc := range []struct {
		name string
		heap any
		line string
		opts string
	}{
		{"4096 renders whole GiB", 4096, `      - "OPENSEARCH_JAVA_OPTS=-Xms4g -Xmx4g"`, "-Xms4g -Xmx4g"},
		{"3000 renders in MiB", "3000", `      - "OPENSEARCH_JAVA_OPTS=-Xms3000m -Xmx3000m"`, "-Xms3000m -Xmx3000m"},
		{"31744 renders 31g", 31744, `      - "OPENSEARCH_JAVA_OPTS=-Xms31g -Xmx31g"`, "-Xms31g -Xmx31g"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			upstream := heapFixtureText(t)
			first := run(t, "", upstream, tc.heap)
			if first.failedName != "" {
				t.Fatalf("failed at %q: %s", first.failedName, first.failedMsg)
			}
			if !first.by[heapRewriteTask].Changed {
				t.Error("the first apply did not report the rewrite as changed")
			}
			assertOnlyLine(t, upstream, first.readCompose(t), tc.line)
			if got := composeIndexerHeap(t, first.dir); got != tc.opts {
				t.Errorf("Compose resolves %q, want %q", got, tc.opts)
			}
			written := first.readCompose(t)
			second := run(t, first.dir, "", tc.heap)
			if second.failedName != "" {
				t.Fatalf("second apply failed at %q: %s", second.failedName, second.failedMsg)
			}
			for name, o := range second.by {
				if o.Changed {
					t.Errorf("second apply: %q changed (not idempotent)", name)
				}
			}
			if second.readCompose(t) != written {
				t.Error("the second apply rewrote the file")
			}
		})
	}

	t.Run("1024 renders the upstream text unchanged", func(t *testing.T) {
		t.Parallel()
		upstream := heapFixtureText(t)
		res := run(t, "", upstream, 1024)
		if res.failedName != "" {
			t.Fatalf("failed at %q: %s", res.failedName, res.failedMsg)
		}
		if res.by[heapRewriteTask].Changed {
			t.Error("1024 changed the upstream file")
		}
		if res.readCompose(t) != upstream {
			t.Error("1024 is not byte for byte the upstream file")
		}
	})

	t.Run("quote styles are kept", func(t *testing.T) {
		t.Parallel()
		for name, line := range map[string]string{
			"unquoted":      `      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g`,
			"single quoted": `      - 'OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g'`,
		} {
			start := heapVariant(t, heapFixtureText(t), heapUpstreamLine, line)
			res := run(t, "", start, 4096)
			if res.failedName != "" {
				t.Fatalf("%s: failed at %q: %s", name, res.failedName, res.failedMsg)
			}
			want := strings.Replace(line, "-Xms1g -Xmx1g", "-Xms4g -Xmx4g", 1)
			assertOnlyLine(t, start, res.readCompose(t), want)
			if got := composeIndexerHeap(t, res.dir); got != "-Xms4g -Xmx4g" {
				t.Errorf("%s: Compose resolves %q", name, got)
			}
		}
	})

	// The read-back is the effective-state check on the write: if Compose still resolves the old value after
	// the line was rewritten (an override this role cannot see), the apply must stop before the compose up.
	// The stand-in `docker compose config` keeps answering 1g, as an unseen override would.
	t.Run("the read-back refuses a Compose that still resolves the old heap", func(t *testing.T) {
		t.Parallel()
		res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096},
			compose: heapFixtureText(t), fakeDocker: fakeDockerIndexerOneGiB, tasks: heapRenderTasks})
		if res.failedName != heapReadbackGate {
			t.Fatalf("failed task = %q (%s), want the read-back gate", res.failedName, res.failedMsg)
		}
		if !strings.Contains(res.failedMsg, "-Xms1g -Xmx1g") || !strings.Contains(res.failedMsg, "-Xms4g -Xmx4g") {
			t.Errorf("gate message %q does not name both the resolved and the rendered options", res.failedMsg)
		}
		if !res.by[heapRewriteTask].Changed {
			t.Error("the rewrite did not run before the read-back")
		}
	})

	t.Run("a heap change recreates only the indexer", func(t *testing.T) {
		t.Parallel()
		first := run(t, "", heapFixtureText(t), 4096)
		if first.failedName != "" {
			t.Fatalf("failed at %q: %s", first.failedName, first.failedMsg)
		}
		services := []string{"wazuh.manager", "wazuh.indexer", "wazuh.dashboard"}
		before := map[string]string{}
		for _, s := range services {
			before[s] = composeServiceHash(t, first.dir, s)
		}
		second := run(t, first.dir, "", 2048)
		if second.failedName != "" {
			t.Fatalf("failed at %q: %s", second.failedName, second.failedMsg)
		}
		for _, s := range services {
			changed := composeServiceHash(t, first.dir, s) != before[s]
			if changed != (s == "wazuh.indexer") {
				t.Errorf("%s: config hash changed = %v; only the indexer's may change (Compose recreates exactly the services whose hash changed)", s, changed)
			}
		}
	})
}

// TestRegression_WazuhIndexerHeapRefusesLayoutsItCannotRewrite: the compose
// file must have exactly one Indexer JVM options line in the shape the rewrite
// replaces, and that line must be what Compose resolves for wazuh.indexer.
// Anything else is refused with the file untouched and the rewrite never
// reached: ansible.builtin.replace alone reports ok when it matches nothing.
func TestRegression_WazuhIndexerHeapRefusesLayoutsItCannotRewrite(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	const indexerEnv = "    environment:\n" + heapUpstreamLine + "\n"
	upstream := heapFixtureText(t)
	dashboardEnvLine := "    environment:\n      - INDEXER_USERNAME=placeholder-not-a-user\n"
	for _, tc := range []struct {
		name, compose, want string
	}{
		{"the line is missing", heapVariant(t, upstream, heapUpstreamLine, `      - "bootstrap.memory_lock=true"`), "appears 0 times"},
		{"the line is duplicated", heapVariant(t, upstream, heapUpstreamLine, heapUpstreamLine+"\n"+heapUpstreamLine), "appears 2 times"},
		{"a comment mentions the option too", heapVariant(t, upstream, heapUpstreamLine, "      # was OPENSEARCH_JAVA_OPTS=-Xms512m\n"+heapUpstreamLine), "appears 2 times"},
		{"map syntax", heapVariant(t, upstream, indexerEnv, "    environment:\n      OPENSEARCH_JAVA_OPTS: \"-Xms1g -Xmx1g\"\n"), "not exactly a list item"},
		{"extra JVM options", heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g -XX:+UseG1GC"`), "not exactly a list item"},
		{"options in the other order", heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xmx1g -Xms1g"`), "not exactly a list item"},
		{"upper-case unit", heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xms1G -Xmx1G"`), "not exactly a list item"},
		{"an interpolation", heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=${INDEXER_HEAP:-1g}"`), "not exactly a list item"},
		{"the only line belongs to another service", heapVariant(t, heapVariant(t, upstream, heapUpstreamLine, `      - "bootstrap.memory_lock=true"`),
			dashboardEnvLine, dashboardEnvLine+heapUpstreamLine+"\n"), "not what Compose resolves for the wazuh.indexer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096},
				compose: tc.compose, tasks: heapRenderTasks})
			if res.failedName != heapLayoutGate {
				t.Fatalf("failed task = %q (%s), want the layout gate", res.failedName, res.failedMsg)
			}
			if !strings.Contains(res.failedMsg, tc.want) {
				t.Errorf("gate message %q lacks %q", res.failedMsg, tc.want)
			}
			if res.ran(heapRewriteTask) {
				t.Error("the rewrite ran after the layout gate refused")
			}
			if res.readCompose(t) != tc.compose {
				t.Error("the compose file changed")
			}
		})
	}

	t.Run("the layout gate also refuses a missing compose file in a real run", func(t *testing.T) {
		t.Parallel()
		res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096},
			tasks: heapRenderTasks})
		if res.failedName != heapLayoutGate || !strings.Contains(res.failedMsg, "does not exist") {
			t.Fatalf("failed task = %q (%s)", res.failedName, res.failedMsg)
		}
	})

	// The counterexample behind the gate: the rewrite task alone does not
	// fail on a file with no line to rewrite, it reports "ok" and the host
	// keeps the 1g default while the apply says success.
	t.Run("counterexample: the rewrite alone hides a missing line", func(t *testing.T) {
		t.Parallel()
		missing := heapVariant(t, upstream, heapUpstreamLine, `      - "bootstrap.memory_lock=true"`)
		res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096},
			compose: missing, tasks: heapConcat(heapInputTasks, []string{heapRewriteTask})})
		if res.failedName != "" || res.by[heapRewriteTask].Changed {
			t.Fatalf("the bare rewrite was expected to report ok with no change: failed=%q changed=%v", res.failedName, res.by[heapRewriteTask].Changed)
		}
	})
}

// TestRegression_WazuhIndexerHeapCheckModePreview: --check runs the input
// gate and the layout gate, reads the real files, writes nothing, reports
// nothing as changed, and says what a real run will do. A host that a
// controlled patch upgrade left in the previous release's directory is read
// where the coordinator says it is (a preview cannot move wazuh_single_node_dir
// as a real run does).
func TestRegression_WazuhIndexerHeapCheckModePreview(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	upstream := heapFixtureText(t)
	rendered4g := heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xms4g -Xmx4g"`)
	vars := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096}
	tasks := heapConcat(heapInputTasks, heapReadTasks)

	for _, tc := range []struct {
		name, compose, want string
	}{
		{"fresh host", "", "does not exist yet, so a fresh install renders -Xms4g -Xmx4g"},
		{"change from the default", upstream, "-Xms1g -Xmx1g -> -Xms4g -Xmx4g; the indexer container will be recreated by compose up (its data volume is kept)"},
		{"already rendered", rendered4g, "already renders -Xms4g -Xmx4g; the indexer container is not recreated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			compose := tc.compose
			if compose != "" {
				compose, _ = heapFixtureWithSecretsFrom(t, compose)
			}
			res := runHeap(t, heapCase{vars: vars, compose: compose, tasks: tasks, check: true})
			if res.failedName != "" {
				t.Fatalf("failed at %q: %s", res.failedName, res.failedMsg)
			}
			if got := res.by[heapPreviewTask].Msg; !strings.Contains(got, tc.want) {
				t.Errorf("preview %q lacks %q", got, tc.want)
			}
			for name, o := range res.by {
				if o.Changed {
					t.Errorf("%q reported changed in --check", name)
				}
			}
			if compose == "" {
				if _, err := os.Stat(res.composePath()); err == nil {
					t.Error("--check created the compose file")
				}
			} else if res.readCompose(t) != compose {
				t.Error("--check changed the compose file")
			}
		})
	}

	t.Run("the layout gate runs in --check", func(t *testing.T) {
		t.Parallel()
		bad := heapVariant(t, upstream, heapUpstreamLine, heapUpstreamLine+"\n"+heapUpstreamLine)
		res := runHeap(t, heapCase{vars: vars, compose: bad, tasks: tasks, check: true})
		if res.failedName != heapLayoutGate {
			t.Fatalf("failed task = %q (%s), want the layout gate", res.failedName, res.failedMsg)
		}
	})

	t.Run("the input gate runs in --check", func(t *testing.T) {
		t.Parallel()
		res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": "4g"},
			compose: upstream, tasks: tasks, check: true})
		if res.failedName != heapInputGate {
			t.Fatalf("failed task = %q (%s), want the input gate", res.failedName, res.failedMsg)
		}
	})

	// An upgraded host: the active project is the previous release's directory,
	// wazuh_single_node_dir (the requested release's) does not exist.
	t.Run("an upgraded host is read where the coordinator says", func(t *testing.T) {
		t.Parallel()
		active := t.TempDir()
		writeFile(t, filepath.Join(active, "docker-compose.yml"), upstream)
		coordinator := map[string]any{"stdout": `{"changed": false, "fresh": false, "directory": "` + active + `"}`, "rc": 0}
		show := "{'dir': wazuh_indexer_heap_dir}"
		preview := runHeap(t, heapCase{vars: vars, playVars: map[string]any{"wazuh_central_transaction": coordinator},
			tasks: tasks, check: true, show: show})
		if preview.failedName != "" {
			t.Fatalf("preview failed at %q: %s", preview.failedName, preview.failedMsg)
		}
		if preview.show["dir"] != active {
			t.Errorf("preview reads %v, want the coordinator's directory %s", preview.show["dir"], active)
		}
		if got := preview.by[heapPreviewTask].Msg; !strings.Contains(got, "-Xms1g -Xmx1g -> -Xms4g -Xmx4g") {
			t.Errorf("preview %q does not describe the change on the active directory", got)
		}
		// A real run has already replaced wazuh_single_node_dir with the
		// coordinator's directory, so the heap tasks read wazuh_single_node_dir.
		real := runHeap(t, heapCase{vars: vars, playVars: map[string]any{"wazuh_central_transaction": coordinator, "wazuh_single_node_dir": active},
			tasks: heapInputTasks, show: show})
		if real.failedName != "" || real.show["dir"] != active {
			t.Errorf("real run: failed=%q dir=%v", real.failedName, real.show["dir"])
		}
		other := runHeap(t, heapCase{vars: vars, playVars: map[string]any{"wazuh_central_transaction": coordinator},
			tasks: heapInputTasks, show: show})
		if other.failedName != "" || other.show["dir"] == active {
			t.Errorf("a real run must read wazuh_single_node_dir, not the coordinator's directory: failed=%q dir=%v", other.failedName, other.show["dir"])
		}
	})
}

// heapFixtureWithSecretsFrom replaces the placeholder password of an
// already-varied fixture with a runtime-generated sentinel.
func heapFixtureWithSecretsFrom(t *testing.T, compose string) (string, string) {
	t.Helper()
	const placeholder = "placeholder-not-a-credential"
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "heap-sentinel-" + hex.EncodeToString(raw)
	return strings.ReplaceAll(compose, placeholder, secret), secret
}

// TestRegression_WazuhIndexerHeapSecretsStayOutOfOutput: the compose file and
// its resolved configuration hold the stack's credentials. Every task that
// reads or writes them keeps them out of the output of -vvv --diff, in the
// default and in the JSON callback. The sentinel is generated at run time and
// never written to a committed file. The counterexamples remove each
// protection from the production task and require the sentinel to show: an
// oracle that cannot see a leak proves nothing.
func TestRegression_WazuhIndexerHeapSecretsStayOutOfOutput(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	guarded := []string{
		"Step 4c: Read the active Compose file (spec C13)",
		"Step 4c: Read the effective Compose configuration (spec C13)",
		heapRewriteTask,
		"Step 7c: Read back the effective Compose configuration (spec C13)",
	}
	run := func(t *testing.T, unguard string) (leaked bool, plain, jsonOut string) {
		t.Helper()
		compose, secret := heapFixtureWithSecrets(t)
		vars := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": 4096}
		tweak := func(name string, task map[string]any) {
			if name == unguard {
				delete(task, "no_log")
				delete(task, "diff")
			}
		}
		var outputs []string
		for _, plainOutput := range []bool{true, false} {
			res := runHeap(t, heapCase{vars: vars, compose: compose, tasks: heapRenderTasks, plainOutput: plainOutput,
				args: []string{"-vvv", "--diff"}, tweak: tweak})
			outputs = append(outputs, res.output)
			if !plainOutput && res.failedName != "" {
				t.Fatalf("the run failed at %q: %s", res.failedName, res.failedMsg)
			}
		}
		// The slurp result is the file in base64: look for it as well.
		b64 := base64.StdEncoding.EncodeToString([]byte(compose))
		for _, out := range outputs {
			if strings.Contains(out, secret) || strings.Contains(out, b64) {
				leaked = true
			}
		}
		return leaked, outputs[0], outputs[1]
	}
	t.Run("production tasks keep the credentials out of the output", func(t *testing.T) {
		t.Parallel()
		if leaked, _, _ := run(t, ""); leaked {
			t.Error("a credential reached the output of the production tasks")
		}
	})
	for _, name := range guarded {
		t.Run("counterexample: unprotected "+name, func(t *testing.T) {
			t.Parallel()
			if leaked, _, _ := run(t, name); !leaked {
				t.Errorf("removing no_log/diff from %q did not leak the sentinel: the oracle cannot see this leak", name)
			}
		})
	}
}

// TestRegression_WazuhIndexerHeapSnapshotAndRescue: the compose file joins the
// forwarding snapshot only on a host that manages the heap, and always at the
// end of the list (results[2] is read by position). When a run that rendered a
// heap fails, the rescue puts the file back and recreates only the indexer; a
// run that rendered nothing leaves the indexer alone; a host that does not
// manage the heap restores exactly the files it did before.
func TestRegression_WazuhIndexerHeapSnapshotAndRescue(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	upstream := heapFixtureText(t)
	rendered4g := heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xms4g -Xmx4g"`)

	const statTask = "Snapshot: inspect files before Wazuh forwarding mutation"
	// sandbox points the production snapshot list at a temporary directory;
	// the expression that appends the compose file stays the production one.
	sandbox := func(t *testing.T, root string) func(string, map[string]any) {
		replacer := map[string]string{
			"'/etc/hosts'":                              "'" + filepath.Join(root, "hosts") + "'",
			"'/etc/rsyslog.d/31-pilot-wazuh.conf'":      "'" + filepath.Join(root, "31-pilot-wazuh.conf") + "'",
			"'/etc/rsyslog.d/pilot-wazuh/profile.json'": "'" + filepath.Join(root, "profile.json") + "'",
			"'/etc/apparmor.d/local/usr.sbin.rsyslogd'": "'" + filepath.Join(root, "usr.sbin.rsyslogd") + "'",
		}
		return func(name string, task map[string]any) {
			if name != statTask {
				return
			}
			loop, _ := task["loop"].(string)
			for from, to := range replacer {
				if !strings.Contains(loop, from) {
					t.Fatalf("the production snapshot list no longer contains %s", from)
				}
				loop = strings.ReplaceAll(loop, from, to)
			}
			task["loop"] = loop
		}
	}
	vars := func(heap any) map[string]any {
		v := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB}
		if heap != nil {
			v["wazuh_indexer_heap_mb"] = heap
		}
		return v
	}

	type rescueCase struct {
		name            string
		heap            any
		compose         string
		failRewrite     bool // the compose file is gone when the rewrite runs
		wantRecreate    bool
		wantRestored    bool
		wantInSnapshots int
	}
	for _, tc := range []rescueCase{
		{name: "a rendered heap is rolled back and the indexer recreated", heap: 4096, compose: upstream, wantRecreate: true, wantRestored: true, wantInSnapshots: 6},
		{name: "a heap that was already rendered recreates nothing", heap: 4096, compose: rendered4g, wantRecreate: false, wantRestored: true, wantInSnapshots: 6},
		{name: "a failed rewrite counts as a touched file", heap: 4096, compose: upstream, failRewrite: true, wantRecreate: true, wantRestored: true, wantInSnapshots: 6},
		{name: "a host that does not manage the heap restores the five files only", heap: nil, compose: upstream, wantRecreate: false, wantRestored: true, wantInSnapshots: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			conf := filepath.Join(root, "ossec.conf")
			writeFile(t, conf, "<ossec_config/>\n")
			log := filepath.Join(root, "recreate.log")
			res := heapRescueRun(t, tc.compose, conf, log, tc.failRewrite, sandbox(t, root), vars(tc.heap))
			// The block fails on purpose and its rescue handles it: the run must still succeed.
			if !res.exitOK || !res.ran("Trigger controlled recovery") && !tc.failRewrite {
				t.Fatalf("the run did not end in a handled rescue (failed %q: %s)\n%s", res.failedName, res.failedMsg, res.output)
			}
			recreated := false
			if raw, err := os.ReadFile(log); err == nil && strings.TrimSpace(string(raw)) != "" {
				recreated = true
			}
			if recreated != tc.wantRecreate {
				t.Errorf("indexer recreated = %v, want %v", recreated, tc.wantRecreate)
			}
			if tc.wantRestored {
				if got := res.readCompose(t); got != tc.compose {
					t.Error("the rescue did not put the compose file back")
				}
			}
			if got := int(res.show["snapshots"].(float64)); got != tc.wantInSnapshots {
				t.Errorf("%d files in the snapshot, want %d", got, tc.wantInSnapshots)
			}
			if tc.heap != nil && res.show["last"] != filepath.Join(res.dir, "docker-compose.yml") {
				t.Errorf("the compose file is not the last snapshot entry: %v", res.show["last"])
			}
			if tc.heap == nil && res.show["snapshotsHaveCompose"] != false {
				t.Error("an unmanaged host snapshotted the compose file")
			}
		})
	}
}

// heapRescueRun runs the production snapshot and rewrite tasks in a block
// that then fails, with the production restore task in its rescue and a
// recorder in place of the indexer recreate (the real module needs a daemon;
// its `when` is the production one).
func heapRescueRun(t *testing.T, compose, conf, log string, failRewrite bool, sandbox func(string, map[string]any), vars map[string]any) heapResult {
	t.Helper()
	const (
		statTask    = "Snapshot: inspect files before Wazuh forwarding mutation"
		slurpTask   = "Snapshot: retain existing configuration content"
		restoreTask = "ROLLBACK — restore the previous files with their original metadata"
		recreate    = "ROLLBACK — recreate the indexer with its restored heap (spec C13)"
	)
	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	pick := func(name string) map[string]any {
		task := findNamedTask(t, play, name)
		sandbox(name, task)
		return task
	}
	recorder := pick(recreate)
	delete(recorder, "community.docker.docker_compose_v2")
	recorder["ansible.builtin.shell"] = "echo recreate >> " + log
	var block []any
	block = append(block, pick(statTask), pick(slurpTask))
	rewrite := pick(heapRewriteTask)
	if failRewrite {
		// The file vanished between the gate and the rewrite.
		block = append(block, map[string]any{"name": "remove the compose file", "ansible.builtin.file": map[string]any{
			"path": "{{ wazuh_single_node_dir }}/docker-compose.yml", "state": "absent"}})
	}
	block = append(block, rewrite, map[string]any{"name": "Trigger controlled recovery", "ansible.builtin.fail": map[string]any{"msg": "synthetic failure after the rewrite"}})
	rescue := []any{pick(restoreTask), recorder}
	show := "{'snapshots': wazuh_forward_snapshot_stat.results | length, " +
		"'last': (wazuh_forward_snapshot_stat.results | last).item, " +
		"'snapshotsHaveCompose': (wazuh_forward_snapshot_stat.results | map(attribute='item') | select('search', 'docker-compose.yml') | list | length) > 0}"
	return runHeap(t, heapCase{vars: vars, compose: compose,
		playVars: map[string]any{"wazuh_manager_conf": conf},
		// Only the facts the later tasks read are produced up front; the
		// snapshot, the rewrite and the rescue are in the block.
		tasks:      heapInputTasks[:3],
		extraTasks: []any{map[string]any{"block": block, "rescue": rescue}},
		show:       show})
}

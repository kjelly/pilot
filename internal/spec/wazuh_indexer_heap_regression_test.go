package spec

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
// number of MiB from 1024 to 31744 that is a multiple of 16, given as an
// integer or a string of digits; unset, "" and null mean "not managed".
// Everything else is refused by the gate with a sentinel task after it never
// reached and the (fake) Docker CLI never called; the accepted managed values
// do reach both, so the oracle can see.
//
// The multiple of 16 is not a style rule. The JVM rounds -Xms and -Xmx up to a
// multiple of its region size, so an unaligned request runs with a larger heap
// than the one rendered (5001 MiB ran as 5004 MiB on a real wazuh-indexer
// 4.14.1), which Step 11d and C13 refuse only after the indexer was recreated.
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
		{name: "not a whole GiB renders in MiB", value: 3008, set: true, managed: true, mib: 3008, opts: "-Xms3008m -Xmx3008m"},
		{name: "1536 is not a whole GiB either", value: "1536", set: true, managed: true, mib: 1536, opts: "-Xms1536m -Xmx1536m"},
		// A multiple of 16 that the JVM keeps as it is (the real capture: 5008 MiB runs as exactly 5008 MiB).
		{name: "5008 is a multiple of 16 and renders in MiB", value: 5008, set: true, managed: true, mib: 5008, opts: "-Xms5008m -Xmx5008m"},
		{name: "1040 is the first multiple of 16 above the minimum", value: 1040, set: true, managed: true, mib: 1040, opts: "-Xms1040m -Xmx1040m"},
		{name: "8512 as a string", value: "8512", set: true, managed: true, mib: 8512, opts: "-Xms8512m -Xmx8512m"},
		{name: "10000", value: 10000, set: true, managed: true, mib: 10000, opts: "-Xms10000m -Xmx10000m"},
		{name: "17008", value: 17008, set: true, managed: true, mib: 17008, opts: "-Xms17008m -Xmx17008m"},
		{name: "25008", value: 25008, set: true, managed: true, mib: 25008, opts: "-Xms25008m -Xmx25008m"},
		{name: "31728 is the last multiple of 16 below the top", value: 31728, set: true, managed: true, mib: 31728, opts: "-Xms31728m -Xmx31728m"},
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

	const rule = "multiple of 16"
	refused := []struct {
		name  string
		value any
		// want are the substrings the refusal message must contain; wantNot the ones it must not. A value
		// that is not a plain in-range integer gets the rule but no "nearest valid values" (that arithmetic
		// would be meaningless), and the message must still render.
		want, wantNot []string
	}{
		{name: "zero", value: 0},
		{name: "negative", value: -1},
		{name: "below the minimum", value: 1023},
		{name: "above 31744", value: 31745},
		{name: "five digits above the range", value: 99999},
		{name: "six digits", value: 100000},
		{name: "4g", value: "4g"},
		{name: "4096m", value: "4096m"},
		{name: "leading zero", value: "04096"},
		{name: "float", value: 4096.5},
		{name: "decimal string", value: "4096.0"},
		{name: "true", value: true},
		{name: "false", value: false},
		{name: "text", value: "abc"},
		{name: "hex", value: "0x1000"},
		{name: "leading space", value: " 4096"},
		{name: "trailing space", value: "4096 "},
		{name: "plus sign", value: "+4096"},
		{name: "list", value: []any{4096}},
		{name: "mapping", value: map[string]any{"mb": 4096}},
		// In range, whole, decimal, and not a multiple of 16: the JVM would run another heap than the rendered one.
		// The first five are the values the JVM was observed to round up (see the alignment test below).
		{name: "5001 (observed to run as 5004 MiB)", value: 5001, want: []string{"5001", "4992 and 5008"}},
		{name: "1025", value: 1025, want: []string{"1024 and 1040"}},
		{name: "3001", value: 3001, want: []string{"2992 and 3008"}},
		{name: "4097", value: 4097, want: []string{"4096 and 4112"}},
		{name: "8500", value: 8500, want: []string{"8496 and 8512"}},
		{name: "10500", value: 10500, want: []string{"10496 and 10512"}},
		{name: "17000", value: 17000, want: []string{"16992 and 17008"}},
		{name: "25000", value: 25000, want: []string{"24992 and 25008"}},
		{name: "31743 (the nearest legal value above is the top of the range)", value: 31743, want: []string{"31728 and 31744"}},
		{name: "1041 is one above the first multiple of 16", value: 1041, want: []string{"1040 and 1056"}},
		{name: "3000, the value an earlier revision accepted", value: 3000, want: []string{"2992 and 3008"}},
		{name: "unaligned as a string", value: "5001", want: []string{"4992 and 5008"}},
	}
	// Every refusal states the rule; only plain in-range integers get a suggestion.
	for i := range refused {
		refused[i].want = append(refused[i].want, rule)
		if len(refused[i].want) == 1 {
			refused[i].wantNot = append(refused[i].wantNot, "nearest valid values")
		}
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
			for _, want := range tc.want {
				if !strings.Contains(res.failedMsg, want) {
					t.Errorf("the refusal %q does not contain %q", res.failedMsg, want)
				}
			}
			for _, bad := range tc.wantNot {
				if strings.Contains(res.failedMsg, bad) {
					t.Errorf("the refusal %q contains %q, which is meaningless for %v", res.failedMsg, bad, tc.value)
				}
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

// heapObservedJVMHeap is one observation of what a JVM does with -Xms=-Xmx=requested.
type heapObservedJVMHeap struct {
	requested, effective int // MiB
	source               string
}

const (
	heapObservedIndexer = "wazuh-indexer 4.14.1"
	heapObservedJDK     = "JDK 21 PrintFlagsFinal"
)

// heapObservedJVMHeaps: the "wazuh-indexer 4.14.1" rows come from the capture in
// testdata/wazuh-indexer-heap/ (the real indexer's heap_max_in_bytes); the "JDK 21" rows were
// measured with `java -Xms<N>m -Xmx<N>m -XX:+PrintFlagsFinal` by the independent reviewer on
// 2026-12-06 (MaxHeapSize), not with the indexer's bundled JVM. Within 1024..31744 the JVM's
// region size is at most 16 MiB, so a multiple of 16 always survives; the aligned rows
// (4096, 5008, 6000, 8192, 10000, 16384, 20000, 24576, 31744) are the only evidence for that
// upper bound, and the gate is as strong as those samples.
var heapObservedJVMHeaps = []heapObservedJVMHeap{
	{4096, 4096, heapObservedIndexer}, {5001, 5004, heapObservedIndexer}, {5008, 5008, heapObservedIndexer},
	{1025, 1026, heapObservedJDK}, {3001, 3002, heapObservedJDK}, {4097, 4100, heapObservedJDK}, {8500, 8504, heapObservedJDK},
	{10500, 10504, heapObservedJDK}, {17000, 17008, heapObservedJDK}, {25000, 25008, heapObservedJDK}, {31743, 31744, heapObservedJDK},
	{6000, 6000, heapObservedJDK}, {8192, 8192, heapObservedJDK}, {10000, 10000, heapObservedJDK}, {16384, 16384, heapObservedJDK},
	{20000, 20000, heapObservedJDK}, {24576, 24576, heapObservedJDK}, {31744, 31744, heapObservedJDK},
}

// TestRegression_WazuhIndexerHeapGateAcceptsExactlyWhatTheJVMKeeps ties the input
// gate to what the JVM really does, not to the rule the gate states: for every
// observed request, the gate accepts it if and only if the JVM's effective heap
// equals the request (which is what Step 11d and C13 require, byte for byte).
// A gate that accepted an unaligned value, or refused an aligned one, would
// disagree with an observation here. The observations are heapObservedJVMHeaps.
func TestRegression_WazuhIndexerHeapGateAcceptsExactlyWhatTheJVMKeeps(t *testing.T) {
	t.Parallel()
	aligned, unaligned := 0, 0
	for _, o := range heapObservedJVMHeaps {
		if o.effective == o.requested {
			aligned++
		} else {
			unaligned++
		}
		t.Run(fmt.Sprintf("%d MiB runs as %d MiB (%s)", o.requested, o.effective, o.source), func(t *testing.T) {
			t.Parallel()
			res := runHeap(t, heapCase{vars: map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB, "wazuh_indexer_heap_mb": o.requested},
				tasks: heapInputTasks, sentinel: true})
			accepted := res.failedName == ""
			if accepted != (o.effective == o.requested) {
				t.Errorf("gate accepted=%v for a request the JVM runs as %d MiB (failed %q: %s)", accepted, o.effective, res.failedName, res.failedMsg)
			}
			if !accepted && res.failedName != heapInputGate {
				t.Errorf("refused at %q, want the input gate", res.failedName)
			}
		})
	}
	// The oracle can see both outcomes: a table with only one kind would prove nothing.
	if aligned < 5 || unaligned < 5 {
		t.Fatalf("the observation table needs both outcomes (aligned %d, unaligned %d)", aligned, unaligned)
	}
}

// TestRegression_WazuhIndexerHeapHeadroom: more than 75% of MemTotal is
// refused, more than 50% is a warning that changes nothing, and missing host
// facts fail closed. MemTotal is a little below the nominal size of the VM
// (#257): the boundary is on MemTotal as the kernel reports it. Every heap here
// is a multiple of 16 (the input gate refuses the others before the headroom
// gate is reached), so the smallest step over a boundary is 16 MiB, and the
// MemTotal values that probe a boundary exactly are multiples of 16 as well.
func TestRegression_WazuhIndexerHeapHeadroom(t *testing.T) {
	t.Parallel()
	// 7936 MiB is what an 8 GiB guest can report: 75% is 5952, 50% is 3968.
	for _, tc := range []struct {
		name         string
		mem          any // nil: facts missing
		heap         int
		refused      bool
		warned       bool
		wantMessages []string
	}{
		{name: "exactly 75 percent passes", mem: 8192, heap: 6144, warned: true},
		{name: "one step (16 MiB) over 75 percent is refused", mem: 8192, heap: 6160, refused: true, wantMessages: []string{"75% of MemTotal", "6160", "8192"}},
		{name: "guest MemTotal below nominal: exactly 75 percent (5952) passes", mem: 7936, heap: 5952, warned: true},
		{name: "guest MemTotal below nominal: one step over (5968) is refused", mem: 7936, heap: 5968, refused: true},
		{name: "nominal 8 GiB would have allowed 6144 but MemTotal does not", mem: 7936, heap: 6144, refused: true},
		{name: "exactly 50 percent is not warned", mem: 7936, heap: 3968},
		{name: "one step (16 MiB) over 50 percent is warned", mem: 7936, heap: 3984, warned: true},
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
		{"3008 renders in MiB", "3008", `      - "OPENSEARCH_JAVA_OPTS=-Xms3008m -Xmx3008m"`, "-Xms3008m -Xmx3008m"},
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
// heap and then brought the stack up fails, the rescue puts the file back and
// recreates only the indexer; a run that rendered nothing, or failed before the
// compose up, leaves the indexer alone (the full matrix with the manager is in
// wazuh_manager_rescue_scope_regression_test.go); a host that does not manage
// the heap restores exactly the files it did before.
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
		failRewrite     bool   // the compose file is gone when the rewrite runs
		step8           string // "" = the block fails before Step 8; "changed", "unchanged" or "fails": what Step 8 does
		wantRecreate    bool
		wantRestored    bool
		wantInSnapshots int
	}
	for _, tc := range []rescueCase{
		{name: "a rendered heap that the compose up recreated is rolled back and the indexer recreated", heap: 4096, compose: upstream, step8: "changed", wantRecreate: true, wantRestored: true, wantInSnapshots: 6},
		{name: "a failed compose up after the rewrite recreates the indexer", heap: 4096, compose: upstream, step8: "fails", wantRecreate: true, wantRestored: true, wantInSnapshots: 6},
		{name: "a failure between the rewrite and the compose up recreates nothing", heap: 4096, compose: upstream, wantRecreate: false, wantRestored: true, wantInSnapshots: 6},
		{name: "a heap that was already rendered recreates nothing", heap: 4096, compose: rendered4g, step8: "unchanged", wantRecreate: false, wantRestored: true, wantInSnapshots: 6},
		{name: "a failed rewrite changed nothing and recreates nothing", heap: 4096, compose: upstream, failRewrite: true, wantRecreate: false, wantRestored: true, wantInSnapshots: 6},
		{name: "a host that does not manage the heap restores the five files only", heap: nil, compose: upstream, step8: "changed", wantRecreate: false, wantRestored: true, wantInSnapshots: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			conf := filepath.Join(root, "ossec.conf")
			writeFile(t, conf, "<ossec_config/>\n")
			log := filepath.Join(root, "recreate.log")
			res := heapRescueRun(t, tc.compose, conf, log, tc.failRewrite, tc.step8, sandbox(t, root), vars(tc.heap))
			// The block fails on purpose and its rescue handles it: the run must still succeed.
			if !res.exitOK || !res.ran("Trigger controlled recovery") && !tc.failRewrite && tc.step8 != "fails" {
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

// heapRescueRun runs the production reset, snapshot and rewrite tasks in a block
// that then fails, with the production restore task in its rescue and a
// recorder in place of the indexer recreate (the real module needs a daemon;
// its `when` is the production one). step8 says what a recorder standing in
// for Step 8 reports before the failure ("" leaves it out).
func heapRescueRun(t *testing.T, compose, conf, log string, failRewrite bool, step8 string, sandbox func(string, map[string]any), vars map[string]any) heapResult {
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
	block = append(block, rewrite)
	if step8 != "" {
		block = append(block, rsRecorder(pick(rsStep8), step8 == "changed", step8 == "fails"))
	}
	block = append(block, map[string]any{"name": "Trigger controlled recovery", "ansible.builtin.fail": map[string]any{"msg": "synthetic failure after the rewrite"}})
	rescue := []any{pick(restoreTask), recorder}
	show := "{'snapshots': wazuh_forward_snapshot_stat.results | length, " +
		"'last': (wazuh_forward_snapshot_stat.results | last).item, " +
		"'snapshotsHaveCompose': (wazuh_forward_snapshot_stat.results | map(attribute='item') | select('search', 'docker-compose.yml') | list | length) > 0}"
	return runHeap(t, heapCase{vars: vars, compose: compose,
		playVars: map[string]any{"wazuh_manager_conf": conf},
		// Only the facts the later tasks read are produced up front; the
		// snapshot, the rewrite and the rescue are in the block.
		tasks:      heapInputTasks[:3],
		extraTasks: []any{pick(rsReset), map[string]any{"block": block, "rescue": rescue}},
		show:       show})
}

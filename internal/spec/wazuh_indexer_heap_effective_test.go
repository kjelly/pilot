package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
)

// The effective-value side of the Indexer heap (Issue #505, spec C13): what
// the running indexer JVM reports, compared with what was rendered.
//
// The JVM documents come from real captures of a wazuh-indexer 4.14.1
// (testdata/wazuh-indexer-heap/indexer-jvm-captures-4.14.1.txt, see its README):
// heap_init_in_bytes and heap_max_in_bytes are integers, using_compressed_ordinary_object_pointers
// is the string "true", and a request the JVM aligns (5001 MiB) comes back as the
// larger value it really runs with (5247074304 bytes = 5004 MiB). The cases the real
// indexer does not produce on demand (two nodes, compressed object pointers off, an
// initial heap different from the maximum) are the real capture with one field changed,
// built by heapJVMDocument; the oracle's fields and shapes are the real ones.

// heapCapture is one section of the real capture file: a state of the indexer.
type heapCapture struct {
	label, jvm, breaker string
}

// heapCaptures reads the real captures, keyed by label.
func heapCaptures(t *testing.T) map[string]heapCapture {
	t.Helper()
	raw, err := os.ReadFile("testdata/wazuh-indexer-heap/indexer-jvm-captures-4.14.1.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]heapCapture{}
	var cur *heapCapture
	var lines int
	flush := func() {
		if cur != nil {
			if lines != 2 {
				t.Fatalf("capture %q has %d JSON lines, want the jvm and the breaker response", cur.label, lines)
			}
			out[cur.label] = *cur
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if label, ok := strings.CutPrefix(line, "== "); ok {
			flush()
			cur, lines = &heapCapture{label: label}, 0
			continue
		}
		if cur == nil {
			t.Fatalf("capture file: a line before the first section: %q", line)
		}
		switch lines {
		case 0:
			cur.jvm = line
		case 1:
			cur.breaker = line
		}
		lines++
	}
	flush()
	return out
}

// heapJVMDocument is the `_nodes/_local/jvm` response of the real aligned-4096 capture with the
// requested number of nodes and the given heap and compressed-oops values. One node with the real
// values is the capture itself; any other shape changes only those fields.
func heapJVMDocument(t *testing.T, nodes int, initBytes, maxBytes int64, compressedOops string) string {
	t.Helper()
	var doc struct {
		Nodes map[string]json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(heapCaptures(t)["aligned-4096"].jvm), &doc); err != nil || len(doc.Nodes) != 1 {
		t.Fatalf("the real capture must hold exactly one node (%v)", err)
	}
	var template json.RawMessage
	for _, node := range doc.Nodes {
		template = node
	}
	built := map[string]any{}
	for i := 0; i < nodes; i++ {
		var node map[string]any
		if err := json.Unmarshal(template, &node); err != nil {
			t.Fatal(err)
		}
		jvm, _ := node["jvm"].(map[string]any)
		mem, _ := jvm["mem"].(map[string]any)
		mem["heap_init_in_bytes"], mem["heap_max_in_bytes"] = initBytes, maxBytes
		jvm["using_compressed_ordinary_object_pointers"] = compressedOops
		id := "NODE_ID"
		if i > 0 {
			id = fmt.Sprintf("NODE_ID_%d", i+1)
		}
		built[id] = node
	}
	out, err := json.Marshal(map[string]any{"nodes": built})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

const mib = int64(1048576)

// fakeDockerIndexerAPI answers the two authenticated indexer calls the gate
// makes from inside the container: the cluster health (status taken from the
// comma list $HEAP_HEALTH, one entry per call, the last one repeating) and the
// JVM document in $HEAP_JVM_JSON ($HEAP_JVM_FAIL set: curl fails).
const fakeDockerIndexerAPI = `
state="$HEAP_STATE"
case "$*" in
  *_cluster/health*)
    n=$(( $(cat "$state/n" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$state/n"
    st=$(echo "$HEAP_HEALTH" | tr ',' '\n' | sed -n "${n}p")
    [ -n "$st" ] || st=$(echo "$HEAP_HEALTH" | tr ',' '\n' | tail -n 1)
    printf '{"cluster_name":"wazuh-cluster","status":"%s","timed_out":false}\n' "$st" ;;
  *_nodes/_local/jvm*)
    if [ -n "$HEAP_JVM_FAIL" ]; then echo "curl: (22) The requested URL returned error: 503" >&2; exit 22; fi
    cat "$HEAP_JVM_JSON" ;;
  *) echo "unexpected docker $*" >&2; exit 9 ;;
esac
`

// TestRegression_WazuhIndexerHeapEffectiveJVMGate: after the indexer was
// recreated, the apply waits (bounded) for the cluster to be at least yellow,
// reads the JVM the indexer really runs through the admin client certificate,
// and requires initial == maximum == the rendered heap with compressed object
// pointers. Each refusal has a passing twin.
func TestRegression_WazuhIndexerHeapEffectiveJVMGate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		managed bool
		heapMiB int
		health  string
		jvm     string
		jvmFail bool
		// upUnchanged: Step 8 changed nothing (the indexer was not recreated by this run), so Step 11b does not wait.
		upUnchanged bool
		wantFailed  string // "" = the three tasks pass
		wantMsg     string
	}{
		{name: "rendered 4g, running 4g", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true")},
		{name: "rendered in MiB, running the same", managed: true, heapMiB: 3008, health: "green", jvm: heapJVMDocument(t, 1, 3008*mib, 3008*mib, "true")},
		// The real captures themselves, unmodified.
		{name: "real capture: 4096 rendered, the indexer runs exactly 4096", managed: true, heapMiB: 4096, health: "yellow", jvm: heapCaptures(t)["aligned-4096"].jvm},
		{name: "real capture: 5008 rendered, the indexer runs exactly 5008", managed: true, heapMiB: 5008, health: "yellow", jvm: heapCaptures(t)["aligned-5008"].jvm},
		// The state the entry gate now refuses: 5001 rendered, the JVM runs 5004 MiB. This is the real failure
		// message of the apply that found it; the byte-for-byte comparison stays strict.
		{name: "real capture: 5001 rendered, the JVM runs 5004 MiB", managed: true, heapMiB: 5001, health: "yellow", jvm: heapCaptures(t)["unaligned-5001"].jvm,
			wantFailed: heapJVMTasks[2],
			wantMsg:    "The Indexer JVM does not run with the rendered heap of 5001 MiB: heap_init_in_bytes=5247074304, heap_max_in_bytes=5247074304, compressed oops=true."},
		{name: "cluster recovers after two red answers", managed: true, heapMiB: 4096, health: "red,red,yellow", jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true")},
		{name: "cluster never leaves red", managed: true, heapMiB: 4096, health: "red", jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[0]},
		// The wait belongs to a run that recreated the indexer. A compose up that changed nothing is not waiting for
		// shards to recover: a cluster that stays red for another reason does not fail the apply, the JVM check still runs.
		{name: "cluster never leaves red but Step 8 changed nothing: no wait", managed: true, heapMiB: 4096, health: "red", upUnchanged: true,
			jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true")},
		{name: "Step 8 changed nothing and the JVM runs the old heap: the check still fails", managed: true, heapMiB: 4096, health: "red", upUnchanged: true,
			jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), wantFailed: heapJVMTasks[2]},
		{name: "initial heap differs from maximum", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 1, 1024*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[2], wantMsg: "heap_init_in_bytes=1073741824"},
		{name: "the indexer still runs the old heap", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "the maximum is not the rendered value", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 1, 4096*mib, 2048*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "compressed object pointers are off", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "false"),
			wantFailed: heapJVMTasks[2], wantMsg: "compressed oops=false"},
		{name: "the response names two nodes", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(t, 2, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "the JVM call fails", managed: true, heapMiB: 4096, health: "yellow", jvmFail: true, jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[1]},
		{name: "a host that does not manage the heap is not checked", managed: false, heapMiB: 0, health: "red", jvm: heapJVMDocument(t, 1, 1024*mib, 4096*mib, "false")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state := t.TempDir()
			jvmFile := filepath.Join(state, "jvm.json")
			writeFile(t, jvmFile, tc.jvm)
			env := []string{"HEAP_STATE=" + state, "HEAP_HEALTH=" + tc.health, "HEAP_JVM_JSON=" + jvmFile}
			if tc.jvmFail {
				env = append(env, "HEAP_JVM_FAIL=1")
			}
			res := runHeap(t, heapCase{
				playVars: map[string]any{"wazuh_indexer_heap_managed": tc.managed, "wazuh_indexer_heap_mib": tc.heapMiB,
					"wazuh_compose_result": map[string]any{"changed": !tc.upUnchanged}},
				tasks:      heapJVMTasks,
				fakeDocker: fakeDockerIndexerAPI,
				env:        env,
				tweak: func(name string, task map[string]any) {
					if name == heapJVMTasks[0] {
						// Keep the production condition and shorten the wait.
						task["retries"], task["delay"] = 3, 0
					}
				}})
			if res.failedName != tc.wantFailed {
				t.Fatalf("failed task = %q (%s), want %q", res.failedName, res.failedMsg, tc.wantFailed)
			}
			if tc.wantMsg != "" && !strings.Contains(res.failedMsg, tc.wantMsg) {
				t.Errorf("message %q lacks %q", res.failedMsg, tc.wantMsg)
			}
			if !tc.managed {
				if len(res.dockerLog) != 0 {
					t.Errorf("a host that does not manage the heap called Docker: %v", res.dockerLog)
				}
				return
			}
			if waited := strings.Contains(strings.Join(res.dockerLog, "\n"), "_cluster/health"); waited == tc.upUnchanged {
				t.Errorf("cluster health asked = %v, want %v (only a run whose Step 8 changed something waits)", waited, !tc.upUnchanged)
			}
			// The calls go into the indexer container and authenticate with the
			// admin client certificate; no password is on the command line.
			for _, line := range res.dockerLog {
				if !strings.HasPrefix(line, "exec single-node-wazuh.indexer-1 curl") ||
					!strings.Contains(line, "--cert /usr/share/wazuh-indexer/config/certs/admin.pem") ||
					!strings.Contains(line, "--key /usr/share/wazuh-indexer/config/certs/admin-key.pem") ||
					!strings.Contains(line, "https://wazuh.indexer:9200/") ||
					strings.Contains(line, " -u ") || strings.Contains(line, "--user") {
					t.Errorf("unexpected indexer call %q", line)
				}
			}
		})
	}
}

// heapFakeDockerForRow serves the row's `docker inspect` and `docker exec`
// from canned files and runs the real `docker compose`.
func heapFakeDockerForRow(t *testing.T, real string) string {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
case "$1" in
  inspect) [ -n "$FAKE_INSPECT_FAIL" ] && exit 1; cat "$FAKE_INSPECT" ;;
  exec) [ -n "$FAKE_EXEC_FAIL" ] && exit 22; cat "$FAKE_JVM" ;;
  compose) exec "$REAL_DOCKER" "$@" ;;
  *) echo "unexpected docker $*" >&2; exit 9 ;;
esac
`
	if err := execfile.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// TestRegression_WazuhManagerC13RowComparesTheLiveJVMWithTheComposeRendering
// runs the spec's own C13 command, as the verifier would, against the real
// `docker compose config` of a real compose file and a canned Docker CLI for
// the two container calls. It prints a lone 0 only when Compose's resolved
// -Xms and -Xmx are equal, equal to the JVM's initial and maximum heap, one
// node answers and compressed object pointers are on; every other state is a
// lone 1. The JVM documents are the real captures or a real capture with one
// field changed (see the file comment).
func TestRegression_WazuhManagerC13RowComparesTheLiveJVMWithTheComposeRendering(t *testing.T) {
	t.Parallel()
	real := requireDockerCompose(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	s, err := Parse("../../docs/verification/wazuh-manager.md")
	if err != nil {
		t.Fatal(err)
	}
	var row Row
	for _, r := range s.Rows {
		if r.ID == "C13" {
			row = r
		}
	}
	if row.Command == "" {
		t.Fatal("the spec has no C13 row")
	}
	upstream := heapFixtureText(t)
	withOpts := func(opts string) string {
		return heapVariant(t, upstream, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=`+opts+`"`)
	}
	for _, tc := range []struct {
		name        string
		compose     string
		jvm         string
		execFail    bool
		inspectFail bool
		want        string
	}{
		{name: "upstream 1g, running 1g", compose: upstream, jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), want: "0"},
		{name: "4g rendered and running", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true"), want: "0"},
		{name: "MiB rendered and running", compose: withOpts("-Xms3008m -Xmx3008m"), jvm: heapJVMDocument(t, 1, 3008*mib, 3008*mib, "true"), want: "0"},
		// The real captures. The first two are the states a valid heap gives; in the third the JVM aligned an
		// unaligned request upwards, so what Compose renders (5001m) is not what runs (5004 MiB): the row, which
		// reads the live JVM, must report it even though the compose file says what the operator asked for.
		{name: "real capture: 4g rendered and running", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapCaptures(t)["aligned-4096"].jvm, want: "0"},
		{name: "real capture: 5008m rendered and running", compose: withOpts("-Xms5008m -Xmx5008m"), jvm: heapCaptures(t)["aligned-5008"].jvm, want: "0"},
		{name: "real capture: 5001m rendered, the JVM runs 5004 MiB", compose: withOpts("-Xms5001m -Xmx5001m"), jvm: heapCaptures(t)["unaligned-5001"].jvm, want: "1"},
		{name: "real capture: 4g rendered but the JVM still runs 5008 MiB", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapCaptures(t)["aligned-5008"].jvm, want: "1"},
		{name: "initial differs from maximum in the JVM", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(t, 1, 1024*mib, 4096*mib, "true"), want: "1"},
		{name: "rendered 4g but the container still runs 1g", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), want: "1"},
		{name: "compressed object pointers off", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "false"), want: "1"},
		// The JVM here equals -Xms, so the unequal pair is the only reason the row can refuse.
		{name: "Compose renders unequal -Xms and -Xmx, the JVM matches -Xms", compose: withOpts("-Xms4g -Xmx2g"), jvm: heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true"), want: "1"},
		{name: "Compose renders unequal -Xms and -Xmx, the JVM matches -Xmx", compose: withOpts("-Xms4g -Xmx2g"), jvm: heapJVMDocument(t, 1, 2048*mib, 2048*mib, "true"), want: "1"},
		{name: "two nodes answer", compose: upstream, jvm: heapJVMDocument(t, 2, 1024*mib, 1024*mib, "true"), want: "1"},
		{name: "the JVM call fails", compose: upstream, jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), execFail: true, want: "1"},
		{name: "the container does not exist", compose: upstream, jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), inspectFail: true, want: "1"},
		{name: "a rendering the row cannot read", compose: withOpts("-Xms1g -Xmx1g -XX:+UseG1GC"), jvm: heapJVMDocument(t, 1, 1024*mib, 1024*mib, "true"), want: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "docker-compose.yml"), tc.compose)
			inspect := filepath.Join(dir, "inspect.json")
			writeFile(t, inspect, fmt.Sprintf(`[{"Config":{"Labels":{"com.docker.compose.project.working_dir":%q,"com.docker.compose.project.config_files":%q}}}]`,
				dir, filepath.Join(dir, "docker-compose.yml")))
			jvm := filepath.Join(dir, "jvm.json")
			writeFile(t, jvm, tc.jvm)
			env := append(os.Environ(), "PATH="+heapFakeDockerForRow(t, real)+string(os.PathListSeparator)+os.Getenv("PATH"),
				"REAL_DOCKER="+real, "FAKE_INSPECT="+inspect, "FAKE_JVM="+jvm)
			if tc.execFail {
				env = append(env, "FAKE_EXEC_FAIL=1")
			}
			if tc.inspectFail {
				env = append(env, "FAKE_INSPECT_FAIL=1")
			}
			cmd := exec.Command("sh", "-c", row.Command)
			cmd.Env = env
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the row failed to run: %v", err)
			}
			// §5.12: the verifier reads a lone integer from stdout.
			if string(out) != tc.want+"\n" {
				t.Errorf("row printed %q, want a lone %s", out, tc.want)
			}
		})
	}
}

// TestRegression_WazuhIndexerHeapCapturesAreWhatTheDocsSay: the fixture is read, not
// trusted. It holds the states the runbook and the spec quote, every number the other tests
// derive from it is the real one, and no host identifier survived the redaction.
func TestRegression_WazuhIndexerHeapCapturesAreWhatTheDocsSay(t *testing.T) {
	t.Parallel()
	captures := heapCaptures(t)
	for _, label := range []string{"aligned-4096", "unaligned-5001", "aligned-5008", "restored-4096"} {
		if _, ok := captures[label]; !ok {
			t.Fatalf("the capture file has no %q section", label)
		}
	}
	type document struct {
		Nodes map[string]struct {
			JVM struct {
				Mem struct {
					Init int64 `json:"heap_init_in_bytes"`
					Max  int64 `json:"heap_max_in_bytes"`
				} `json:"mem"`
				Oops any `json:"using_compressed_ordinary_object_pointers"`
			} `json:"jvm"`
			Breakers struct {
				Parent struct {
					Limit   int64 `json:"limit_size_in_bytes"`
					Tripped int64 `json:"tripped"`
				} `json:"parent"`
			} `json:"breakers"`
		} `json:"nodes"`
	}
	decode := func(label, raw string) document {
		var d document
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(d.Nodes) != 1 {
			t.Fatalf("%s: %d nodes, want 1", label, len(d.Nodes))
		}
		if _, ok := d.Nodes["NODE_ID"]; !ok {
			t.Fatalf("%s: the node id is not the NODE_ID placeholder: the redaction did not hold", label)
		}
		return d
	}
	heapMax := map[string]int64{}
	for label, c := range captures {
		jvm := decode(label, c.jvm).Nodes["NODE_ID"]
		breaker := decode(label, c.breaker).Nodes["NODE_ID"]
		if jvm.JVM.Mem.Init != jvm.JVM.Mem.Max {
			t.Errorf("%s: heap_init %d != heap_max %d", label, jvm.JVM.Mem.Init, jvm.JVM.Mem.Max)
		}
		if jvm.JVM.Oops != "true" {
			t.Errorf("%s: compressed oops is %#v, the real indexer answers the string \"true\"", label, jvm.JVM.Oops)
		}
		if breaker.Breakers.Parent.Tripped != 0 {
			t.Errorf("%s: parent breaker tripped %d times", label, breaker.Breakers.Parent.Tripped)
		}
		// The docs say the parent breaker limit is 95% of the heap.
		if ratio := float64(breaker.Breakers.Parent.Limit) / float64(jvm.JVM.Mem.Max); ratio < 0.949 || ratio > 0.951 {
			t.Errorf("%s: breaker limit / heap = %.4f, the docs say 0.95", label, ratio)
		}
		heapMax[label] = jvm.JVM.Mem.Max
	}
	want := map[string]int64{"aligned-4096": 4096 * mib, "unaligned-5001": 5004 * mib, "aligned-5008": 5008 * mib, "restored-4096": 4096 * mib}
	for label, bytes := range want {
		if heapMax[label] != bytes {
			t.Errorf("%s: heap_max_in_bytes = %d, the docs quote %d", label, heapMax[label], bytes)
		}
	}
	// The observation table of the input-gate test quotes the same real rows.
	requested := map[string]int{"aligned-4096": 4096, "unaligned-5001": 5001, "aligned-5008": 5008}
	for _, o := range heapObservedJVMHeaps {
		if o.source != heapObservedIndexer {
			continue
		}
		var label string
		for l, r := range requested {
			if r == o.requested {
				label = l
			}
		}
		if label == "" {
			t.Errorf("the observation table has a %s row for %d MiB that no capture holds", heapObservedIndexer, o.requested)
			continue
		}
		if int64(o.effective)*mib != heapMax[label] {
			t.Errorf("observation %d -> %d MiB disagrees with the capture %s (%d bytes)", o.requested, o.effective, label, heapMax[label])
		}
	}
}

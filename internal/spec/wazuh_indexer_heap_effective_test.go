package spec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The effective-value side of the Indexer heap (Issue #505, spec C13): what
// the running indexer JVM reports, compared with what was rendered.
//
// NOT YET CAPTURED FROM A REAL INDEXER. The `_nodes/_local/jvm` document below
// is synthetic: its field names (jvm.mem.heap_init_in_bytes, heap_max_in_bytes,
// using_compressed_ordinary_object_pointers) follow the documented OpenSearch
// nodes info API, but no real response has been captured, and the exact byte
// values and the string-or-boolean type of the compressed-oops field are
// unconfirmed. These tests prove the logic of the gate and of the C13 row on
// those synthetic inputs; the byte-exact matcher is calibrated on a real
// indexer with `pilot verify --probe` (docs/verification/wazuh-manager.md,
// the note under the row table).

// heapJVMDocument is a synthetic `_nodes/_local/jvm` response.
func heapJVMDocument(nodes int, initBytes, maxBytes int64, compressedOops string) string {
	var parts []string
	for i := 0; i < nodes; i++ {
		parts = append(parts, fmt.Sprintf(`"node%d":{"name":"wazuh.indexer","jvm":{"mem":{"heap_init_in_bytes":%d,"heap_max_in_bytes":%d},"using_compressed_ordinary_object_pointers":%q}}`,
			i, initBytes, maxBytes, compressedOops))
	}
	return fmt.Sprintf(`{"_nodes":{"total":%d,"successful":%d,"failed":0},"cluster_name":"wazuh-cluster","nodes":{%s}}`, nodes, nodes, strings.Join(parts, ","))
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
		name       string
		managed    bool
		heapMiB    int
		health     string
		jvm        string
		jvmFail    bool
		wantFailed string // "" = the three tasks pass
		wantMsg    string
	}{
		{name: "rendered 4g, running 4g", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true")},
		{name: "rendered in MiB, running the same", managed: true, heapMiB: 3000, health: "green", jvm: heapJVMDocument(1, 3000*mib, 3000*mib, "true")},
		{name: "cluster recovers after two red answers", managed: true, heapMiB: 4096, health: "red,red,yellow", jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true")},
		{name: "cluster never leaves red", managed: true, heapMiB: 4096, health: "red", jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[0]},
		{name: "initial heap differs from maximum", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(1, 1024*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[2], wantMsg: "heap_init_in_bytes=1073741824"},
		{name: "the indexer still runs the old heap", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "the maximum is not the rendered value", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(1, 4096*mib, 2048*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "compressed object pointers are off", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "false"),
			wantFailed: heapJVMTasks[2], wantMsg: "compressed oops=false"},
		{name: "the response names two nodes", managed: true, heapMiB: 4096, health: "yellow", jvm: heapJVMDocument(2, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[2]},
		{name: "the JVM call fails", managed: true, heapMiB: 4096, health: "yellow", jvmFail: true, jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true"),
			wantFailed: heapJVMTasks[1]},
		{name: "a host that does not manage the heap is not checked", managed: false, heapMiB: 0, health: "red", jvm: heapJVMDocument(1, 1024*mib, 4096*mib, "false")},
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
				playVars:   map[string]any{"wazuh_indexer_heap_managed": tc.managed, "wazuh_indexer_heap_mib": tc.heapMiB},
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
	writeFile(t, filepath.Join(bin, "docker"), script)
	if err := os.Chmod(filepath.Join(bin, "docker"), 0o755); err != nil {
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
// lone 1. The JVM documents are synthetic (see the file comment): the real
// capture is Root's target validation.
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
		{name: "upstream 1g, running 1g", compose: upstream, jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"), want: "0"},
		{name: "4g rendered and running", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true"), want: "0"},
		{name: "MiB rendered and running", compose: withOpts("-Xms3000m -Xmx3000m"), jvm: heapJVMDocument(1, 3000*mib, 3000*mib, "true"), want: "0"},
		{name: "initial differs from maximum in the JVM", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(1, 1024*mib, 4096*mib, "true"), want: "1"},
		{name: "rendered 4g but the container still runs 1g", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"), want: "1"},
		{name: "compressed object pointers off", compose: withOpts("-Xms4g -Xmx4g"), jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "false"), want: "1"},
		// The JVM here equals -Xms, so the unequal pair is the only reason the row can refuse.
		{name: "Compose renders unequal -Xms and -Xmx, the JVM matches -Xms", compose: withOpts("-Xms4g -Xmx2g"), jvm: heapJVMDocument(1, 4096*mib, 4096*mib, "true"), want: "1"},
		{name: "Compose renders unequal -Xms and -Xmx, the JVM matches -Xmx", compose: withOpts("-Xms4g -Xmx2g"), jvm: heapJVMDocument(1, 2048*mib, 2048*mib, "true"), want: "1"},
		{name: "two nodes answer", compose: upstream, jvm: heapJVMDocument(2, 1024*mib, 1024*mib, "true"), want: "1"},
		{name: "the JVM call fails", compose: upstream, jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"), execFail: true, want: "1"},
		{name: "the container does not exist", compose: upstream, jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"), inspectFail: true, want: "1"},
		{name: "a rendering the row cannot read", compose: withOpts("-Xms1g -Xmx1g -XX:+UseG1GC"), jvm: heapJVMDocument(1, 1024*mib, 1024*mib, "true"), want: "1"},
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

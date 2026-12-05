package spec

import (
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// kjelly/pilot#506, the VM chain: log-shipping-apply.yml waits for Promtail's
// /ready to answer 200, and Promtail answers 500 "Unable to find any logs to
// tail" while nothing under siem_log_root matches its glob. A freshly applied
// log-server has no such file, so the chain seeds one
// (playbooks/test/fixtures/log-shipping-fixtures.yml) between log-server and
// log-shipping. These tests hold the seed to what it has to be, using real
// ansible-playbook against scratch paths:
//
//   - where it writes (a path Promtail's own glob and relabel expression, read
//     from log-shipping-apply.yml, accept), as what rsyslog would create;
//   - that it leaves log-server alone: log-server's own gate (the real tasks,
//     extracted from log-server-apply.yml) still accepts a seeded siem_log_root
//     and still refuses one with a stray top-level file, so the gate is shown to
//     trigger and the seed is shown not to trip it;
//   - that it is idempotent, never rewrites a file that is there, and does not
//     crash under --check;
//   - where it sits in the chain.

const (
	seedFixturePath   = "../../playbooks/test/fixtures/log-shipping-fixtures.yml"
	seedChainPath     = "../../playbooks/test/container-host-alias-chain.yml"
	seedLogServerPath = "../../playbooks/apply/log-server-apply.yml"
	seedLogShipPath   = "../../playbooks/apply/log-shipping-apply.yml"
	seedLine          = "pilot seed line: this file exists so that Promtail has a log to tail\n"
	seedSource        = "pilot-seed-source"
)

// seedOwner returns the user and primary group of the process: the scratch tree
// belongs to them, and log-server's gate wants owner and group of one name.
func seedOwner(t *testing.T) (name, group string) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	return u.Username, g.Name
}

func seedRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "siem")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func runSeed(t *testing.T, root string, check bool, extra ...string) aliasFixtureRun {
	t.Helper()
	owner, group := seedOwner(t)
	args := append([]string{
		"-e", "log_shipping_seed_root=" + root,
		"-e", "log_shipping_seed_owner=" + owner,
		"-e", "log_shipping_seed_group=" + group}, extra...)
	return runFixturePlay(t, seedFixturePath, args, check)
}

func seedFile(root string) string { return filepath.Join(root, seedSource, "seed.log") }

// promtailSeesALogAt reports whether the scrape glob and the relabel expression
// that log-shipping-apply.yml renders both accept path (with siem_log_root =
// root), and the host label the relabel expression extracts.
func promtailSeesALogAt(t *testing.T, root, path string) (ok bool, host string) {
	t.Helper()
	raw, err := os.ReadFile(seedLogShipPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	glob := regexp.MustCompile(`(?m)^\s*__path__:\s*\{\{ siem_log_root_effective \}\}(/\*\*/\*\.log)\s*$`).FindStringSubmatch(text)
	expr := regexp.MustCompile(`(?m)^\s*expression:\s*'\^\{\{ siem_log_root_effective \}\}(/\(\?P<host>\[\^/\]\+\)/\[\^/\]\+\\\.log\$)'\s*$`).FindStringSubmatch(text)
	if glob == nil || expr == nil {
		t.Fatalf("log-shipping-apply.yml no longer renders the scrape glob or the host relabel expression this test reads (glob %v, expression %v)", glob != nil, expr != nil)
	}
	// Promtail's glob is <root>/**/*.log: at least one directory below the root.
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") || !strings.Contains(rel, string(filepath.Separator)) || !strings.HasSuffix(rel, ".log") {
		return false, ""
	}
	re := regexp.MustCompile("^" + regexp.QuoteMeta(root) + expr[1])
	m := re.FindStringSubmatch(path)
	if m == nil {
		return false, ""
	}
	return true, m[re.SubexpIndex("host")]
}

func TestRegression_ContainerHostAliasSeedLogIsWhatPromtailTails(t *testing.T) {
	requireAnsible(t)

	t.Run("it writes one line of seed log where Promtail's glob and relabel expression expect a log", func(t *testing.T) {
		root := seedRoot(t)
		before, _ := os.Stat(root)

		run := runSeed(t, root, false)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 2 {
			t.Fatalf("exit=%d failed=%d changed=%d, want 0/0/2 (the directory and the file):\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		path := seedFile(root)
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s is %v, want a regular file with mode 0644", path, fi.Mode())
		}
		if got, _ := os.ReadFile(path); string(got) != seedLine {
			t.Errorf("%s = %q, want exactly one newline-terminated line %q", path, got, seedLine)
		}
		if di, err := os.Stat(filepath.Dir(path)); err != nil || !di.IsDir() || di.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v, want a directory with mode 0755", filepath.Dir(path), di, err)
		}
		if ok, host := promtailSeesALogAt(t, root, path); !ok || host != seedSource {
			t.Errorf("Promtail (log-shipping-apply.yml's glob and relabel expression) does not tail %s as host %q: accepted=%v host=%q", path, seedSource, ok, host)
		}
		// Creating a child changes neither the owner nor the mode log-server's gate checks.
		after, _ := os.Stat(root)
		if before.Mode() != after.Mode() {
			t.Errorf("siem_log_root mode changed from %v to %v", before.Mode(), after.Mode())
		}
		if entries, _ := os.ReadDir(root); len(entries) != 1 || !entries[0].IsDir() {
			t.Errorf("siem_log_root holds %v, want exactly the one per-source directory", entries)
		}
	})

	t.Run("a second run changes nothing, and neither does a preview of it", func(t *testing.T) {
		root := seedRoot(t)
		runSeed(t, root, false)
		for _, check := range []bool{false, true} {
			run := runSeed(t, root, check)
			if run.exitCode != 0 || run.failed != 0 || run.changed != 0 {
				t.Fatalf("check=%v: exit=%d failed=%d changed=%d, want 0/0/0:\n%s", check, run.exitCode, run.failed, run.changed, run.out)
			}
		}
	})

	t.Run("a file that is already there is never rewritten", func(t *testing.T) {
		root := seedRoot(t)
		runSeed(t, root, false)
		const later = "something rsyslog or a test wrote later\n"
		if err := os.WriteFile(seedFile(root), []byte(later), 0o644); err != nil {
			t.Fatal(err)
		}
		run := runSeed(t, root, false)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 0 {
			t.Fatalf("exit=%d failed=%d changed=%d, want 0/0/0 on an existing seed file:\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		if got, _ := os.ReadFile(seedFile(root)); string(got) != later {
			t.Fatalf("the seed file was rewritten: %q", got)
		}
	})

	t.Run("a preview before the seed exists reports the change and writes nothing", func(t *testing.T) {
		root := seedRoot(t)
		run := runSeed(t, root, true)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 2 {
			t.Fatalf("--check: exit=%d failed=%d changed=%d, want 0/0/2:\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		if entries, _ := os.ReadDir(root); len(entries) != 0 {
			t.Fatalf("--check wrote %v", entries)
		}
	})

	t.Run("without siem_log_root a real run fails and creates nothing, a preview says so and passes", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "siem")
		run := runSeed(t, missing, false)
		if run.exitCode == 0 || run.failed == 0 || !strings.Contains(run.out, "log-server-apply.yml") {
			t.Fatalf("exit=%d failed=%d, want a failure that names log-server-apply.yml:\n%s", run.exitCode, run.failed, run.out)
		}
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Fatalf("the fixture created %s itself (%v): log-server's gate would refuse a root it did not create", missing, err)
		}
		preview := runSeed(t, missing, true)
		if preview.exitCode != 0 || preview.failed != 0 || preview.changed != 0 || !strings.Contains(preview.out, "does not exist yet") {
			t.Fatalf("--check: exit=%d failed=%d changed=%d, want 0/0/0 and the note that the root does not exist yet:\n%s", preview.exitCode, preview.failed, preview.changed, preview.out)
		}
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Fatalf("--check created %s (%v)", missing, err)
		}
	})
}

// log-server's own gate, taken from log-server-apply.yml, against a root with
// the seed in it. The control (a stray file at the top level) proves the gate
// fires on this scratch tree, so "the seed passes" means something.
func TestRegression_ContainerHostAliasSeedLogDoesNotTripLogServersGate(t *testing.T) {
	requireAnsible(t)
	owner, group := seedOwner(t)
	if owner != group {
		t.Skipf("log-server's gate wants the owner and group of one name (siem_log_owner:siem_log_owner); this user is %s:%s", owner, group)
	}

	plays, _ := loadYAML(t, seedLogServerPath).([]any)
	play, _ := plays[0].(map[string]any)
	vars, _ := play["vars"].(map[string]any)
	trees, reserved := vars["siem_log_root_system_trees"], vars["siem_log_root_reserved"]
	if trees == nil || reserved == nil {
		t.Fatal("log-server-apply.yml no longer defines siem_log_root_system_trees / siem_log_root_reserved as play vars")
	}
	gate := findLabTasks(t, seedLogServerPath, aliasTaskNamed("Gate: siem_log_root"))
	if len(gate) != 6 {
		t.Fatalf("found %d `Gate: siem_log_root` tasks in log-server-apply.yml, want the 6 this test knows (dedicated, resolve, remember, inspect, list, new-or-ours); read them again", len(gate))
	}

	bare := seedRoot(t)
	seeded := seedRoot(t)
	if run := runSeed(t, seeded, false); run.exitCode != 0 {
		t.Fatalf("seeding failed:\n%s", run.out)
	}
	stray := seedRoot(t)
	if run := runSeed(t, stray, false); run.exitCode != 0 {
		t.Fatalf("seeding failed:\n%s", run.out)
	}
	if err := os.WriteFile(filepath.Join(stray, "stray.log"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []map[string]any{
		{"siem_log_root": bare, "siem_log_owner": owner, "siem_log_root_system_trees": trees, "siem_log_root_reserved": reserved},
		{"siem_log_root": seeded, "siem_log_owner": owner, "siem_log_root_system_trees": trees, "siem_log_root_reserved": reserved},
		{"siem_log_root": stray, "siem_log_owner": owner, "siem_log_root_system_trees": trees, "siem_log_root_reserved": reserved},
	}
	got := runAliasCases(t, gate, cases, "")
	if !got[0].ok {
		t.Fatalf("control: log-server's gate refuses an empty root owned as it wants: %s", got[0].out)
	}
	if !got[1].ok {
		t.Fatalf("log-server's gate refuses a siem_log_root that holds the seed: %s", got[1].out)
	}
	if got[2].ok {
		t.Fatal("control: log-server's gate accepted a siem_log_root with a stray top-level file; the gate this test relies on does not fire, so the seed passing proves nothing")
	}
}

const (
	seedChainTopologyPath  = "../../docs/topologies/container-host-alias-topology.yaml"
	seedForwardingPlaybook = "../apply/audit-log-forwarding-apply.yml"
)

// chainImports returns the playbooks the chain imports, in order.
func chainImports(t *testing.T) []string {
	t.Helper()
	plays, _ := loadYAML(t, seedChainPath).([]any)
	var imports []string
	for _, p := range plays {
		if play, ok := p.(map[string]any); ok {
			for _, key := range []string{"ansible.builtin.import_playbook", "import_playbook"} {
				if file, ok := play[key].(string); ok {
					imports = append(imports, file)
				}
			}
		}
	}
	if len(imports) == 0 {
		t.Fatalf("%s imports nothing", seedChainPath)
	}
	return imports
}

func importIndex(t *testing.T, imports []string, file string) int {
	t.Helper()
	found := -1
	for i, f := range imports {
		if f == file {
			if found >= 0 {
				t.Errorf("%s is imported twice (%v)", file, imports)
			}
			found = i
		}
	}
	if found < 0 {
		t.Errorf("the chain does not import %s (imports: %v)", file, imports)
	}
	return found
}

func TestRegression_ContainerHostAliasChainSeedsALogBetweenLogServerAndLogShipping(t *testing.T) {
	imports := chainImports(t)
	logServer := importIndex(t, imports, "../apply/log-server-apply.yml")
	seed := importIndex(t, imports, "fixtures/log-shipping-fixtures.yml")
	logShipping := importIndex(t, imports, "../apply/log-shipping-apply.yml")
	if logServer < 0 || seed < 0 || logShipping < 0 {
		return
	}
	if logServer >= seed || seed >= logShipping {
		t.Errorf("order is log-server=%d, seed log=%d, log-shipping=%d; the seed log must run after log-server (which creates siem_log_root and refuses one it did not) and before log-shipping (whose Promtail waits for a file): %v",
			logServer, seed, logShipping, imports)
	}

	// Same targets and the same default root as the roles it sits between.
	fixture, _ := loadYAML(t, seedFixturePath).([]any)
	seedPlay, _ := fixture[0].(map[string]any)
	shipPlay := func() map[string]any {
		p, _ := loadYAML(t, seedLogShipPath).([]any)
		m, _ := p[0].(map[string]any)
		return m
	}()
	if seedPlay["hosts"] != shipPlay["hosts"] {
		t.Errorf("the seed play targets %v, log-shipping targets %v: they must be the same group", seedPlay["hosts"], shipPlay["hosts"])
	}
	shipVars, _ := shipPlay["vars"].(map[string]any)
	seedVars, _ := seedPlay["vars"].(map[string]any)
	def, _ := shipVars["siem_log_root_default"].(string)
	if def == "" || !strings.Contains(seedVars["log_shipping_seed_root"].(string), "'"+def+"'") {
		t.Errorf("the seed's default root %q does not use log-shipping's siem_log_root_default %q", seedVars["log_shipping_seed_root"], def)
	}
}

// The chain puts log-server and log-shipping on ONE node. The receiver stores
// only what arrives over TCP, and log-server-apply.yml documents that this
// topology always co-locates log-server with an audit-log-forwarding client:
// without it log-shipping.md C6 and C9, which inject a message with `logger`,
// can only fail on this node, whatever the alias does. So the chain imports the
// forwarding role between the two, and the topology gives the node every group
// the imported roles target.
func TestRegression_ContainerHostAliasChainIsCompleteForItsTopology(t *testing.T) {
	imports := chainImports(t)

	logServer := importIndex(t, imports, "../apply/log-server-apply.yml")
	logShipping := importIndex(t, imports, "../apply/log-shipping-apply.yml")
	forwarding := importIndex(t, imports, seedForwardingPlaybook)
	if logServer >= 0 && logShipping >= 0 && forwarding >= 0 && (logServer >= forwarding || forwarding >= logShipping) {
		t.Errorf("order is log-server=%d, audit-log-forwarding=%d, log-shipping=%d: the forwarding client must come after the receiver it forwards to and before the Promtail that reads what it delivers: %v",
			logServer, forwarding, logShipping, imports)
	}

	topology, _ := loadYAML(t, seedChainTopologyPath).(map[string]any)
	nodes, _ := topology["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("the topology has %d nodes; the chain's alias targets are all one node's own address, so it needs exactly one", len(nodes))
	}
	node, _ := nodes[0].(map[string]any)
	groups := map[string]bool{}
	for _, g := range node["groups"].([]any) {
		groups[g.(string)] = true
	}

	hostsRe := regexp.MustCompile(`default\('([^']+)'\)`)
	for _, file := range imports {
		path := filepath.Join(filepath.Dir(seedChainPath), file)
		plays, _ := loadYAML(t, path).([]any)
		for _, p := range plays {
			play, _ := p.(map[string]any)
			hosts, _ := play["hosts"].(string)
			m := hostsRe.FindStringSubmatch(hosts)
			if m == nil || m[1] == "all" || !strings.Contains(hosts, "target_group") {
				continue // localhost plays, and fixtures that target every host
			}
			if !groups[m[1]] {
				t.Errorf("%s: play %q targets group %q by default, but the topology's node is in %v; the play would match no host and be skipped",
					file, play["name"], m[1], sortedKeys(groups))
			}
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

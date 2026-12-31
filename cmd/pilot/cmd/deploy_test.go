package cmd

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
)

// repoRootForTest walks up from the current package directory until it
// finds go.mod. Tests run with cwd == the package's source directory,
// so deployCatalog's playbook paths (repo-root-relative) need this to
// actually stat the files on disk.
func repoRootForTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root (go.mod) above " + dir)
		}
		dir = parent
	}
}

func TestPrepareDeployAnsibleRuntimeKeepsControllerArtifactsInDataDir(t *testing.T) {
	dataDir := t.TempDir()
	runtime, err := prepareDeployAnsibleRuntime(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{
		"ansible/home",
		"ansible/tmp",
		"ansible/fact-cache",
	} {
		if info, err := os.Stat(filepath.Join(dataDir, relative)); err != nil || !info.IsDir() {
			t.Fatalf("runtime directory %s: info=%v err=%v", relative, info, err)
		}
	}
	joined := strings.Join(runtime.Env, "\n")
	for _, want := range []string{
		"ANSIBLE_HOME=" + filepath.Join(dataDir, "ansible", "home"),
		"ANSIBLE_LOCAL_TEMP=" + filepath.Join(dataDir, "ansible", "tmp"),
		"ANSIBLE_CACHE_PLUGIN=jsonfile",
		"ANSIBLE_CACHE_PLUGIN_CONNECTION=" + filepath.Join(dataDir, "ansible", "fact-cache"),
		"ANSIBLE_LOG_PATH=" + filepath.Join(dataDir, "ansible", "ansible.log"),
		"ANSIBLE_SSH_ARGS=-o ControlMaster=auto -o ControlPath=" + strconv.Quote(filepath.Join(runtime.SSHControlDir, "%C")),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("runtime environment missing %q:\n%s", want, joined)
		}
	}
}

// sshSocketPathBudget is the longest ControlPath OpenSSH can bind: a Unix
// socket path must fit in 108 bytes including its NUL, and while creating a
// master ssh binds "<ControlPath>.<16 random chars>" before renaming it.
const sshSocketPathBudget = 108 - 1 - len(".0123456789abcdef")

// deployControlPath returns the ControlPath template in runtime's
// ANSIBLE_SSH_ARGS.
func deployControlPath(t *testing.T, runtime deployAnsibleRuntime) string {
	t.Helper()
	for _, kv := range runtime.Env {
		args, ok := strings.CutPrefix(kv, "ANSIBLE_SSH_ARGS=")
		if !ok {
			continue
		}
		_, rest, ok := strings.Cut(args, "ControlPath=")
		if !ok {
			t.Fatalf("ANSIBLE_SSH_ARGS has no ControlPath: %q", args)
		}
		path, err := strconv.QuotedPrefix(rest)
		if err != nil {
			t.Fatalf("ControlPath is not quoted in %q: %v", args, err)
		}
		unquoted, _ := strconv.Unquote(path)
		return unquoted
	}
	t.Fatalf("runtime has no ANSIBLE_SSH_ARGS: %v", runtime.Env)
	return ""
}

// TestPrepareDeployAnsibleRuntime_ControlPathFitsSocketLimitForDeepDataDir
// is the regression for deploy's SSH failing with "ControlPath too long"
// whenever --data-dir was deep: the socket used to live under
// <data-dir>/ansible/ssh-control/pilot-%r@%h:%p, so its length grew with
// the data dir and the host name. It now sits under the real /tmp base,
// named by %C (OpenSSH's fixed-length hash of the connection tuple).
func TestPrepareDeployAnsibleRuntime_ControlPathFitsSocketLimitForDeepDataDir(t *testing.T) {
	t.Setenv(sshControlBaseEnv, "/tmp") // the production base, so the measured length is the real one
	dataDir := filepath.Join(t.TempDir(), strings.Repeat("d", 60), strings.Repeat("e", 60), strings.Repeat("f", 60))
	runtime, err := prepareDeployAnsibleRuntime(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtime.SSHControlDir) })

	controlPath := deployControlPath(t, runtime)
	if !strings.HasSuffix(controlPath, "/%C") || strings.Contains(controlPath, "%h") {
		t.Fatalf("ControlPath %q should be named by %%C and never embed the host", controlPath)
	}
	expanded := strings.Replace(controlPath, "%C", strings.Repeat("0", 40), 1)
	if len(expanded) > sshSocketPathBudget {
		t.Fatalf("expanded ControlPath is %d bytes, over the %d-byte budget: %q", len(expanded), sshSocketPathBudget, expanded)
	}
	if strings.HasPrefix(controlPath, dataDir) {
		t.Fatalf("ControlPath %q still lives under the data dir", controlPath)
	}
}

// useSSHControlBase points PILOT_SSH_CONTROL_BASE at a scratch directory
// for one test.
func useSSHControlBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv(sshControlBaseEnv, base)
	return base
}

func TestEnsureSSHControlDir_OnePrivateDirPerDataDir(t *testing.T) {
	base := useSSHControlBase(t)
	first, err := ensureSSHControlDir(filepath.Join(t.TempDir(), "workspace-a"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := ensureSSHControlDir(filepath.Join(t.TempDir(), "workspace-b"))
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Fatalf("different data dirs share the control directory %q", first)
	}
	same := filepath.Join(t.TempDir(), "workspace-c")
	x, err := ensureSSHControlDir(same)
	if err != nil {
		t.Fatal(err)
	}
	y, err := ensureSSHControlDir(same)
	if err != nil {
		t.Fatal(err)
	}
	if x != y {
		t.Fatalf("the same data dir got two control directories: %q and %q", x, y)
	}
	info, err := os.Lstat(x)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("control directory %q: mode %v, want a 0700 directory", x, info.Mode())
	}
	if filepath.Dir(x) != base {
		t.Fatalf("control directory %q is not directly under %q", x, base)
	}
}

func TestEnsureSSHControlDir_RejectsSymlink(t *testing.T) {
	useSSHControlBase(t)
	dataDir := filepath.Join(t.TempDir(), "workspace")
	dir, err := ensureSSHControlDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSSHControlDir(dataDir); err == nil {
		t.Fatalf("ensureSSHControlDir accepted a symlink at %q", dir)
	}
}

func TestEnsureSSHControlDir_TightensLoosePermissions(t *testing.T) {
	useSSHControlBase(t)
	dataDir := filepath.Join(t.TempDir(), "workspace")
	dir, err := ensureSSHControlDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSSHControlDir(dataDir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("control directory mode = %v, want 0700", info.Mode().Perm())
	}
}

func TestPromptCatalogBatchInputsCollectsSharedQuestionsOnce(t *testing.T) {
	no := false
	p := &promptAutomation{answers: []promptAnswer{
		{Prompt: "要限定只套用到某台主機嗎？", Text: "host-a"},
		{Prompt: "要只跑某幾個檢查項目嗎？"},
		{Prompt: "這次佈署需要密碼變數嗎？", Select: "不需要"},
		{Prompt: "這次套用要手動輸入 sudo(become)密碼嗎？", Confirm: &no},
		{Prompt: "還有其他 -e 變數要帶嗎？", Text: "foo=bar"},
	}}
	oldPrompt := activePromptAutomation
	activePromptAutomation = p
	defer func() { activePromptAutomation = oldPrompt }()

	inputs, err := promptCatalogBatchInputs(&bytes.Buffer{}, filepath.Join(t.TempDir(), "inventory.yml"), []deployPlaybook{
		{VaultHint: "first hint"},
		{VaultHint: "first hint"},
		{VaultHint: "second hint"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if inputs.limit != "host-a" || inputs.tags != "" {
		t.Fatalf("batch inputs = %+v, want shared limit/tags", inputs)
	}
	if got, want := inputs.extraVars, []string{"foo=bar"}; !slices.Equal(got, want) {
		t.Fatalf("extra vars = %v, want %v", got, want)
	}
	if inputs.vault.AskBecomePass {
		t.Fatal("AskBecomePass = true, want false")
	}
	if len(p.answers) != 0 {
		t.Fatalf("shared prompt answers left unused: %+v", p.answers)
	}
}

func TestDeployAnsibleCommandUsesRuntimeEnvironment(t *testing.T) {
	runtime, err := prepareDeployAnsibleRuntime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := withDeployAnsibleRuntime(context.Background(), runtime)
	cmd := deployAnsibleCommand(ctx, "sh", "-c", "printf %s \"$ANSIBLE_LOCAL_TEMP\"")
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(output), runtime.TempDir; got != want {
		t.Fatalf("ANSIBLE_LOCAL_TEMP = %q, want %q", got, want)
	}
}

func TestDeployInventorySnapshotReusesOneRuntimeBackedInventoryLoadForAutoHosts(t *testing.T) {
	binDir := t.TempDir()
	callsPath := filepath.Join(t.TempDir(), "inventory-calls")
	script := `#!/bin/sh
if [ -z "$ANSIBLE_LOCAL_TEMP" ]; then
  exit 41
fi
printf x >> "$PILOT_TEST_INVENTORY_CALLS"
printf '%s\n' '{"_meta":{"hostvars":{"log-1":{"ansible_host":"10.0.0.10"}}},"all":{"children":["log-server"]},"log-server":{"hosts":["log-1"]}}'
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PILOT_TEST_INVENTORY_CALLS", callsPath)

	runtime, err := prepareDeployAnsibleRuntime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := loadDeployInventorySnapshot(withDeployAnsibleRuntime(context.Background(), runtime), "inventory.yml")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := snapshot.Groups["all"], []string{"log-1"}; !slices.Equal(got, want) {
		t.Fatalf("snapshot all hosts = %v, want %v", got, want)
	}
	for _, variable := range []string{"siem_forward_host", "restic_s3_target_host", "loki_target_host"} {
		host, ok, err := resolveGroupHost(snapshot, "log-server", variable, []string{"audit-log-forwarding"})
		if err != nil {
			t.Fatalf("resolveGroupHost(%s): %v", variable, err)
		}
		if !ok || host != "10.0.0.10" {
			t.Fatalf("resolveGroupHost(%s) = (%q, %v), want (10.0.0.10, true)", variable, host, ok)
		}
	}
	calls, err := os.ReadFile(callsPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(calls); got != "x" {
		t.Fatalf("ansible-inventory calls = %q, want exactly one initial snapshot load", got)
	}
}

func TestContractMenuAndActionPlanFailClosed(t *testing.T) {
	upgrade := "playbooks/apply/worker-upgrade.yml"
	catalog, err := contract.NewCatalog([]contract.Contract{{
		ID: "worker", Role: "workers", Playbooks: contract.Playbooks{Apply: "playbooks/apply/worker.yml", Upgrade: &upgrade},
		Dependencies: []contract.Dependency{{Component: "provider", Required: true, Relation: "providerEndpoint"}},
	}, {ID: "provider", Role: "providers", Playbooks: contract.Playbooks{Apply: "playbooks/apply/provider.yml"}}})
	if err != nil {
		t.Fatal(err)
	}
	entry := deployPlaybook{Key: "worker", Label: "Worker"}
	if got := deployMenuLabel(entry, catalog); !strings.Contains(got, "worker (role=workers)") {
		t.Fatalf("menu label = %q", got)
	}
	var out bytes.Buffer
	if err := showContractActionPlan(&out, catalog, []string{"worker"}, "apply"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Contract plan: worker", "provider (providerEndpoint)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("plan missing %q: %s", want, out.String())
		}
	}
	if err := showContractActionPlan(&out, catalog, []string{"provider"}, "upgrade"); err == nil {
		t.Fatal("provider upgrade without a declared playbook must fail closed")
	}
	if got, err := selectedActionPlaybook(catalog, []string{"worker"}, "upgrade"); err != nil || got != upgrade {
		t.Fatalf("upgrade playbook=%q err=%v", got, err)
	}
	if _, err := selectedActionPlaybook(catalog, []string{"provider"}, "upgrade"); err == nil {
		t.Fatal("upgrade without a declared playbook must fail closed")
	}
}

func TestDeployEntryExperimentalAndDependencyOrder(t *testing.T) {
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "client", Role: "client", Dependencies: []contract.Dependency{{Component: "provider", Required: true}}},
		{ID: "provider", Role: "provider"},
		{ID: "experimental", Role: "lab", Experimental: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !deployEntryExperimental(deployPlaybook{Key: "experimental"}, catalog) {
		t.Fatal("experimental entry was not recognized")
	}
	plan, err := delivery.PlanComponents(catalog, []string{"client"}, false)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	showComponentDeploymentOrder(&out, plan)
	if !strings.Contains(out.String(), "provider[provider] → client[client]") {
		t.Fatalf("order view = %q", out.String())
	}
}

func TestReconcileCatalogIsExplicitAndContractBacked(t *testing.T) {
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range deployCatalog {
		if !entry.Reconcile {
			continue
		}
		got = append(got, entry.Key)
		component, ok := catalog.Component(entry.Key)
		if !ok {
			t.Errorf("reconcile entry %q has no contract", entry.Key)
			continue
		}
		if component.Playbooks.Apply != entry.Playbook {
			t.Errorf("reconcile entry %q playbook=%q, contract apply=%q", entry.Key, entry.Playbook, component.Playbooks.Apply)
		}
	}
	if want := []string{
		"freeipa-identity", "freeipa-dns", "freeipa-dns-client", "freeipa-ca-trust",
		"freeipa-server-replica", "freeipa-realm-replacement", "pilot-gateway-scope", "internal-endpoint", "host-firewall", "prometheus",
		"thanos-query", "dashboard",
	}; !slices.Equal(got, want) {
		t.Fatalf("reconcile entries = %v, want %v; a reconcile entry must not be exposed before its contract and playbook exist", got, want)
	}
}

func TestAutoFillMonitoringFiles(t *testing.T) {
	dir := t.TempDir()
	if vars, found, err := autoFillMonitoringFiles(dir); err != nil || found || vars != nil {
		t.Fatalf("missing registry = vars %v found %v err %v", vars, found, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "monitoring"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"targets.yml", "scrape-profiles.yml"} {
		if err := os.WriteFile(filepath.Join(dir, "monitoring", name), []byte("schemaVersion: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	vars, found, err := autoFillMonitoringFiles(dir)
	if err != nil || !found || len(vars) != 2 {
		t.Fatalf("registry = vars %v found %v err %v", vars, found, err)
	}
	if !strings.HasPrefix(vars[0], "monitoring_targets_file=/") || !strings.HasPrefix(vars[1], "monitoring_profiles_file=/") {
		t.Fatalf("registry vars are not absolute: %v", vars)
	}
}

func TestAutoFillSNMPCatalogFile(t *testing.T) {
	dir := t.TempDir()
	if v, found, err := autoFillSNMPCatalogFile(dir); err != nil || found || v != "" {
		t.Fatalf("missing catalog = v %q found %v err %v", v, found, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "monitoring", "snmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "monitoring", "snmp", "catalog.yml"), []byte("schemaVersion: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, found, err := autoFillSNMPCatalogFile(dir)
	if err != nil || !found {
		t.Fatalf("catalog = v %q found %v err %v", v, found, err)
	}
	if !strings.HasPrefix(v, "snmp_catalog_file=/") {
		t.Fatalf("catalog var is not absolute: %v", v)
	}
}

func TestAutoFillSNMPCatalogForSelected_CoversSiteDeploymentRoute(t *testing.T) {
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "monitoring", "snmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	catalog := filepath.Join(workspace, "monitoring", "snmp", "catalog.yml")
	if err := os.WriteFile(catalog, []byte("schemaVersion: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	got, err := autoFillSNMPCatalogForSelected(&out, []contract.Contract{
		{ID: "dcgm-exporter"},
		{ID: "snmp-exporter"},
	}, filepath.Join(workspace, "inventory.yml"), []string{"stage=sandbox"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"stage=sandbox", "snmp_catalog_file=" + catalog}
	if !slices.Equal(got, want) {
		t.Fatalf("extra vars = %v, want %v", got, want)
	}
	if !strings.Contains(out.String(), want[1]) {
		t.Fatalf("operator output = %q, want auto-fill announcement for %q", out.String(), want[1])
	}

	got, err = autoFillSNMPCatalogForSelected(io.Discard, []contract.Contract{{ID: "snmp-exporter"}}, filepath.Join(workspace, "inventory.yml"), []string{"snmp_catalog_file=/custom/catalog.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"snmp_catalog_file=/custom/catalog.yml"}; !slices.Equal(got, want) {
		t.Fatalf("explicit catalog var was overwritten: got %v, want %v", got, want)
	}
}

func TestAutoFillMonitoringFilesForSelected_CoversSiteDeploymentRoute(t *testing.T) {
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "monitoring"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"targets.yml", "scrape-profiles.yml"} {
		if err := os.WriteFile(filepath.Join(workspace, "monitoring", name), []byte("schemaVersion: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	got, err := autoFillMonitoringFilesForSelected(&out, []contract.Contract{
		{ID: "host-monitoring"},
		{ID: "prometheus"},
	}, filepath.Join(workspace, "inventory.yml"), []string{"stage=sandbox"})
	if err != nil {
		t.Fatal(err)
	}
	targets := filepath.Join(workspace, "monitoring", "targets.yml")
	profiles := filepath.Join(workspace, "monitoring", "scrape-profiles.yml")
	want := []string{
		"stage=sandbox",
		"monitoring_targets_file=" + targets,
		"monitoring_profiles_file=" + profiles,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("extra vars = %v, want %v", got, want)
	}
	if !strings.Contains(out.String(), "monitoring_targets_file="+targets) || !strings.Contains(out.String(), "monitoring_profiles_file="+profiles) {
		t.Fatalf("operator output = %q, want auto-fill announcement", out.String())
	}

	// Explicit operator values must not be overwritten by the defaults.
	explicit := []string{
		"monitoring_targets_file=/custom/targets.yml",
		"monitoring_profiles_file=/custom/profiles.yml",
	}
	got, err = autoFillMonitoringFilesForSelected(io.Discard, []contract.Contract{{ID: "prometheus"}}, filepath.Join(workspace, "inventory.yml"), explicit)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, explicit) {
		t.Fatalf("explicit monitoring vars were overwritten: got %v, want %v", got, explicit)
	}
}
func TestDeployCatalog_PlaybooksExistAndAreWellFormed(t *testing.T) {
	root := repoRootForTest(t)
	seen := map[string]bool{}
	for _, p := range deployCatalog {
		if p.Key == "" {
			t.Fatalf("catalog entry %q has an empty Key", p.Label)
		}
		if seen[p.Key] {
			t.Fatalf("duplicate catalog Key %q", p.Key)
		}
		seen[p.Key] = true

		if p.StageVar != "stage" && p.StageVar != "patch_stage" {
			t.Fatalf("%s: StageVar must be \"stage\" or \"patch_stage\", got %q", p.Key, p.StageVar)
		}

		full := filepath.Join(root, p.Playbook)
		if _, err := os.Stat(full); err != nil {
			t.Fatalf("%s: playbook %s does not exist: %v", p.Key, p.Playbook, err)
		}
	}
	// The catalog and the component playbooks on disk are two lists of the
	// same set: every playbooks/apply/<component>-apply.yml is a catalog item
	// and the other way round. The internal entries (<component>-<purpose>.yml,
	// AGENTS.md §4.0) are not components and have no catalog item, so the glob
	// is on "-apply.yml". A bare count here let a playbook be added or dropped
	// on one side; AGENTS.md §4.3 no longer states a count (kjelly/pilot#315).
	onDisk, err := filepath.Glob(filepath.Join(root, "playbooks", "apply", "*-apply.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, p := range onDisk {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, filepath.ToSlash(rel))
	}
	for _, p := range deployCatalog {
		got = append(got, filepath.ToSlash(p.Playbook))
	}
	slices.Sort(want)
	slices.Sort(got)
	got = slices.Compact(got)
	if len(want) < 40 {
		t.Fatalf("only %d playbooks/apply/*-apply.yml found; the glob is broken", len(want))
	}
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("%s has no deployCatalog item: add one, or rename it <component>-<purpose>.yml if it is an internal entry (AGENTS.md §4.0)", p)
		}
	}
	for _, p := range got {
		if !slices.Contains(want, p) {
			t.Errorf("deployCatalog names %s, which is not a playbooks/apply/*-apply.yml file", p)
		}
	}
}

func TestNFSSiteDeploymentProjection(t *testing.T) {
	root := repoRootForTest(t)
	t.Setenv("PILOT_ROOT", root) // componentsForPlaybook now reads playbooks/site.yml via resolveContractRoot
	data, err := os.ReadFile(filepath.Join(root, "playbooks", "site.yml"))
	if err != nil {
		t.Fatal(err)
	}
	site := string(data)
	for _, want := range []string{
		"import_playbook: apply/freeipa-nfs-server-apply.yml",
		"tags: [freeipa, freeipa-nfs-server]",
		"import_playbook: apply/freeipa-nfs-client-apply.yml",
		"tags: [freeipa, freeipa-nfs-client]",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("site.yml missing NFS deployment projection %q", want)
		}
	}

	serverPos := strings.Index(site, "apply/freeipa-nfs-server-apply.yml")
	clientPos := strings.Index(site, "apply/freeipa-nfs-client-apply.yml")
	freeIPAClientPos := strings.Index(site, "apply/freeipa-client-apply.yml")
	if strings.Index(site, "apply/freeipa-server-apply.yml") >= freeIPAClientPos || freeIPAClientPos >= serverPos || serverPos >= clientPos {
		t.Error("site.yml must deploy FreeIPA server, enroll FreeIPA clients, then deploy NFS server and NFS clients")
	}

	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '{\"_meta\":{\"hostvars\":{}}}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte("#!/bin/sh\nprintf '%s\\n' '  hosts (0):'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", "inventory.yml", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"freeipa-nfs-server", "freeipa-nfs-client"} {
		if !slices.Contains(components, want) {
			t.Errorf("full-site deployment contracts omit %q: %v", want, components)
		}
	}
}

// componentsForPlaybookOptInFixture wires a two-host inventory where only
// host-a is assigned the opt-in-assigned-role group, matching the shape of
// the real incident in review.md (it-core was assigned snmp-exporter's
// role but a site-wide --limit it-core deploy never applied it).
func componentsForPlaybookOptInFixture(t *testing.T) (catalog contract.Catalog, invPath string) {
	t.Helper()
	// Every fake component's playbook is "in site.yml" here by default —
	// these tests exercise the role/scope/tag filtering dimension only.
	// TestComponentsForPlaybook_SiteWideExcludesComponentMissingFromSiteYML
	// below is the dedicated regression lock for the site.yml-import
	// dimension itself.
	return componentsForPlaybookOptInFixtureWithSiteImports(t, []string{
		"playbooks/apply/always-on-apply.yml",
		"playbooks/apply/opt-in-assigned-apply.yml",
		"playbooks/apply/opt-in-unassigned-apply.yml",
		"playbooks/apply/opt-in-all-role-apply.yml",
	})
}

// componentsForPlaybookOptInFixtureWithSiteImports is
// componentsForPlaybookOptInFixture but lets a test control exactly which
// fake components' apply playbooks a synthetic playbooks/site.yml (under a
// PILOT_ROOT temp dir, not the real repo) actually `import_playbook`s —
// regression coverage for the 2026-09-15 fix: a component must never be
// listed as part of the site-wide plan when Ansible has no play to run for
// it, regardless of Site.Include/opt-in role assignment.
func componentsForPlaybookOptInFixtureWithSiteImports(t *testing.T, siteImportedPlaybooks []string) (catalog contract.Catalog, invPath string) {
	t.Helper()
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "always-on", Role: "always-on-role", Site: contract.Site{Include: true}, Playbooks: contract.Playbooks{Apply: "playbooks/apply/always-on-apply.yml"}},
		{ID: "opt-in-assigned", Role: "opt-in-assigned-role", Site: contract.Site{Include: false, OptIn: true}, Playbooks: contract.Playbooks{Apply: "playbooks/apply/opt-in-assigned-apply.yml"}},
		{ID: "opt-in-unassigned", Role: "opt-in-unassigned-role", Site: contract.Site{Include: false, OptIn: true}, Playbooks: contract.Playbooks{Apply: "playbooks/apply/opt-in-unassigned-apply.yml"}},
		{ID: "opt-in-all-role", Role: "all", Site: contract.Site{Include: false, OptIn: true}, Playbooks: contract.Playbooks{Apply: "playbooks/apply/opt-in-all-role-apply.yml"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "playbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	var siteYML strings.Builder
	for _, pb := range siteImportedPlaybooks {
		siteYML.WriteString("- import_playbook: " + strings.TrimPrefix(pb, "playbooks/") + "\n")
	}
	if err := os.WriteFile(filepath.Join(root, "playbooks", "site.yml"), []byte(siteYML.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_ROOT", root)

	binDir := t.TempDir()
	invJSON := `{"_meta":{"hostvars":{"host-a":{},"host-b":{}}},"opt-in-assigned-role":{"hosts":["host-a"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$*" in
  *"--limit host-a"*) printf '%s\n' '  hosts (1):' '    host-a' ;;
  *"--limit host-b"*) printf '%s\n' '  hosts (1):' '    host-b' ;;
  *) printf '%s\n' '  hosts (2):' '    host-a' '    host-b' ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return catalog, "inventory.yml"
}

// TestComponentsForPlaybook_SiteWideExcludesComponentMissingFromSiteYML is
// the regression lock for the 2026-09-15 finding: a real site-wide deploy
// recorded "success" and listed pilot-access-gateway as a selected
// component while playbooks/site.yml never actually import_playbook'd its
// apply playbook, so nothing was ever really applied. Both an opt-in
// component whose role is in scope AND a Site.Include:true component must
// be excluded from the site-wide plan when their playbook isn't part of
// site.yml's own import list — sweeping them in would misrepresent them as
// deployed.
func TestComponentsForPlaybook_SiteWideExcludesComponentMissingFromSiteYML(t *testing.T) {
	t.Run("Site.Include:true component", func(t *testing.T) {
		// opt-in-assigned stays present so the overall plan isn't empty
		// (an empty plan is its own, unrelated error path) — this
		// isolates "always-on missing from site.yml" as the only variable.
		catalog, inv := componentsForPlaybookOptInFixtureWithSiteImports(t, []string{
			"playbooks/apply/opt-in-assigned-apply.yml",
			// Deliberately omitted: always-on-apply.yml.
		})
		components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(components, "always-on") {
			t.Errorf("Site.Include:true component missing from site.yml's import list must be excluded: %v", components)
		}
	})

	t.Run("opt-in component with role in scope", func(t *testing.T) {
		// always-on stays present for the same reason.
		catalog, inv := componentsForPlaybookOptInFixtureWithSiteImports(t, []string{
			"playbooks/apply/always-on-apply.yml",
			// Deliberately omitted: opt-in-assigned-apply.yml.
		})
		components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(components, "opt-in-assigned") {
			t.Errorf("opt-in component missing from site.yml's import list must be excluded even with its role in scope: %v", components)
		}
	})
}

// TestComponentsForPlaybook_SiteWideExplicitTagForUnreachableComponentGetsClearError
// is the regression lock for the exact confusion this caused live 2026-09-15:
// an operator, right after the siteYMLImportedPlaybooks fix started
// correctly refusing to run a component that was never reachable via
// site.yml, explicitly typed --tags naming that component for a site-wide
// deploy and got a bare "resolve no component contract" error with no way
// to tell "this tag matches nothing at all" apart from "this is a real
// component that simply can't run this way". The error must name the
// matched component and say why.
func TestComponentsForPlaybook_SiteWideExplicitTagForUnreachableComponentGetsClearError(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixtureWithSiteImports(t, []string{
		"playbooks/apply/always-on-apply.yml",
		// opt-in-assigned-apply.yml deliberately omitted: its role IS in
		// scope (host-a), so it would be swept in if reachable at all.
	})

	_, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "opt-in-assigned", nil)
	if err == nil {
		t.Fatal("expected an error requesting a tag for a component missing from site.yml")
	}
	for _, want := range []string{"opt-in-assigned", "site.yml", "single-component"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must mention %q so the operator knows this is a real component that can't run site-wide, not a typo", err.Error(), want)
		}
	}
}

// TestComponentsForPlaybook_SiteWideExplicitTagForUnknownNameKeepsGenericError
// confirms the generic error is unchanged for an actual typo/unknown tag,
// so the improved diagnosis above doesn't mask that different case.
func TestComponentsForPlaybook_SiteWideExplicitTagForUnknownNameKeepsGenericError(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixture(t)

	_, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "totally-unknown-tag", nil)
	if err == nil {
		t.Fatal("expected an error for a tag matching nothing")
	}
	if !strings.Contains(err.Error(), "resolve no component contract") {
		t.Errorf("error %q should keep the generic message when nothing at all matches the requested tag", err.Error())
	}
}

// TestComponentsForPlaybook_SiteWideIncludesOptInComponentAssignedInScope
// is the regression lock for review.md's incident: a site-wide deploy must
// fold in an opt-in component whenever a --limit-scoped host has actually
// been assigned its role, and must still leave an opt-in component with no
// assigned host in scope excluded — Site.Include: true components are
// unaffected either way.
func TestComponentsForPlaybook_SiteWideIncludesOptInComponentAssignedInScope(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixture(t)

	components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(components, "always-on") {
		t.Errorf("Site.Include: true component must always be present: %v", components)
	}
	if !slices.Contains(components, "opt-in-assigned") {
		t.Errorf("opt-in component with an inventory-assigned host in scope must be included: %v", components)
	}
	if slices.Contains(components, "opt-in-unassigned") {
		t.Errorf("opt-in component with no assigned host anywhere must stay excluded: %v", components)
	}
}

// TestComponentsForPlaybook_SiteWideOptInExcludesAllPseudoRole is the
// regression lock for a real vm-target finding: freeipa-ca-trust is the one
// opt-in component whose Role is "all" (every host belongs to it), and its
// required dependency on freeipa-server. Treating "all" as an explicit
// inventory assignment auto-included it in literally every site-wide
// deploy regardless of topology, hard-failing any deploy with no
// freeipa-server host at all — a real regression, not hypothetical. "all"
// is a pseudo-role, not an operator assigning a specific host to this
// component, so it must never trigger opt-in inclusion.
func TestComponentsForPlaybook_SiteWideOptInExcludesAllPseudoRole(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixture(t)

	components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(components, "opt-in-all-role") {
		t.Errorf("an opt-in component whose Role is the \"all\" pseudo-role must never be auto-included: %v", components)
	}
}

// TestComponentsForPlaybook_SiteWideOptInRespectsLimitScope confirms the
// inventory-assignment check honors --limit, not just "does this role have
// a host somewhere in the whole inventory" — the assigned opt-in
// component's only host is host-a, so limiting the run to host-b must
// leave it excluded even though the role assignment exists elsewhere.
func TestComponentsForPlaybook_SiteWideOptInRespectsLimitScope(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixture(t)

	components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "host-b", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(components, "opt-in-assigned") {
		t.Errorf("opt-in component assigned only to a host OUTSIDE --limit must stay excluded: %v", components)
	}
}

// TestComponentsForPlaybook_SiteWideOptInStillRespectsExplicitTags confirms
// an operator-provided --tags filter still narrows an opt-in component
// that inventory-assignment would otherwise include, matching how
// Site.Include: true components already behave — inventory assignment
// only removes the old blanket exclusion, it does not bypass an explicit
// narrower request.
func TestComponentsForPlaybook_SiteWideOptInStillRespectsExplicitTags(t *testing.T) {
	catalog, inv := componentsForPlaybookOptInFixture(t)

	components, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", inv, "", "always-on", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(components, "always-on") {
		t.Errorf("requested tag must still select its own component: %v", components)
	}
	if slices.Contains(components, "opt-in-assigned") {
		t.Errorf("an explicit --tags request that doesn't name the opt-in component must still exclude it: %v", components)
	}
}

func TestValidateOptionalKV(t *testing.T) {
	cases := []struct {
		in      string
		wantErr bool
	}{
		{"", false},
		{"  ", false},
		{"a=b", false},
		{"a=b c=d", false},
		{"a=b  c=d", false},
		{"noequals", true},
		{"a=b bad", true},
	}
	for _, c := range cases {
		err := validateOptionalKV(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("validateOptionalKV(%q) error=%v, wantErr=%v", c.in, err, c.wantErr)
		}
	}
}

// TestDeployTagsPrompts_NeverUseKeyValueValidator locks a real bug found
// via vm-target verification: all three --tags prompts (site-wide deploy,
// reconcile catalog batch input, single reconcile input) were wired to
// validateOptionalKV, which requires every whitespace-separated token to
// contain "=" — silently rejecting the prompt's own example input
// ("freeipa,keycloak", "C1,C2") since --tags values are bare comma/space-
// separated identifiers (component IDs, roles, or check-row IDs), never
// key=value. validateOptionalKV is correct for the SEPARATE "-e key=value"
// extra-vars prompts a few lines below each of these — this only asserts
// no runTextPrompt call whose prompt text mentions --tags reuses it.
func TestDeployTagsPrompts_NeverUseKeyValueValidator(t *testing.T) {
	root := repoRootForTest(t)
	src, err := os.ReadFile(filepath.Join(root, "cmd", "pilot", "cmd", "deploy.go"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, line := range strings.Split(string(src), "\n") {
		if !strings.Contains(line, "runTextPrompt(") || !strings.Contains(line, "--tags") {
			continue
		}
		found++
		if strings.Contains(line, "validateOptionalKV") {
			t.Errorf("--tags prompt must not validate with validateOptionalKV (rejects bare comma-separated tags like the prompt's own example): %s", strings.TrimSpace(line))
		}
	}
	if found == 0 {
		t.Fatal("no --tags prompt found in deploy.go — this test's search pattern is stale")
	}
}

func TestValidateHoursWithinWeek(t *testing.T) {
	cases := []struct {
		in      string
		wantErr bool
	}{
		{"0", false},
		{"168", false},
		{"169", true},
		{"-1", true},
		{"abc", true},
	}
	for _, c := range cases {
		err := validateHoursWithinWeek(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("validateHoursWithinWeek(%q) error=%v, wantErr=%v", c.in, err, c.wantErr)
		}
	}
}

func TestValidateFileExists(t *testing.T) {
	root := repoRootForTest(t)
	if err := validateFileExists(filepath.Join(root, "go.mod")); err != nil {
		t.Errorf("expected go.mod to exist: %v", err)
	}
	if err := validateFileExists(""); err == nil {
		t.Error("expected error for empty path")
	}
	if err := validateFileExists("/does/not/exist/nope"); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestParseDeployTimeout(t *testing.T) {
	got, err := parseDeployTimeout("30m")
	if err != nil {
		t.Fatalf("unexpected error for default value: %v", err)
	}
	if got != 30*time.Minute {
		t.Errorf("got %v, want 30m", got)
	}

	got, err = parseDeployTimeout("1h30m")
	if err != nil {
		t.Fatalf("unexpected error for 1h30m: %v", err)
	}
	if got != 90*time.Minute {
		t.Errorf("got %v, want 1h30m", got)
	}

	for _, bad := range []string{"", "notaduration", "30", "-30m", "0m", "0"} {
		if _, err := parseDeployTimeout(bad); err == nil {
			t.Errorf("parseDeployTimeout(%q): expected error, got nil", bad)
		}
	}
}

func TestIsVaultEncrypted(t *testing.T) {
	dir := t.TempDir()

	encrypted := filepath.Join(dir, "encrypted.yaml")
	if err := os.WriteFile(encrypted, []byte("$ANSIBLE_VAULT;1.1;AES256\n62353933...\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isVaultEncrypted(encrypted) {
		t.Error("expected an ansible-vault header to be detected as encrypted")
	}

	plaintext := filepath.Join(dir, "plaintext.yaml")
	if err := os.WriteFile(plaintext, []byte("ipa_admin_password: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if isVaultEncrypted(plaintext) {
		t.Error("expected plaintext YAML to not be detected as encrypted")
	}

	if isVaultEncrypted(filepath.Join(dir, "does-not-exist.yaml")) {
		t.Error("expected a missing file to not be detected as encrypted")
	}
}

func TestParseGroupHostFromInventoryList(t *testing.T) {
	cases := []struct {
		name     string
		json     string
		group    string
		wantHost string
		wantOK   bool
	}{
		{
			name: "resolves ansible_host over the bare hostname",
			json: `{
				"seaweedfs-s3": {"hosts": ["it-service"]},
				"_meta": {"hostvars": {"it-service": {"ansible_host": "10.1.58.12"}}}
			}`,
			group:    "seaweedfs-s3",
			wantHost: "10.1.58.12",
			wantOK:   true,
		},
		{
			name: "falls back to the inventory hostname with no ansible_host",
			json: `{
				"seaweedfs-s3": {"hosts": ["s3-gateway"]},
				"_meta": {"hostvars": {"s3-gateway": {}}}
			}`,
			group:    "seaweedfs-s3",
			wantHost: "s3-gateway",
			wantOK:   true,
		},
		{
			name: "resolves a different group name",
			json: `{
				"wazuh-manager": {"hosts": ["wazuh-mgr"]},
				"seaweedfs-s3": {"hosts": ["it-service"]},
				"_meta": {"hostvars": {"wazuh-mgr": {"ansible_host": "10.1.58.20"}, "it-service": {"ansible_host": "10.1.58.12"}}}
			}`,
			group:    "wazuh-manager",
			wantHost: "10.1.58.20",
			wantOK:   true,
		},
		{
			name:     "group absent",
			json:     `{"_meta": {"hostvars": {}}}`,
			group:    "seaweedfs-s3",
			wantHost: "",
			wantOK:   false,
		},
		{
			name:     "group present but empty",
			json:     `{"seaweedfs-s3": {"hosts": []}, "_meta": {"hostvars": {}}}`,
			group:    "seaweedfs-s3",
			wantHost: "",
			wantOK:   false,
		},
		{
			name:     "unparseable JSON",
			json:     `not json`,
			group:    "seaweedfs-s3",
			wantHost: "",
			wantOK:   false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host, ok, err := parseGroupHostFromInventoryList(c.json, c.group)
			if err != nil {
				t.Fatalf("parseGroupHostFromInventoryList: %v", err)
			}
			if host != c.wantHost || ok != c.wantOK {
				t.Errorf("got (%q, %v), want (%q, %v)", host, ok, c.wantHost, c.wantOK)
			}
		})
	}
}

// TestFqdnForGroupHost fixes the behavior spec for upgrading a cross-role
// host var from the target's ansible_host IP to its FreeIPA FQDN: it must
// only fire when the target actually has a FreeIPA A record
// (freeipa-client membership) AND every consumer group that will read the
// resulting value can actually resolve it (freeipa-dns-client membership).
// Either check failing must fall back to "" / false so the caller keeps
// using the plain IP — never a guess that could resolve to nothing.
func TestFqdnForGroupHost(t *testing.T) {
	baseJSON := `{
		"log-server": {"hosts": ["log1"]},
		"audit-log-forwarding": {"hosts": ["audit1"]},
		"wazuh-manager": {"hosts": ["wazuh1"]},
		"freeipa-client": {"hosts": ["log1", "audit1", "wazuh1"]},
		"freeipa-dns-client": {"hosts": ["log1", "audit1", "wazuh1"]},
		"_meta": {"hostvars": {
			"log1": {"ansible_host": "10.1.1.1", "freeipa_domain": "ipa.pilot.internal"},
			"audit1": {"ansible_host": "10.1.1.2"},
			"wazuh1": {"ansible_host": "10.1.1.3"}
		}}
	}`

	cases := []struct {
		name           string
		json           string
		targetGroup    string
		consumerGroups []string
		wantFQDN       string
		wantOK         bool
	}{
		{
			name:           "eligible: target enrolled, sole consumer group fully dns-covered",
			json:           baseJSON,
			targetGroup:    "log-server",
			consumerGroups: []string{"audit-log-forwarding"},
			wantFQDN:       "log1.ipa.pilot.internal",
			wantOK:         true,
		},
		{
			name: "target not a freeipa-client -> stays ineligible",
			json: `{
				"log-server": {"hosts": ["log1"]},
				"audit-log-forwarding": {"hosts": ["audit1"]},
				"freeipa-client": {"hosts": ["audit1"]},
				"freeipa-dns-client": {"hosts": ["log1", "audit1"]},
				"_meta": {"hostvars": {"log1": {"ansible_host": "10.1.1.1", "freeipa_domain": "ipa.pilot.internal"}}}
			}`,
			targetGroup:    "log-server",
			consumerGroups: []string{"audit-log-forwarding"},
			wantOK:         false,
		},
		{
			name: "consumer group has a host missing freeipa-dns-client -> ineligible",
			json: `{
				"log-server": {"hosts": ["log1"]},
				"audit-log-forwarding": {"hosts": ["audit1"]},
				"freeipa-client": {"hosts": ["log1", "audit1"]},
				"freeipa-dns-client": {"hosts": ["log1"]},
				"_meta": {"hostvars": {"log1": {"ansible_host": "10.1.1.1", "freeipa_domain": "ipa.pilot.internal"}}}
			}`,
			targetGroup:    "log-server",
			consumerGroups: []string{"audit-log-forwarding"},
			wantOK:         false,
		},
		{
			name:           "one of several consumer groups fails coverage -> whole upgrade declines",
			json:           baseJSON,
			targetGroup:    "log-server",
			consumerGroups: []string{"audit-log-forwarding", "keycloak"}, // "keycloak" group absent -> empty membership -> fails
			wantOK:         false,
		},
		{
			name:           "no known consumer group -> conservative decline",
			json:           baseJSON,
			targetGroup:    "log-server",
			consumerGroups: nil,
			wantOK:         false,
		},
		{
			name: "target has no freeipa_domain hostvar -> ineligible",
			json: `{
				"log-server": {"hosts": ["log1"]},
				"audit-log-forwarding": {"hosts": ["audit1"]},
				"freeipa-client": {"hosts": ["log1", "audit1"]},
				"freeipa-dns-client": {"hosts": ["log1", "audit1"]},
				"_meta": {"hostvars": {"log1": {"ansible_host": "10.1.1.1"}}}
			}`,
			targetGroup:    "log-server",
			consumerGroups: []string{"audit-log-forwarding"},
			wantOK:         false,
		},
		{
			name:           "target group absent -> ineligible, mirrors parseGroupHostFromInventoryList",
			json:           baseJSON,
			targetGroup:    "does-not-exist",
			consumerGroups: []string{"audit-log-forwarding"},
			wantOK:         false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fqdn, ok := fqdnForGroupHost(c.json, c.targetGroup, c.consumerGroups)
			if fqdn != c.wantFQDN || ok != c.wantOK {
				t.Errorf("fqdnForGroupHost() = (%q, %v), want (%q, %v)", fqdn, ok, c.wantFQDN, c.wantOK)
			}
		})
	}
}

// TestAutoHostVarConsumerGroups fixes which DefaultGroups a site-wide
// deploy must treat as "consumers" of a given cross-role var — a var can
// be auto-detected by more than one deployCatalog component (e.g.
// siem_forward_host by both audit-log-forwarding and wazuh-manager), and
// the FQDN-upgrade decision for a site-wide deploy must hold for every one
// of them, not just the first found.
func TestAutoHostVarConsumerGroups(t *testing.T) {
	if got := autoHostVarConsumerGroups("siem_forward_host"); !slices.Equal(got, []string{"audit-log-forwarding", "wazuh-manager"}) {
		t.Errorf("autoHostVarConsumerGroups(siem_forward_host) = %v, want [audit-log-forwarding wazuh-manager]", got)
	}
	if got := autoHostVarConsumerGroups("thanos_s3_target_host"); !slices.Equal(got, []string{"prometheus", "thanos-query"}) {
		t.Errorf("autoHostVarConsumerGroups(thanos_s3_target_host) = %v, want [prometheus thanos-query]", got)
	}
	if got := autoHostVarConsumerGroups("wazuh_manager_host"); !slices.Equal(got, []string{"wazuh-fim"}) {
		t.Errorf("autoHostVarConsumerGroups(wazuh_manager_host) = %v, want [wazuh-fim]", got)
	}
	if got := autoHostVarConsumerGroups("no-such-var"); len(got) != 0 {
		t.Errorf("autoHostVarConsumerGroups(no-such-var) = %v, want empty", got)
	}
}

func TestDefaultVaultFile(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := defaultVaultFile(inv); got != "" {
		t.Errorf("expected no vault file detected yet, got %q", got)
	}

	vaultDir := filepath.Join(dir, ".vault")
	if err := os.MkdirAll(vaultDir, 0o755); err != nil {
		t.Fatal(err)
	}
	vaultFile := filepath.Join(vaultDir, "main.yaml")
	if err := os.WriteFile(vaultFile, []byte("foo: bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := defaultVaultFile(inv); got != vaultFile {
		t.Errorf("expected %q, got %q", vaultFile, got)
	}
}

func TestResolveRosterAutoFillValue(t *testing.T) {
	defaultPath := "/ws/.vault/ipa-identity.yaml"

	t.Run("reuses value already set on another host", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"ipa-1":      {"freeipa_roster_file": "/ws/.vault/ipa-identity.yaml"},
			"nfs-client": {},
		}
		got := resolveRosterAutoFillValue([]string{"nfs-client"}, hostVars, defaultPath, true)
		if got != "/ws/.vault/ipa-identity.yaml" {
			t.Fatalf("got %q, want reused value", got)
		}
	})

	t.Run("falls back to default path when nothing else has it", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"nfs-client": {},
		}
		got := resolveRosterAutoFillValue([]string{"nfs-client"}, hostVars, defaultPath, true)
		if got != defaultPath {
			t.Fatalf("got %q, want default path %q", got, defaultPath)
		}
	})

	t.Run("gives up when default path doesn't exist and nothing else has it", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"nfs-client": {},
		}
		got := resolveRosterAutoFillValue([]string{"nfs-client"}, hostVars, defaultPath, false)
		if got != "" {
			t.Fatalf("got %q, want empty (no safe guess)", got)
		}
	})

	t.Run("backs off entirely when a roster host has an explicit value that disagrees with the candidate", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"nfs-client-1": {"freeipa_roster_file": "/ws/.vault/custom.yaml"},
			"nfs-client-2": {},
			"ipa-1":        {"freeipa_roster_file": "/ws/.vault/ipa-identity.yaml"},
		}
		got := resolveRosterAutoFillValue([]string{"nfs-client-1", "nfs-client-2"}, hostVars, defaultPath, true)
		if got != "" {
			t.Fatalf("got %q, want empty — must not override nfs-client-1's explicit value", got)
		}
	})

	// Regression: a freeipa-nfs-client deploy always pulls in its required
	// freeipa-nfs-server dependency, and that server's contract ALSO
	// requires freeipa_roster_file — so rosterHosts is pooled across both
	// components' hosts (see resolveRosterAutoFillValue's doc comment).
	// nfs-server already carrying its own explicit value is the normal
	// steady state, not a conflict, since it agrees with the candidate
	// pulled from the same inventory. Backing off here (the pre-fix
	// behavior) made the whole feature inert for the exact "server already
	// configured, clients still missing it" case it was built to solve.
	t.Run("fills client hosts even when an already-satisfied server host shares the candidate value", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"ipa-1":        {"freeipa_roster_file": "/ws/.vault/ipa-identity.yaml"},
			"nfs-server-1": {"freeipa_roster_file": "/ws/.vault/ipa-identity.yaml"},
			"nfs-client-1": {},
			"nfs-client-2": {},
		}
		got := resolveRosterAutoFillValue([]string{"nfs-client-1", "nfs-client-2", "nfs-server-1"}, hostVars, defaultPath, true)
		if got != "/ws/.vault/ipa-identity.yaml" {
			t.Fatalf("got %q, want the value nfs-server-1 and ipa-1 already agree on", got)
		}
	})
}

func TestRosterCandidatePath(t *testing.T) {
	defaultPath := "/ws/.vault/ipa-identity.yaml"

	t.Run("reuses whatever a host already resolves it to", func(t *testing.T) {
		hostVars := map[string]map[string]any{"ipa-1": {"freeipa_roster_file": "/ws/.vault/custom.yaml"}}
		if got := rosterCandidatePath(hostVars, defaultPath, true); got != "/ws/.vault/custom.yaml" {
			t.Fatalf("got %q, want the existing value", got)
		}
	})

	t.Run("falls back to default path when it exists", func(t *testing.T) {
		if got := rosterCandidatePath(nil, defaultPath, true); got != defaultPath {
			t.Fatalf("got %q, want default path", got)
		}
	})

	t.Run("empty when default path doesn't exist and nothing else has it", func(t *testing.T) {
		if got := rosterCandidatePath(nil, defaultPath, false); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})
}

func TestAutoFillFreeIPARosterFile_SkipsWhenExplicitExtraVarAlreadySet(t *testing.T) {
	selected := []contract.Contract{{
		ID: "freeipa-nfs-client", Role: "freeipa-nfs-client",
		GroupVars: []contract.GroupVar{{Name: "freeipa_roster_file", Required: true}},
	}}
	scope := delivery.Scope{HostsByRole: map[string][]string{"freeipa-nfs-client": {"nfs-1"}}}
	extraVars := []string{"freeipa_roster_file=/already/set.yaml"}

	got, err := autoFillFreeIPARosterFile(context.Background(), io.Discard, selected, scope, "unused.yml", extraVars, vaultInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != "freeipa_roster_file=/already/set.yaml" {
		t.Fatalf("got %v, want extraVars left untouched", got)
	}
}

func TestAutoFillFreeIPARosterFile_NoOpWhenNoComponentRequiresRoster(t *testing.T) {
	selected := []contract.Contract{{ID: "freeipa-client", Role: "freeipa-client"}}
	scope := delivery.Scope{HostsByRole: map[string][]string{"freeipa-client": {"client-1"}}}

	got, err := autoFillFreeIPARosterFile(context.Background(), io.Discard, selected, scope, "unused.yml", nil, vaultInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want no extra vars appended", got)
	}
}

func TestAnySelectedComponentHasRole(t *testing.T) {
	selected := []contract.Contract{{ID: "freeipa-nfs-client", Role: "freeipa-nfs-client"}, {ID: "freeipa-client", Role: "freeipa-client"}}
	if !anySelectedComponentHasRole(selected, "freeipa-client") {
		t.Fatalf("expected freeipa-client to be found in %v", selected)
	}
	if anySelectedComponentHasRole(selected, "host-monitoring") {
		t.Fatalf("did not expect host-monitoring to be found in %v", selected)
	}
	if anySelectedComponentHasRole(nil, "freeipa-client") {
		t.Fatalf("expected false for an empty selection")
	}
}

func TestAutoFillFreeIPAClientHostsIntoRoster_NoOpWithoutFreeIPAClientRole(t *testing.T) {
	selected := []contract.Contract{{ID: "host-monitoring", Role: "host-monitoring"}}
	if err := autoFillFreeIPAClientHostsIntoRoster(context.Background(), io.Discard, selected, "unused.yml", nil, vaultInput{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAutoFillFreeIPAClientHostsIntoRoster_AddsMissingHostsWhenRosterPathIsExplicit(t *testing.T) {
	dir := t.TempDir()
	hostsYML := `hosts:
  web1:
    ansible_host: "10.0.0.1"
    roles: [freeipa-client]
`
	if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte(hostsYML), 0o600); err != nil {
		t.Fatal(err)
	}
	rosterPath := filepath.Join(dir, "roster.yaml")
	roster := "schema_version: 1\nfreeipa:\n  domain: ipa.pilot.internal\nusers:\n- name: alice\n  state: present\n"
	if err := os.WriteFile(rosterPath, []byte(roster), 0o600); err != nil {
		t.Fatal(err)
	}

	selected := []contract.Contract{{ID: "freeipa-client", Role: "freeipa-client"}}
	inv := filepath.Join(dir, "inventory.yml") // never read: freeipa_roster_file is explicit below
	extraVars := []string{"freeipa_roster_file=" + rosterPath}

	var out bytes.Buffer
	if err := autoFillFreeIPAClientHostsIntoRoster(context.Background(), &out, selected, inv, extraVars, vaultInput{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out.String(), "web1.ipa.pilot.internal") {
		t.Fatalf("output = %q, want a mention of the newly-added host", out.String())
	}

	data, err := os.ReadFile(rosterPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "web1.ipa.pilot.internal") {
		t.Fatalf("roster = %q, want the new host entry appended", data)
	}
}

func TestAutoFillFreeIPAClientHostsIntoRoster_SilentlyWarnsOnUnreadableRoster(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte("hosts:\n  web1:\n    ansible_host: \"10.0.0.1\"\n    roles: [freeipa-client]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	selected := []contract.Contract{{ID: "freeipa-client", Role: "freeipa-client"}}
	inv := filepath.Join(dir, "inventory.yml")
	extraVars := []string{"freeipa_roster_file=" + filepath.Join(dir, "does-not-exist.yaml")}

	var out bytes.Buffer
	if err := autoFillFreeIPAClientHostsIntoRoster(context.Background(), &out, selected, inv, extraVars, vaultInput{}); err != nil {
		t.Fatalf("a roster read failure must warn, not fail the deploy: %v", err)
	}
	if !strings.Contains(out.String(), "⚠") {
		t.Fatalf("output = %q, want a warning about the unreadable roster", out.String())
	}
}

func TestResolveWorkspaceManifestAutoFillValue(t *testing.T) {
	defaultPath := "/ws/freeipa-dns.yaml"

	t.Run("falls back to conventional path when it exists and nothing already has a value", func(t *testing.T) {
		hostVars := map[string]map[string]any{"freeipa-server": {}}
		got := resolveWorkspaceManifestAutoFillValue([]string{"freeipa-server"}, hostVars, "freeipa_dns_manifest_file", defaultPath, true)
		if got != defaultPath {
			t.Fatalf("got %q, want default path %q", got, defaultPath)
		}
	})

	t.Run("gives up when conventional path doesn't exist and nothing already has a value", func(t *testing.T) {
		hostVars := map[string]map[string]any{"freeipa-server": {}}
		got := resolveWorkspaceManifestAutoFillValue([]string{"freeipa-server"}, hostVars, "freeipa_dns_manifest_file", defaultPath, false)
		if got != "" {
			t.Fatalf("got %q, want empty (no safe guess)", got)
		}
	})

	t.Run("backs off entirely when a needing host already has an explicit value", func(t *testing.T) {
		hostVars := map[string]map[string]any{
			"freeipa-server": {"freeipa_dns_manifest_file": "/ws/.vault/custom-dns.yaml"},
		}
		got := resolveWorkspaceManifestAutoFillValue([]string{"freeipa-server"}, hostVars, "freeipa_dns_manifest_file", defaultPath, true)
		if got != "" {
			t.Fatalf("got %q, want empty — must not override freeipa-server's explicit value", got)
		}
	})
}

func TestAutoFillWorkspaceManifestFile_SkipsWhenExplicitExtraVarAlreadySet(t *testing.T) {
	selected := []contract.Contract{{
		ID: "freeipa-dns", Role: "freeipa-server",
		GroupVars: []contract.GroupVar{{Name: "freeipa_dns_manifest_file", Required: true}},
	}}
	scope := delivery.Scope{HostsByRole: map[string][]string{"freeipa-server": {"ipa-1"}}}
	extraVars := []string{"freeipa_dns_manifest_file=/already/set.yaml"}

	got, err := autoFillWorkspaceManifestFile(context.Background(), io.Discard, selected, scope, "unused.yml", extraVars, vaultInput{}, "freeipa_dns_manifest_file", "freeipa-dns.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != "freeipa_dns_manifest_file=/already/set.yaml" {
		t.Fatalf("got %v, want extraVars left untouched", got)
	}
}

// TestAutoFillWorkspaceManifestFile_EndToEndAgainstRealInventory exercises
// the full function (not just resolveWorkspaceManifestAutoFillValue),
// including the real `ansible-inventory` shell-out, against a genuine
// temp-dir inventory + conventional manifest file — the same real-world
// case docs/runbooks/minimal-poc-configuration.md §3.2 documents (an
// operator asking whether freeipa_dns_manifest_file must always be typed
// by hand). Confirmed live 2026-08-19: `ansible-inventory` picks up the
// plain host var correctly and the function fills in the conventional path.
func TestAutoFillWorkspaceManifestFile_EndToEndAgainstRealInventory(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	manifest := filepath.Join(dir, "freeipa-dns.yaml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts:\n    freeipa-server:\n      ansible_host: 10.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("schema_version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	selected := []contract.Contract{{
		ID: "freeipa-dns", Role: "freeipa-server",
		GroupVars: []contract.GroupVar{{Name: "freeipa_dns_manifest_file", Required: true}},
	}}
	scope := delivery.Scope{HostsByRole: map[string][]string{"freeipa-server": {"freeipa-server"}}}

	got, err := autoFillWorkspaceManifestFile(context.Background(), io.Discard, selected, scope, inv, nil, vaultInput{}, "freeipa_dns_manifest_file", "freeipa-dns.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "freeipa_dns_manifest_file=" + manifest
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %v, want [%q]", got, want)
	}
}

func TestAutoFillWorkspaceManifestFile_NoOpWhenNoComponentRequiresIt(t *testing.T) {
	selected := []contract.Contract{{ID: "freeipa-server", Role: "freeipa-server"}}
	scope := delivery.Scope{HostsByRole: map[string][]string{"freeipa-server": {"ipa-1"}}}

	got, err := autoFillWorkspaceManifestFile(context.Background(), io.Discard, selected, scope, "unused.yml", nil, vaultInput{}, "freeipa_dns_manifest_file", "freeipa-dns.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want no extra vars appended", got)
	}
}

func TestSiteAutoHostVars_DedupesByVar(t *testing.T) {
	avs := siteAutoHostVars()

	seen := make(map[string]string) // var -> group
	for _, av := range avs {
		if g, dup := seen[av.Var]; dup {
			t.Errorf("var %q appears twice (groups %q and %q)", av.Var, g, av.Group)
		}
		seen[av.Var] = av.Group
	}

	// The site-wide flow must cover every var any catalog entry can
	// auto-detect — a var reachable from the single-component wizard but
	// missing here reintroduces the pre-2026-07-17 site-deploy gap.
	for _, p := range deployCatalog {
		for _, av := range p.AutoHostVars {
			if g, ok := seen[av.Var]; !ok {
				t.Errorf("catalog var %q (component %s) missing from siteAutoHostVars", av.Var, p.Key)
			} else if g != av.Group {
				t.Errorf("var %q resolves group %q site-wide but %q under component %s", av.Var, g, av.Group, p.Key)
			}
		}
	}
}

// TestResolveDeploymentScope_LimitDoesNotAbortZeroHostSiteComponent
// reproduces a live bug reported against inventories/infra-config/inventory.yml:
// a site-wide deploy with --limit failed with "resolve component \"dns\" role
// \"dns\": ansible dns --list-hosts: exit status 1: ... leaves us with no
// hosts to target" even though the same deploy without --limit succeeds by
// silently skipping the (legitimately unused) dns role via allowEmpty.
//
// Root cause: ansible's own CLI reports "pattern matches zero hosts"
// differently depending on --limit — a [WARNING] + exit 0 without --limit,
// a hard [ERROR] + exit 1 with --limit — and resolvePatternHosts propagated
// that exit-1 as a hard error before allowEmpty ever got a chance to skip it.
func TestResolveDeploymentScope_LimitDoesNotAbortZeroHostSiteComponent(t *testing.T) {
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	invJSON := `{"_meta": {"hostvars": {"host-a": {}}}, "dns": {"hosts": []}, "docker": {"hosts": ["host-a"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Mimics real `ansible <pattern> --list-hosts [--limit <limit>]`: the
	// "dns" role has zero hosts in this fixture, exactly like the empty
	// `dns: {hosts: {}}` group in the reported inventory.
	ansibleFixture := `#!/bin/sh
pattern="$1"
case "$pattern" in
  docker)
    printf '%s\n' '  hosts (1):' '    host-a'
    exit 0
    ;;
  dns)
    case "$*" in
      *--limit*)
        echo '[ERROR]: Specified inventory, host pattern and/or --limit leaves us with no hosts to target.' >&2
        exit 1
        ;;
      *)
        echo '[WARNING]: No hosts matched, nothing to do' >&2
        printf '%s\n' '  hosts (0):'
        exit 0
        ;;
    esac
    ;;
  *)
    echo "unexpected pattern: $pattern" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	applied, _, _, hosts, _, err := resolveDeploymentScope(context.Background(), catalog, []string{"dns", "docker"}, "fake-inventory.yml", "host-a", nil, true)
	if err != nil {
		t.Fatalf("site-wide deploy with --limit must skip the zero-host dns role, not abort: %v", err)
	}
	if len(applied) != 1 || applied[0].ID != "docker" {
		t.Fatalf("applied = %v, want only docker (dns has zero hosts and must be skipped)", applied)
	}
	if !slices.Equal(hosts, []string{"host-a"}) {
		t.Fatalf("hosts = %v, want [host-a]", hosts)
	}
}

// TestResolveDeploymentScope_LimitAutoIncludesRequiredDependencyHost locks the
// common FreeIPA shape: the requested client host is in --limit while its
// required server is not. The dependency must supplement the effective limit
// instead of making deployment fail before Ansible can run.
func TestResolveDeploymentScope_LimitAutoIncludesRequiredProviderEndpointHost(t *testing.T) {
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "client", Role: "freeipa-client", Dependencies: []contract.Dependency{{Component: "server", Required: true, Relation: "providerEndpoint"}}},
		{ID: "server", Role: "freeipa-server"},
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	invJSON := `{"_meta":{"hostvars":{"client-a":{},"server-a":{}}},"freeipa-client":{"hosts":["client-a"]},"freeipa-server":{"hosts":["server-a"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$1" in
  freeipa-client)
    printf '%s\n' '  hosts (1):' '    client-a'
    ;;
  *)
    echo "unexpected pattern: $1" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	applied, selected, scope, hosts, expanded, err := resolveDeploymentScope(context.Background(), catalog, []string{"client"}, "fake-inventory.yml", "client-a", nil, false)
	if err != nil {
		t.Fatalf("resolveDeploymentScope() error = %v", err)
	}
	if len(applied) != 1 || applied[0].ID != "client" {
		t.Fatalf("applied = %#v, want only client", applied)
	}
	if got := contractIDs(selected); !slices.Equal(got, []string{"client", "server"}) {
		t.Fatalf("selected = %v, want [client server]", got)
	}
	if !slices.Equal(scope.HostsByRole["freeipa-client"], []string{"client-a"}) {
		t.Fatalf("client scope = %v, want [client-a]", scope.HostsByRole["freeipa-client"])
	}
	if !slices.Equal(scope.HostsByRole["freeipa-server"], []string{"server-a"}) {
		t.Fatalf("server scope = %v, want [server-a]", scope.HostsByRole["freeipa-server"])
	}
	if !slices.Equal(hosts, []string{"client-a", "server-a"}) {
		t.Fatalf("hosts = %v, want [client-a server-a]", hosts)
	}
	if !expanded {
		t.Fatal("dependencyExpandedLimit = false, want true when the provider is outside --limit")
	}
	if got := effectiveDeploymentTagScopes("playbooks/site.yml", "", applied, selected, expanded); got.Apply != "client,server" || got.Verification != "" {
		t.Fatalf("effectiveDeploymentTagScopes() = %+v, want apply=client,server verification empty", got)
	}
}

// An optional (Required: false) providerEndpoint dependency — e.g.
// dcgm-exporter -> prometheus or host-monitoring -> prometheus, both
// "genuinely optional forever" contracts (see contracts/prometheus.yaml) —
// must NOT be auto-expanded into scope/hosts by resolveDeploymentScope,
// unlike the Required: true case covered above. The actual auto-discovery
// contract those two components rely on ("reconcile pulls in every
// matching host") is implemented entirely inside the apply playbook's own
// Ansible-runtime `groups.get(...)` lookup against the FULL rendered
// inventory (unaffected by --limit) — not by this Go-level dependency
// expansion, which addDependencies deliberately skips for any
// !dependency.Required edge. This test locks that skip so a future change
// can't silently start auto-expanding optional providers into every
// targeted deploy's preflight/host set.
func TestResolveDeploymentScope_OptionalProviderEndpointNotAutoIncluded(t *testing.T) {
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "consumer", Role: "consumer", Dependencies: []contract.Dependency{{Component: "provider", Required: false, Relation: "providerEndpoint"}}},
		{ID: "provider", Role: "provider"},
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	invJSON := `{"_meta":{"hostvars":{"consumer-a":{},"provider-a":{}}},"consumer":{"hosts":["consumer-a"]},"provider":{"hosts":["provider-a"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$1" in
  consumer)
    printf '%s\n' '  hosts (1):' '    consumer-a'
    ;;
  *)
    echo "unexpected pattern: $1" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	applied, selected, scope, hosts, expanded, err := resolveDeploymentScope(context.Background(), catalog, []string{"consumer"}, "fake-inventory.yml", "consumer-a", nil, false)
	if err != nil {
		t.Fatalf("resolveDeploymentScope() error = %v", err)
	}
	if got := contractIDs(applied); !slices.Equal(got, []string{"consumer"}) {
		t.Fatalf("applied = %v, want [consumer]", got)
	}
	if got := contractIDs(selected); !slices.Equal(got, []string{"consumer"}) {
		t.Fatalf("selected = %v, want [consumer] — an optional providerEndpoint dependency must not be auto-added", got)
	}
	if _, ok := scope.HostsByRole["provider"]; ok {
		t.Fatalf("scope.HostsByRole[\"provider\"] = %v, want absent — optional dependency's role must not be resolved", scope.HostsByRole["provider"])
	}
	if !slices.Equal(hosts, []string{"consumer-a"}) {
		t.Fatalf("hosts = %v, want [consumer-a] only", hosts)
	}
	if expanded {
		t.Fatal("dependencyExpandedLimit = true, want false — nothing outside --limit should be pulled in for an optional dependency")
	}
}

// A sameHosts dependency is a local prerequisite, not a remote provider. It
// must preserve the operator's --limit, otherwise a targeted deployment of a
// component such as alertmanager would add every Docker host to contract
// preflight and fail on an unrelated host's resource minimums.
func TestResolveDeploymentScope_LimitKeepsSameHostsDependencyScoped(t *testing.T) {
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "consumer", Role: "consumer", Dependencies: []contract.Dependency{{Component: "docker", Required: true, Relation: "sameHosts"}}},
		{ID: "docker", Role: "docker"},
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	invJSON := `{"_meta":{"hostvars":{"target-a":{},"unrelated-docker":{}}},"consumer":{"hosts":["target-a"]},"docker":{"hosts":["target-a","unrelated-docker"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$1" in
  consumer|docker)
    printf '%s\n' '  hosts (1):' '    target-a'
    ;;
  *)
    echo "unexpected pattern: $1" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	applied, selected, scope, hosts, expanded, err := resolveDeploymentScope(context.Background(), catalog, []string{"consumer"}, "fake-inventory.yml", "target-a", nil, false)
	if err != nil {
		t.Fatalf("resolveDeploymentScope() error = %v", err)
	}
	if len(applied) != 1 || applied[0].ID != "consumer" {
		t.Fatalf("applied = %#v, want only consumer", applied)
	}
	if got := contractIDs(selected); !slices.Equal(got, []string{"consumer", "docker"}) {
		t.Fatalf("selected = %v, want [consumer docker]", got)
	}
	if !slices.Equal(scope.HostsByRole["docker"], []string{"target-a"}) {
		t.Fatalf("docker scope = %v, want only the limited target", scope.HostsByRole["docker"])
	}
	if !slices.Equal(hosts, []string{"target-a"}) {
		t.Fatalf("hosts = %v, want [target-a]", hosts)
	}
	if expanded {
		t.Fatal("dependencyExpandedLimit = true, want false for sameHosts dependency")
	}
}

// A limited site deployment can select an agent on one host while its
// providerEndpoint lives on another. The provider's own sameHosts dependency
// must then follow the provider host, rather than being incorrectly narrowed
// by the agent's original --limit. This mirrors p6k-vlm-inference's
// wazuh-fim -> wazuh-manager@it-core -> docker@it-core topology.
func TestResolveDeploymentScope_LimitFollowsProviderSameHostsDependency(t *testing.T) {
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "wazuh-fim", Role: "wazuh-fim", Dependencies: []contract.Dependency{{Component: "wazuh-manager", Required: true, Relation: "providerEndpoint"}}},
		{ID: "wazuh-manager", Role: "wazuh-manager", Dependencies: []contract.Dependency{{Component: "docker", Required: true, Relation: "sameHosts"}}},
		{ID: "docker", Role: "docker"},
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	invJSON := `{"_meta":{"hostvars":{"p6k-vlm-inference":{},"it-core":{}}},"wazuh-fim":{"hosts":["p6k-vlm-inference"]},"wazuh-manager":{"hosts":["it-core"]},"docker":{"hosts":["it-core"]}}`
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '"+invJSON+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$1" in
  wazuh-fim)
    printf '%s\n' '  hosts (1):' '    p6k-vlm-inference'
    ;;
  *)
    echo "unexpected pattern: $1" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	applied, selected, scope, hosts, expanded, err := resolveDeploymentScope(context.Background(), catalog, []string{"wazuh-fim"}, "fake-inventory.yml", "p6k-vlm-inference", nil, false)
	if err != nil {
		t.Fatalf("resolveDeploymentScope() error = %v", err)
	}
	if got := contractIDs(applied); !slices.Equal(got, []string{"wazuh-fim"}) {
		t.Fatalf("applied = %v, want [wazuh-fim]", got)
	}
	if got := contractIDs(selected); !slices.Equal(got, []string{"docker", "wazuh-fim", "wazuh-manager"}) {
		t.Fatalf("selected = %v, want [docker wazuh-fim wazuh-manager]", got)
	}
	if !slices.Equal(scope.HostsByRole["wazuh-manager"], []string{"it-core"}) {
		t.Fatalf("wazuh-manager scope = %v, want [it-core]", scope.HostsByRole["wazuh-manager"])
	}
	if !slices.Equal(scope.HostsByRole["docker"], []string{"it-core"}) {
		t.Fatalf("docker scope = %v, want [it-core]", scope.HostsByRole["docker"])
	}
	if !slices.Equal(hosts, []string{"it-core", "p6k-vlm-inference"}) {
		t.Fatalf("hosts = %v, want [it-core p6k-vlm-inference]", hosts)
	}
	if !expanded {
		t.Fatal("dependencyExpandedLimit = false, want true for the remote provider host")
	}
	if got := effectiveDeploymentTagScopes("playbooks/site.yml", "", applied, selected, expanded); got.Apply != "docker,wazuh-fim,wazuh-manager" || got.Verification != "" {
		t.Fatalf("effectiveDeploymentTagScopes() = %+v, want apply=docker,wazuh-fim,wazuh-manager verification empty", got)
	}
}

func TestEffectiveDeploymentTagScopes_PreservesVerificationTagsAndAddsOnlyApplyProviderTags(t *testing.T) {
	applied := []contract.Contract{{ID: "client", Role: "clients"}}
	selected := append(append([]contract.Contract{}, applied...), contract.Contract{ID: "server", Role: "servers"})
	if got := effectiveDeploymentTagScopes("playbooks/site.yml", "custom,client", applied, selected, true); got.Apply != "client,custom,server" || got.Verification != "custom,client" {
		t.Fatalf("effectiveDeploymentTagScopes() = %+v, want apply=client,custom,server verification=custom,client", got)
	}
	if got := effectiveDeploymentTagScopes("playbooks/apply/client.yml", "client", applied, selected, true); got.Apply != "client" || got.Verification != "client" {
		t.Fatalf("single-playbook effectiveDeploymentTagScopes() = %+v, want client unchanged", got)
	}
}

package tools

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/spec"
)

// Verification is read-only. It resolves the hosts it will touch (`--list-hosts` only), runs the selected rows'
// own commands on the resolved hosts, and writes nothing to any target. The v1 KEYCLOAK_ISSUER staging used to
// break this: whenever the operator's environment set KEYCLOAK_ISSUER, Execute ran
// `ansible all -m copy -a dest=/etc/pilot-verify.env ...` against every inventory host before Host, Limit or
// LocalOnly were applied (and `pilot hotfix wazuh-manager-upgrade` runs the v1 wazuh-manager spec as its
// acceptance). These tests run the real Execute against a fake `ansible` that records every argv, and judge the
// calls with an oracle that allows only host listings and the selected rows' commands on the resolved hosts.

const verifyScopeIssuer = "https://idp.example.invalid/realms/x"

const verifyScopeFake = `#!/bin/sh
# The log is one call per line; the arguments are joined with the unit separator (octal 037).
printf '%s\037' "$@" >> "$VERIFY_SCOPE_LOG"
printf '\n' >> "$VERIFY_SCOPE_LOG"
pattern="$1"
limit=""
list=0
prev=""
for a in "$@"; do
  [ "$a" = "--list-hosts" ] && list=1
  [ "$prev" = "-l" ] && limit="$a"
  prev="$a"
done
if [ "$list" = 1 ]; then
  hosts="agent-1 log-1 mgr-1"
  case "$pattern" in
    mgr-1|wazuh-manager) hosts="mgr-1" ;;
    all) ;;
    *) hosts="" ;;
  esac
  case "$limit" in
    mgr-1|wazuh-manager) hosts="mgr-1" ;;
  esac
  set -- $hosts
  printf '  hosts (%s):\n' "$#"
  for h in $hosts; do printf '    %s\n' "$h"; done
  exit 0
fi
printf '{"plays":[{"tasks":[{"hosts":{"%s":{"changed":false,"failed":false,"rc":0,"stdout":"0","stderr":"","unreachable":false}}}]}]}\n' "$pattern"
`

// installVerifyScopeFake puts the fake ansible (and an ansible-inventory that prints {}) first on PATH, sets
// KEYCLOAK_ISSUER, and returns the log path. The log exists and is empty, so "no call" reads as an empty log.
func installVerifyScopeFake(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "calls.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ansible"), []byte(verifyScopeFake), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte("#!/bin/sh\necho '{}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VERIFY_SCOPE_LOG", logPath)
	t.Setenv("KEYCLOAK_ISSUER", verifyScopeIssuer)
	return logPath
}

func verifyScopeInventory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	body := "all:\n  children:\n    wazuh-manager:\n      hosts:\n        mgr-1:\n    wazuh-fim:\n      hosts:\n        agent-1:\n    log-server:\n      hosts:\n        log-1:\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readVerifyScopeCalls(t *testing.T, logPath string) [][]string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		calls = append(calls, strings.Split(strings.TrimSuffix(line, "\x1f"), "\x1f"))
	}
	return calls
}

// verifyCallsOutsideScope returns a description of every call that a read-only verification of the selected
// rows on allowedHosts may not make. Allowed: a host listing (`<pattern> -i <inventory> --list-hosts [-l X]`),
// and a probe `<host> -i <inventory> -m command|shell -a <command> ...` whose host is allowed and whose command
// is exactly one of rowCommands. Everything else is reported: a non-listing call on a pattern such as `all`, a
// probe on another host, any other module (copy, file, ...), and any argument naming pilot-verify.env that is
// not a row's own command.
func verifyCallsOutsideScope(calls [][]string, allowedHosts []string, rowCommands []string) []string {
	hostOK := map[string]bool{}
	for _, h := range allowedHosts {
		hostOK[h] = true
	}
	cmdOK := map[string]bool{}
	for _, c := range rowCommands {
		cmdOK[c] = true
	}
	var out []string
	for _, call := range calls {
		joined := strings.Join(call, " ")
		if len(call) == 0 {
			continue
		}
		if verifyHasArg(call, "--list-hosts") {
			if verifyHasArg(call, "-m") || verifyHasArg(call, "-a") {
				out = append(out, "host listing that also runs a module: "+joined)
			}
			continue
		}
		module, command := verifyArgAfter(call, "-m"), verifyArgAfter(call, "-a")
		switch {
		case !hostOK[call[0]]:
			out = append(out, "call on `"+call[0]+"`, which is not a resolved host: "+joined)
		case module != "command" && module != "shell":
			out = append(out, "module `"+module+"` is not a probe module: "+joined)
		case !cmdOK[command]:
			out = append(out, "command is not a selected row's command: "+joined)
		}
		for _, arg := range call {
			if strings.Contains(arg, "pilot-verify.env") && !cmdOK[arg] {
				out = append(out, "names pilot-verify.env outside a row command: "+joined)
				break
			}
		}
	}
	return out
}

func verifyHasArg(call []string, want string) bool {
	for _, arg := range call {
		if arg == want {
			return true
		}
	}
	return false
}

func verifyArgAfter(call []string, flag string) string {
	for i, arg := range call {
		if arg == flag && i+1 < len(call) {
			return call[i+1]
		}
	}
	return ""
}

func verifySpecRowCommands(t *testing.T, path string, ids map[string]bool) []string {
	t.Helper()
	parsed, err := spec.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, row := range parsed.Rows {
		if len(ids) == 0 || ids[row.ID] {
			commands = append(commands, row.Command)
		}
	}
	sort.Strings(commands)
	return commands
}

const verifyScopeV1Synthetic = "# Verification Spec — scope\n\n## 1. Targets\n\n| Hostname | Group |\n|----------|-------|\n| mgr-1 | wazuh-manager |\n\n## 2. Checklist\n\n" +
	"| ID | Category | Check | Expected | Command |\n|----|----------|-------|----------|---------|\n" +
	"| C1 | config | the issuer file is not required | 0 | sh -c '. /etc/pilot-verify.env 2>/dev/null; echo 0' |\n"

const verifyScopeV2Synthetic = `---
schemaVersion: 2
compatibility: {minPilotVersion: "0.9"}
intent: {summary: v2-scope, source: test, maintainer: sre}
targets: {roles: [wazuh-manager]}
inputs: []
traceability: {components: [test]}
defaults:
  become: false
  action: {mode: readOnly}
---
# Verification Spec — v2 scope

## Checks
` + "```yaml" + `
- id: C1
  category: output
  check: read only
  probe: "printf ready"
  expect: {stdout: {equals: ready}}
` + "```" + `
`

// TestVerifySpec_ExecuteTouchesOnlySelectedRowsOnResolvedHosts is the regression for the merge review's P2 (a
// read-only verification wrote /etc/pilot-verify.env on every inventory host whenever KEYCLOAK_ISSUER was set).
// It is the "should pass" side of the oracle: the real Execute, on every way the callers build the tool.
func TestVerifySpec_ExecuteTouchesOnlySelectedRowsOnResolvedHosts(t *testing.T) {
	wazuhSpec, err := filepath.Abs(filepath.Join("..", "..", "docs", "verification", "wazuh-manager.md"))
	if err != nil {
		t.Fatal(err)
	}
	wazuhRows := map[string]bool{"C1": true, "C2": true, "C3": true, "C12": true}
	writeSpec := func(name, body string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name     string
		spec     string
		rows     map[string]bool
		tool     func(inv string) *VerifySpecTool
		wantHost string // empty: no ansible call at all
		probes   int
	}{
		{name: "hotfix shape (Host and Limit)", spec: wazuhSpec, rows: wazuhRows, wantHost: "mgr-1", probes: 4,
			tool: func(inv string) *VerifySpecTool {
				return &VerifySpecTool{Inventory: inv, Host: "mgr-1", Limit: "mgr-1"}
			}},
		{name: "pilot verify --limit shape (Limit only)", spec: wazuhSpec, rows: wazuhRows, wantHost: "mgr-1", probes: 4,
			tool: func(inv string) *VerifySpecTool { return &VerifySpecTool{Inventory: inv, Limit: "mgr-1"} }},
		{name: "MCP repair shape (Host only)", spec: wazuhSpec, rows: wazuhRows, wantHost: "mgr-1", probes: 4,
			tool: func(inv string) *VerifySpecTool { return &VerifySpecTool{Inventory: inv, Host: "mgr-1"} }},
		{name: "LocalOnly with an inventory touches no target", spec: writeSpec("local.md", verifyScopeV1Synthetic), wantHost: "",
			tool: func(inv string) *VerifySpecTool { return &VerifySpecTool{Inventory: inv, LocalOnly: true} }},
		{name: "v1 row that sources pilot-verify.env still writes nothing", spec: writeSpec("env.md", verifyScopeV1Synthetic), wantHost: "mgr-1", probes: 1,
			tool: func(inv string) *VerifySpecTool { return &VerifySpecTool{Inventory: inv, Limit: "mgr-1"} }},
		{name: "v2 read-only spec", spec: writeSpec("v2.md", verifyScopeV2Synthetic), wantHost: "mgr-1", probes: 1,
			tool: func(inv string) *VerifySpecTool { return &VerifySpecTool{Inventory: inv, Limit: "mgr-1"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := installVerifyScopeFake(t)
			tool := tc.tool(verifyScopeInventory(t))
			if len(tc.rows) > 0 {
				tool.SelectedRowIDs = tc.rows
			}
			res, err := tool.Execute(context.Background(), mustJSON(t, map[string]any{"spec_path": tc.spec}))
			if err != nil || res.IsError {
				t.Fatalf("Execute err=%v result=%+v", err, res)
			}
			calls := readVerifyScopeCalls(t, logPath)
			if tc.wantHost == "" {
				if len(calls) != 0 {
					t.Fatalf("LocalOnly verification made %d ansible calls, want none: %q", len(calls), calls)
				}
				return
			}
			bad := verifyCallsOutsideScope(calls, []string{tc.wantHost}, verifySpecRowCommands(t, tc.spec, tc.rows))
			if len(bad) > 0 {
				t.Fatalf("verification went outside its scope:\n%s", strings.Join(bad, "\n"))
			}
			probes := 0
			for _, call := range calls {
				if verifyHasArg(call, "--list-hosts") {
					continue
				}
				probes++
				if call[0] != tc.wantHost {
					t.Errorf("probe on %q, want only %q: %q", call[0], tc.wantHost, call)
				}
			}
			if probes != tc.probes {
				t.Errorf("probe calls = %d, want %d (one per selected row): %q", probes, tc.probes, calls)
			}
		})
	}
}

// TestVerifyScopeOracleFlagsWritesAndForeignHosts is the "should trigger" side: the oracle must flag the literal
// call the removed stageVerifyEnv made, a probe on a host that is not resolved, and a non-probe module, and must
// not flag a host listing or a probe of a selected row on a resolved host.
func TestVerifyScopeOracleFlagsWritesAndForeignHosts(t *testing.T) {
	inv := "/tmp/inventory.yml"
	rowCmd := "sh -c 'echo 0'"
	prefix := []string{"all", "-i", inv, "-m", "copy", "-a", "dest=/etc/pilot-verify.env content=\"KEYCLOAK_ISSUER=" + verifyScopeIssuer + "\\n\" mode=0644"}
	flagged := map[string][]string{
		"the pre-fix staging write":    prefix,
		"a probe on a foreign host":    {"agent-1", "-i", inv, "-m", "command", "-a", rowCmd},
		"a non-probe module":           {"mgr-1", "-i", inv, "-m", "file", "-a", "path=/etc/x state=touch"},
		"a command that is not a row":  {"mgr-1", "-i", inv, "-m", "command", "-a", "touch /etc/x"},
		"a non-listing call on `all`":  {"all", "-i", inv, "-m", "command", "-a", rowCmd},
		"a listing that runs a module": {"all", "-i", inv, "--list-hosts", "-m", "copy", "-a", "dest=/etc/pilot-verify.env"},
	}
	for name, call := range flagged {
		if got := verifyCallsOutsideScope([][]string{call}, []string{"mgr-1"}, []string{rowCmd}); len(got) == 0 {
			t.Errorf("the oracle did not flag %s: %q", name, call)
		}
	}
	allowed := [][]string{
		{"all", "-i", inv, "--list-hosts"},
		{"all", "-i", inv, "--list-hosts", "-l", "mgr-1"},
		{"mgr-1", "-i", inv, "-m", "shell", "-a", rowCmd, "-b"},
	}
	if got := verifyCallsOutsideScope(allowed, []string{"mgr-1"}, []string{rowCmd}); len(got) != 0 {
		t.Errorf("the oracle flagged calls a read-only verification makes: %v", got)
	}
}

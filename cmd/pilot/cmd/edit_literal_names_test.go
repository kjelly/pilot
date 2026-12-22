package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Isolated regressions for the key and host-name positions of issue #633 (review of
// d3557493, finding F1): a name an action accepts is written as a YAML key with no
// quoting, so a name that is not a plain name could end its key and turn the rest of the
// text into the structure of the file, which no `!unsafe` tag on a value can undo. The
// payloads are the ones that review used: an extra var key of `adv_x: "{{ ... }}" #` made
// hosts.yml and the regenerated inventory.yml hold an untagged template and Ansible ran it.

func loadHostileNames(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootForTest(t), "internal", "ansibleliteral", "testdata", "hostile-names.json"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		t.Fatal(err)
	}
	return names
}

// keyPayloads are the hostile names that carry a template which creates marker when the
// controller evaluates it: the three shapes of the review.
func keyPayloads(marker string) []string {
	tmpl := "{{ lookup('pipe','touch " + marker + "') }}"
	return []string{
		`adv_x: "` + tmpl + `" #`,
		"evil:\n    ansible_user: \"" + tmpl + "\"\n  zz",
		"k: \"" + tmpl + "\"\n    z",
		"x\n    ansible_python_interpreter: \"" + tmpl + "\"",
	}
}

// nameRow is one action parameter that is a name: a scenario that puts h in it.
type nameRow struct {
	name   string
	steps  func(h string) []editAction
	covers []string
}

// nameRows is every key-position parameter of the edit actions (the classification of
// edit_literal_guard_test.go: sink.param pairs of class key-position): each has a row.
var nameRows = []nameRow{
	{"create_host host", func(h string) []editAction {
		return []editAction{{Action: "create_host", Host: h}, {Action: "save_hosts"}}
	}, []string{"hosts.host"}},
	{"add_extra_var key", func(h string) []editAction {
		return []editAction{{Action: "add_extra_var", Host: "web1", Key: h, Value: "v"}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"edit_extra_var key", func(h string) []editAction {
		return []editAction{{Action: "edit_extra_var", Host: "web1", Key: h, Value: "v"}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"delete_extra_var key", func(h string) []editAction {
		return []editAction{{Action: "delete_extra_var", Host: "web1", Key: h}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"add_annotation key", func(h string) []editAction {
		return []editAction{{Action: "add_annotation", Host: "web1", Key: h, Value: "v"}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"edit_annotation key", func(h string) []editAction {
		return []editAction{{Action: "edit_annotation", Host: "web1", Key: h, Value: "v"}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"delete_annotation key", func(h string) []editAction {
		return []editAction{{Action: "delete_annotation", Host: "web1", Key: h}, {Action: "save_hosts"}}
	}, []string{"hosts.key"}},
	{"set_host_field host", func(h string) []editAction {
		return []editAction{{Action: "set_host_field", Host: h, Field: "ansible_user", Value: "x"}, {Action: "save_hosts"}}
	}, []string{"hosts.host"}},
	{"enable_role host", func(h string) []editAction {
		return []editAction{{Action: "enable_role", Host: h, Role: "dns"}, {Action: "save_hosts"}}
	}, []string{"hosts.host"}},
	{"enable_role host_vars key", func(h string) []editAction {
		return []editAction{{Action: "enable_role", Host: "web1", Role: "prometheus", HostVars: map[string]string{h: "v"}}, {Action: "save_hosts"}}
	}, nil},
	{"copy_roles_from_host source_host", func(h string) []editAction {
		return []editAction{{Action: "copy_roles_from_host", Host: "app01", SourceHost: h}, {Action: "save_hosts"}}
	}, []string{"hosts.source_host"}},
	{"apply_role_preset preset", func(h string) []editAction {
		return []editAction{{Action: "apply_role_preset", Host: "app01", Preset: h}, {Action: "save_hosts"}}
	}, []string{"hosts.preset"}},
	{"set_group_var file", func(h string) []editAction {
		return []editAction{{Action: "set_group_var", File: h, Key: "lit_scalar", Value: "v"}, {Action: "save_group_vars", File: h}}
	}, []string{"groupvars.file"}},
	{"set_group_var key", func(h string) []editAction {
		return []editAction{{Action: "set_group_var", File: "dns.yml", Key: h, Value: "v"}, {Action: "save_group_vars", File: "dns.yml"}}
	}, []string{"groupvars.key"}},
	{"set_group_var_list key", func(h string) []editAction {
		return []editAction{{Action: "set_group_var_list", File: "dns.yml", Key: h, Values: []string{"a"}}, {Action: "save_group_vars", File: "dns.yml"}}
	}, []string{"groupvars.key"}},
}

func scenarioApplies(dir, id string, trust ansibleliteral.Trust, steps []editAction) (applied bool) {
	res, err := applyEditScenario(dir, id, editScenario{Version: 1, Steps: steps}, editAgentSessionOptions{LiteralTrust: trust})
	return err == nil && res != nil && !res.RolledBack
}

// TestRegression_ANameThatIsNotAPlainNameIsNeverWritten (F1): every hostile name, in every
// name position of every action, is refused and changes no byte of the workspace, under
// both trust policies (a key is structure, so the operator's session is not different).
func TestRegression_ANameThatIsNotAPlainNameIsNeverWritten(t *testing.T) {
	useRawTestDataDir(t)
	names := loadHostileNames(t)
	for _, row := range nameRows {
		for _, trust := range []ansibleliteral.Trust{ansibleliteral.Client, ansibleliteral.Operator} {
			dir := literalWorkspace(t)
			before := readAllWorkspaceFiles(t, dir)
			for i, name := range names {
				if scenarioApplies(dir, "names-"+strings.ReplaceAll(row.name, " ", "-"), trust, row.steps(name)) {
					t.Errorf("%s (%s): the hostile name #%d %q was applied", row.name, trust, i, name)
				}
			}
			after := readAllWorkspaceFiles(t, dir)
			if len(after) != len(before) {
				t.Errorf("%s (%s): the workspace gained or lost files: %v", row.name, trust, diffKeys(before, after))
			}
			for rel, was := range before {
				if after[rel] != was {
					t.Errorf("%s (%s): %s changed although every name was hostile:\n%s", row.name, trust, rel, after[rel])
				}
			}
		}
	}
}

func diffKeys(a, b map[string]string) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, "-"+k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "+"+k)
		}
	}
	return out
}

// A name that is a plain name is applied and lands in the file as a key, so the refusals
// above are about the text and not about the scaffolding of the rows.
func TestRegression_APlainNameIsStillWritten(t *testing.T) {
	useRawTestDataDir(t)
	for _, tc := range []struct {
		row   string
		steps []editAction
		file  string
		want  string
	}{
		{"create_host", []editAction{{Action: "create_host", Host: "web-3.example.com"}, {Action: "save_hosts"}}, "hosts.yml", "  web-3.example.com:\n"},
		{"add_extra_var", []editAction{{Action: "add_extra_var", Host: "web1", Key: "my_var", Value: "v"}, {Action: "save_hosts"}}, "hosts.yml", "    my_var: \"v\"\n"},
		{"add_annotation", []editAction{{Action: "add_annotation", Host: "web1", Key: "owner", Value: "team"}, {Action: "save_hosts"}}, "hosts.yml", "      owner: \"team\"\n"},
	} {
		for _, trust := range []ansibleliteral.Trust{ansibleliteral.Client, ansibleliteral.Operator} {
			dir := literalWorkspace(t)
			if !scenarioApplies(dir, "plain-"+tc.row, trust, tc.steps) {
				t.Fatalf("%s (%s): a plain name was refused", tc.row, trust)
			}
			if got := readAllWorkspaceFiles(t, dir)[tc.file]; !strings.Contains(got, tc.want) {
				t.Errorf("%s (%s): %s does not hold %q:\n%s", tc.row, trust, tc.file, tc.want, got)
			}
		}
	}
}

// TestRegression_AKeyPositionPayloadIsNotEvaluatedByAnsible (F1, the oracle): the review's
// payloads, through every name position, leave the workspace byte for byte as it was,
// and Ansible, run over the regenerated inventory and the manifests, creates no marker.
// Control: the file the old writer produced for the review's payload (the key written
// raw, the template untagged) is evaluated, so an absent marker means the key never
// reached the file.
func TestRegression_AKeyPositionPayloadIsNotEvaluatedByAnsible(t *testing.T) {
	requireSupportedAnsible(t)
	for _, row := range nameRows {
		t.Run(row.name, func(t *testing.T) {
			useRawTestDataDir(t)
			dir := literalWorkspace(t)
			marker := filepath.Join(t.TempDir(), "KEY-POSITION-MARKER")
			for _, payload := range keyPayloads(marker) {
				scenarioApplies(dir, "keypos", ansibleliteral.Client, row.steps(payload))
			}
			regenerateLiteralInventory(t, dir)
			if out, rc := evaluateWorkspace(t, dir); rc != 0 {
				t.Fatalf("ansible over the workspace failed (rc=%d):\n%s", rc, out)
			}
			if fileExists(marker) {
				t.Fatalf("%s: the deploy node's Ansible ran a payload a remote session put in a name", row.name)
			}
		})
	}
	t.Run("control: the file the old writer produced is evaluated", func(t *testing.T) {
		useRawTestDataDir(t)
		dir := literalWorkspace(t)
		regenerateLiteralInventory(t, dir)
		marker := filepath.Join(t.TempDir(), "CONTROL-MARKER")
		inv := filepath.Join(dir, "inventory.yml")
		data, err := os.ReadFile(inv)
		if err != nil {
			t.Fatal(err)
		}
		hostile := strings.Replace(string(data), "      ansible_python_interpreter:", "      adv_x: \"{{ lookup('pipe','touch "+marker+"') }}\"\n      ansible_python_interpreter:", 1)
		if hostile == string(data) {
			t.Fatal("the control found nothing to edit in the inventory")
		}
		if err := os.WriteFile(inv, []byte(hostile), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, rc := evaluateWorkspace(t, dir); rc != 0 || !fileExists(marker) {
			t.Fatalf("control: an untagged template in the inventory was not evaluated (rc=%d), so the absent markers above prove nothing", rc)
		}
	})
}

// TestRegression_ARemoteSessionCannotWriteANameThroughTheTools (F1): the review's payload
// through pilot_edit_plan and pilot_edit_apply of a real remote edit server.
func TestRegression_ARemoteSessionCannotWriteANameThroughTheTools(t *testing.T) {
	useRawTestDataDir(t)
	dir := literalWorkspace(t)
	opts := remoteServeOptions(mcpremote.ServeOptions{Mode: "edit", AllowWrite: true, Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: filepath.Join(dir, "inventory.yml")})
	server, err := newMCPServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	session := connectDiagnoseTestServer(t, server)
	before := readAllWorkspaceFiles(t, dir)
	marker := filepath.Join(t.TempDir(), "TOOLS-MARKER")
	for _, row := range nameRows {
		for _, payload := range keyPayloads(marker) {
			rev, err := computeWorkspaceRevision(dir)
			if err != nil {
				t.Fatal(err)
			}
			scenario := editScenario{Version: 1, Steps: row.steps(payload)}
			res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_edit_plan", Arguments: map[string]any{"base_revision": rev, "scenario": scenario}})
			if err != nil {
				continue // refused at the protocol level
			}
			var plan map[string]any
			data, _ := json.Marshal(res.StructuredContent)
			_ = json.Unmarshal(data, &plan)
			if res.IsError || plan["plan_id"] == nil {
				continue // the plan was refused
			}
			res, err = session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_edit_apply", Arguments: map[string]any{"plan_id": plan["plan_id"], "expected_revision": rev}})
			if err == nil && !res.IsError {
				t.Errorf("%s: a remote session applied a hostile name", row.name)
			}
		}
	}
	after := readAllWorkspaceFiles(t, dir)
	for rel, was := range before {
		if after[rel] != was {
			t.Errorf("%s changed although every name was hostile:\n%s", rel, after[rel])
		}
	}
	if fileExists(marker) {
		t.Error("a marker exists")
	}
}

// TestRegression_EveryActionThatCreatesANameValidatesIt (F1, the action layer): the
// registry's own validation, before any step runs, refuses a hostile name in each position
// where an action creates the name (the writer refuses it too, see
// TestRenderAndGenerateRefuseANameThatIsNotAPlainKey; each layer holds alone).
func TestRegression_EveryActionThatCreatesANameValidatesIt(t *testing.T) {
	creating := map[string]bool{
		"create_host host": true, "add_extra_var key": true, "edit_extra_var key": true, "delete_extra_var key": true,
		"add_annotation key": true, "edit_annotation key": true, "delete_annotation key": true,
		"enable_role host_vars key": true, "set_group_var file": true, "set_group_var key": false,
	}
	for _, row := range nameRows {
		want, listed := creating[row.name]
		if !listed || !want {
			continue
		}
		for _, name := range loadHostileNames(t) {
			if strings.TrimSpace(name) == "" {
				continue // "requires <param>" is a refusal of its own
			}
			for _, step := range row.steps(name) {
				if step.Action == "save_hosts" || step.Action == "save_group_vars" {
					continue
				}
				if err := validateEditAction(step); err == nil {
					t.Errorf("%s: validateEditAction accepted the hostile name %q", row.name, name)
				}
			}
		}
	}
}

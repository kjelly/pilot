package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// rescueDiagnosticTasks returns, from the real wazuh-fim-apply.yml, the rescue's read-only systemd verdict task and the
// final ROLLBACK failure task that quotes it (Issue #475), and the order in which the rescue's tasks appear.
func rescueDiagnosticTasks(t *testing.T) (read, fail map[string]any, readTags []string, order []string) {
	t.Helper()
	plays, _ := loadYAML(t, "../../playbooks/apply/wazuh-fim-apply.yml").([]any)
	for _, p := range plays {
		play, _ := p.(map[string]any)
		walkTaskTree(play["tasks"], nil, func(task map[string]any, tags []string) {
			name, _ := task["name"].(string)
			if !strings.HasPrefix(name, "ROLLBACK") {
				return
			}
			order = append(order, name)
			switch {
			case strings.Contains(name, "read systemd's verdict"):
				read, readTags = task, tags
			case name == "ROLLBACK — surface the original failure":
				fail = task
			}
		})
	}
	if read == nil || fail == nil {
		t.Fatalf("wazuh-fim-apply.yml lost the rescue's verdict task or its final failure task (read=%v fail=%v)", read != nil, fail != nil)
	}
	return read, fail, readTags, order
}

// rescueReadOutput is what the rescue's own read prints for a committed native capture: the rescue asks only for
// `-p Result -p TimeoutStartUSec`, and its failure message of the target run quoted them as "TimeoutStartUSec=5min,
// Result=exit-code", so the lines are those two properties of the capture (which also holds ActiveState and
// UnitFileState) in that order.
func rescueReadOutput(t *testing.T, capture string) []string {
	t.Helper()
	var lines []string
	for _, property := range []string{"TimeoutStartUSec", "Result"} {
		lines = append(lines, strings.TrimSuffix(nativeShowProperty(t, capture, property), "\n"))
	}
	return lines
}

// TestRegression_WazuhFimRescueReportsWhySystemdEndedTheStart runs the production ROLLBACK failure message through real
// Ansible with the real `systemctl show -p Result -p TimeoutStartUSec` output of a start that failed under the budget
// (committed native captures: exit-code after about 1 s, timeout at exactly 300 s, Ubuntu 24.04 and AlmaLinux 9), and
// requires the sentence that the target run printed ("TimeoutStartUSec=5min, Result=timeout."). The shape of a unit that
// is not loaded at all (systemd's own defaults, `1min 30s` and `Result=success`) is quoted as it is, so the operator
// can tell it from 45 s (upstream) and 5min (pilot's drop-in); it is a synthetic case, not a capture (the native
// not-found captures hold LoadState and ActiveState only). The cases without a usable verdict (a failed read, an empty
// read, no read at all) must leave the sentence out and still produce the original failure message, never a template
// error: the verdict is a diagnostic and must not hide the failure.
func TestRegression_WazuhFimRescueReportsWhySystemdEndedTheStart(t *testing.T) {
	requireAnsible(t)
	read, fail, readTags, order := rescueDiagnosticTasks(t)

	// The read is what the message quotes: exactly these properties, read-only, always run, never failing the rescue.
	argv, _ := read["ansible.builtin.command"].(map[string]any)["argv"].([]any)
	var words []string
	for _, w := range argv {
		words = append(words, w.(string))
	}
	if got, want := strings.Join(words, " "), "systemctl show wazuh-agent -p Result -p TimeoutStartUSec"; got != want {
		t.Fatalf("the rescue reads %q, want %q", got, want)
	}
	if read["failed_when"] != false || read["changed_when"] != false || read["check_mode"] != false || !contains(readTags, "always") {
		t.Fatalf("the verdict read must be changed_when false, failed_when false, check_mode false and tagged always: %v tags %v", read, readTags)
	}
	// It must run BEFORE the rollback tasks start the agent again and overwrite systemd's verdict.
	if len(order) < 3 || !strings.Contains(order[0], "read systemd's verdict") {
		t.Fatalf("the verdict read must be the first task of the rescue, before any rollback task restarts the agent; ROLLBACK tasks in order: %v", order)
	}

	msg, _ := fail["ansible.builtin.fail"].(map[string]any)["msg"].(string)
	if !strings.Contains(msg, "wazuh_agent_unit_verdict") {
		t.Fatalf("the final ROLLBACK message no longer quotes the verdict: %q", msg)
	}

	const prefix = "wazuh-fim apply FAILED"
	const sentence = "systemd reported for wazuh-agent before the rollback: "
	verdict := func(rc int, lines []string) map[string]any {
		return map[string]any{"rc": rc, "stdout": strings.Join(lines, "\n"), "stdout_lines": lines}
	}
	cases := []struct {
		name    string
		verdict map[string]any // nil: the verdict task registered nothing
		want    string         // the quoted tail, empty when the sentence must be absent
	}{
		{"Ubuntu 24.04, exit-code under the budget (native)", verdict(0, rescueReadOutput(t, "systemctl-show-wazuh-agent-failed-start.exit-code.ubuntu2404.txt")), "TimeoutStartUSec=5min, Result=exit-code."},
		{"AlmaLinux 9, exit-code under the budget (native)", verdict(0, rescueReadOutput(t, "systemctl-show-wazuh-agent-failed-start.exit-code.almalinux9.txt")), "TimeoutStartUSec=5min, Result=exit-code."},
		{"Ubuntu 24.04, timeout at the budget (native)", verdict(0, rescueReadOutput(t, "systemctl-show-wazuh-agent-failed-start.timeout.ubuntu2404.txt")), "TimeoutStartUSec=5min, Result=timeout."},
		{"AlmaLinux 9, timeout at the budget (native)", verdict(0, rescueReadOutput(t, "systemctl-show-wazuh-agent-failed-start.timeout.almalinux9.txt")), "TimeoutStartUSec=5min, Result=timeout."},
		{"the unit is not loaded: systemd's own defaults (synthetic, not natively captured for these properties)", verdict(0, []string{"TimeoutStartUSec=1min 30s", "Result=success"}), "TimeoutStartUSec=1min 30s, Result=success."},
		{"the read failed", verdict(1, rescueReadOutput(t, "systemctl-show-wazuh-agent-failed-start.timeout.ubuntu2404.txt")), ""},
		{"the read printed nothing", verdict(0, nil), ""},
		{"the read never ran", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			play := []any{map[string]any{
				"hosts": "localhost", "connection": "local", "gather_facts": false,
				"tasks": []any{map[string]any{"ansible.builtin.copy": map[string]any{"dest": filepath.Join(dir, "message"), "content": msg}}},
			}}
			if c.verdict != nil {
				play[0].(map[string]any)["vars"] = map[string]any{"wazuh_agent_unit_verdict": c.verdict}
			}
			raw, err := yaml.Marshal(play)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "play.yml")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("ansible-playbook", "-i", "localhost,", path)
			cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the production message did not render: %v\n%s", err, out)
			}
			got, err := os.ReadFile(filepath.Join(dir, "message"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(got)
			if !strings.HasPrefix(text, prefix) {
				t.Fatalf("the original failure message is missing: %q", text)
			}
			if c.want == "" {
				if strings.Contains(text, sentence) {
					t.Fatalf("no usable verdict, yet the message reports one: %q", text)
				}
				return
			}
			if !strings.HasSuffix(strings.TrimSpace(text), sentence+c.want) {
				t.Fatalf("the message must end with %q, got %q", sentence+c.want, text)
			}
		})
	}
}

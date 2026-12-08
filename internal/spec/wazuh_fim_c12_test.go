package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// c12Row returns the Command of spec row C12 of docs/verification/wazuh-fim.md (Issue #475).
func c12Row(t *testing.T) string {
	t.Helper()
	s, err := Parse("../../docs/verification/wazuh-fim.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range s.Rows {
		if row.ID == "C12" {
			if strings.TrimSpace(row.Expected) != "0" {
				t.Fatalf("C12 expected must be the rc-based `0`, got %q", row.Expected)
			}
			return row.Command
		}
	}
	t.Fatal("missing C12 in docs/verification/wazuh-fim.md")
	return ""
}

// nativeShowProperty is what `systemctl show <unit> -p <property>` prints from a committed native capture: the
// capture holds several properties (the command asked for several), and `-p X` prints only X.
func nativeShowProperty(t *testing.T, capture, property string) string {
	t.Helper()
	var out strings.Builder
	for _, line := range strings.Split(readCapture(t, capture), "\n") {
		if strings.HasPrefix(line, property+"=") {
			out.WriteString(line + "\n")
		}
	}
	if out.Len() == 0 {
		t.Fatalf("capture %s has no %s line", capture, property)
	}
	return out.String()
}

// c12Verdict runs the C12 row's own shell with a fake `systemctl` on PATH and returns what the row printed. The fake
// refuses any argv other than `show wazuh-agent -p TimeoutStartUSec`, so a row that stops asking systemd for exactly
// the property it judges fails the "passes" case too, not only the "fails" ones. A nil fake leaves systemctl off PATH.
func c12Verdict(t *testing.T, command string, fake *c12Systemctl) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"grep", "cat"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"PATH=" + dir}
	if fake != nil {
		script := "#!/bin/sh\n" +
			"[ \"$1\" = show ] && [ \"$2\" = wazuh-agent ] && [ \"$3\" = -p ] && [ \"$4\" = TimeoutStartUSec ] && [ \"$#\" = 4 ] || { echo \"unexpected systemctl argv: $*\" >&2; exit 64; }\n" +
			"cat \"$PILOT_SHOW_OUT\"\n" +
			"printf '%s' \"$PILOT_SHOW_ERR\" >&2\n" +
			"exit \"$PILOT_SHOW_RC\"\n"
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "show.out")
		if err := os.WriteFile(out, []byte(fake.stdout), 0o644); err != nil {
			t.Fatal(err)
		}
		env = append(env, "PILOT_SHOW_OUT="+out, "PILOT_SHOW_ERR="+fake.stderr, "PILOT_SHOW_RC="+fake.rc)
	}
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the C12 row itself must exit 0 and print its verdict (a non-zero exit is an ansible task failure, trap 1 of verification-spec-template.md): %v\nstderr: %s", err, stderr.String())
	}
	return stdout.String()
}

type c12Systemctl struct {
	stdout, stderr, rc string
}

// TestRegression_WazuhFimC12EffectiveStartBudget runs C12's own shell against what systemd prints for
// TimeoutStartUSec. Every state that is not an unedited capture is MODELED and says so. Only the 45 s texts of an
// unmodified host are native; `5min` is the rendering of the budget and has NOT been captured natively (the row's own
// §2 note and the evidence say so). The "fails" cases are the ones that matter: they are the shapes in which the
// budget is NOT in effect (no drop-in, drop-in not yet loaded, an operator override back to 45 s, another value), and a
// row that passed any of them would report a host that still times out at 45 s as fixed.
func TestRegression_WazuhFimC12EffectiveStartBudget(t *testing.T) {
	command := c12Row(t)

	// The row is positive-logic, anchored to the whole line, and prints a lone integer (#332/#385, trap 1-3 of
	// verification-spec-template.md): no reverse-logic grep, no `^` anchor, no `~active`.
	for _, token := range []string{"systemctl show wazuh-agent -p TimeoutStartUSec", "grep -qx 'TimeoutStartUSec=5min'", "echo $?"} {
		if !strings.Contains(command, token) {
			t.Errorf("C12 lacks %q: %q", token, command)
		}
	}
	for _, token := range []string{"grep -v", "! ", "^", "~active", "--value", "-q 'TimeoutStartUSec=5min'"} {
		if strings.Contains(command, token) {
			t.Errorf("C12 must stay a whole-line positive-logic match of the effective value; it contains %q: %q", token, command)
		}
	}

	cases := []struct {
		name    string
		systemd *c12Systemctl // nil: no systemctl on PATH
		want    string
		modeled string // empty: an unedited native capture; otherwise how the text was MODELED
	}{
		{"the pilot drop-in is loaded", &c12Systemctl{stdout: "TimeoutStartUSec=5min\n", rc: "0"}, "0",
			"NOT captured natively: the rendering of 300 s that the spec expects (only `45s` has been captured)"},

		{"Ubuntu 24.04, no drop-in (native)", &c12Systemctl{stdout: nativeShowProperty(t, "systemctl-show-wazuh-agent-timeouts.ubuntu2404.txt", "TimeoutStartUSec"), rc: "0"}, "1", ""},
		{"AlmaLinux 9, no drop-in (native)", &c12Systemctl{stdout: nativeShowProperty(t, "systemctl-show-wazuh-agent-timeouts.almalinux9.txt", "TimeoutStartUSec"), rc: "0"}, "1", ""},
		{"drop-in written but not loaded, or an operator override back to 45 s", &c12Systemctl{stdout: "TimeoutStartUSec=45s\n", rc: "0"}, "1",
			"the same text systemd prints for the native default: what systemd has loaded is what it prints, however the 45 s got there"},

		{"another budget is not the budget", &c12Systemctl{stdout: "TimeoutStartUSec=15min\n", rc: "0"}, "1", "a different value that merely resembles the expected text"},
		{"a budget of five minutes and something", &c12Systemctl{stdout: "TimeoutStartUSec=5min 30s\n", rc: "0"}, "1", "a different value that starts with the expected text"},
		{"no start timeout", &c12Systemctl{stdout: "TimeoutStartUSec=infinity\n", rc: "0"}, "1", "a different value"},
		{"another default", &c12Systemctl{stdout: "TimeoutStartUSec=1min 30s\n", rc: "0"}, "1", "a different value"},
		{"systemctl prints nothing and fails", &c12Systemctl{rc: "1", stderr: "Failed to connect to bus\n"}, "1", "no output"},
		{"the right text only on stderr", &c12Systemctl{stdout: "", stderr: "TimeoutStartUSec=5min\n", rc: "0"}, "1", "stderr is not the effective value"},
		{"no systemctl on the host", nil, "1", "no tool"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c12Verdict(t, command, c.systemd)
			if got != c.want+"\n" {
				t.Fatalf("C12 printed %q, want %q (%s)", got, c.want+"\n", c.modeled)
			}
		})
	}
}

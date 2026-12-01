package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #360: restic-backup-apply.yml wrote the S3 credentials, the repository
// password and the other settings into /etc/pilot/restic-env between single
// quotes, and root then sources that file with a shell (the backup script and
// several playbook tasks do `. /etc/pilot/restic-env`). A value holding a
// single quote broke the file, and a crafted one ran a command as root;
// no_log and 0600 do not help, because the value is parsed by the shell before
// any program sees it.
//
// Run the production Step 4 task through a real ansible-playbook with hostile
// values, then source the file the way the backup script does and require the
// variables to come back byte for byte and nothing embedded in them to run.

func TestRegression_ResticEnvFileSurvivesHostileValues(t *testing.T) {
	t.Parallel()
	shells := availableShells(t, "sh", "bash", "dash")

	sentinel := func(dir string) string { return filepath.Join(dir, "PWNED") }
	values := map[string]func(dir string) string{
		"single quote":         func(string) string { return "a'b" },
		"double quote":         func(string) string { return `a"b` },
		"backslash":            func(string) string { return `a\b` },
		"backslash then quote": func(string) string { return `a\'b` },
		"dollar variable":      func(string) string { return "$HOME" },
		"dollar brace":         func(string) string { return "${HOME}x" },
		"printf directives":    func(string) string { return "%s%d%n" },
		"glob":                 func(string) string { return "*" },
		"tilde":                func(string) string { return "~" },
		"hash":                 func(string) string { return "a#b" },
		"semicolon":            func(string) string { return "a;b&c|d" },
		"spaces":               func(string) string { return "a b" },
		"leading and trailing": func(string) string { return "  lead and trail  " },
		"tab":                  func(string) string { return "a\tb" },
		"newline":              func(string) string { return "line1\nline2" },
		"unicode":              func(string) string { return "ünïcödé-密碼" },
		"command substitution": func(dir string) string { return "$(touch " + sentinel(dir) + ")" },
		"backticks":            func(dir string) string { return "`touch " + sentinel(dir) + "`" },
		"quote break out":      func(dir string) string { return "';touch " + sentinel(dir) + ";'" },
		"double quote break":   func(dir string) string { return `";touch ` + sentinel(dir) + `;"` },
	}
	for name, mk := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			value := mk(h.root)
			run := h.run(resticRunOpts{
				Playbook: "restic-backup-apply.yml",
				Groups:   map[string][]string{"restic-backup": {"localhost"}},
				OnlyTasks: []string{
					"Resolve the declared timer intent",
					"Step 4: Render restic env file",
				},
				Extra: map[string]any{
					"restic_aws_access_key_id":     value,
					"restic_aws_secret_access_key": value,
					"restic_password":              value,
					"restic_repository":            value,
					"restic_backup_paths":          []string{value},
					"restic_backup_pre_hook":       value,
					"restic_lock_retry":            value,
				},
			})
			if run.Failed() {
				t.Fatalf("rendering the env file failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			names := []string{
				"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "RESTIC_PASSWORD", "RESTIC_REPOSITORY",
				"RESTIC_BACKUP_PATHS", "RESTIC_BACKUP_PRE_HOOK", "RESTIC_LOCK_RETRY",
			}
			for _, shell := range shells {
				got := h.sourceEnvWith(shell, "etc/pilot/restic-env", names...)
				for _, n := range names {
					if got[n] != value {
						t.Errorf("%s: %s read back as %q, want %q", shell, n, got[n], value)
					}
				}
			}
			if _, err := os.Stat(sentinel(h.root)); err == nil {
				t.Fatal("sourcing the env file ran a command embedded in a value")
			}
		})
	}
}

// The oracle above must be able to fail. The previous rendering wrapped every
// value in single quotes; sourcing that for a value with a quote must break,
// and for an injection value must run the command.
func TestRegression_ResticEnvOracleDetectsTheOldSingleQuoteRendering(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.write("etc/pilot/restic-env", "export RESTIC_PASSWORD='a'b'\n", 0o600)
	if err := exec.Command("env", "-i", "PATH=/usr/bin:/bin", "sh", "-c", ". "+h.p("etc/pilot/restic-env")).Run(); err == nil {
		t.Fatal("the old single-quote rendering of a value with a quote must fail to source")
	}

	marker := h.p("PWNED")
	h.write("etc/pilot/restic-env", "export RESTIC_PASSWORD='';touch "+marker+";''\n", 0o600)
	// The trailing '' of the old rendering is an empty command and exits 127;
	// what matters is that the injected command ran before it.
	_ = exec.Command("env", "-i", "PATH=/usr/bin:/bin", "sh", "-c", ". "+h.p("etc/pilot/restic-env")).Run()
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the old rendering must let a crafted value run a command (that is the bug)")
	}
}

func availableShells(t *testing.T, names ...string) []string {
	t.Helper()
	var out []string
	for _, n := range names {
		if _, err := exec.LookPath(n); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell available")
	}
	return out
}

// sourceEnvWith is sourceEnv for a chosen shell.
func (h *resticHarness) sourceEnvWith(shell, rel string, names ...string) map[string]string {
	h.t.Helper()
	var script strings.Builder
	script.WriteString(". " + h.p(rel) + "\n")
	for _, n := range names {
		script.WriteString(`printf '%s\0' "$` + n + `"` + "\n")
	}
	out, err := exec.Command("env", "-i", "PATH=/usr/bin:/bin", shell, "-c", script.String()).Output()
	if err != nil {
		h.t.Fatalf("%s: sourcing %s failed: %v\n%s", shell, rel, err, out)
	}
	parts := strings.Split(string(out), "\x00")
	got := map[string]string{}
	for i, n := range names {
		if i < len(parts) {
			got[n] = parts[i]
		}
	}
	return got
}

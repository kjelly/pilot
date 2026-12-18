package spec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
)

// A rsyslogd that carries the CVE-2026-92709 hardening (upstream f3aa2ca,
// "omfile: Harden dynafile default containment", released in 8.2608.0 and
// backported by Ubuntu as 8.2512.0-1ubuntu4.5 and 8.2312.0-3ubuntu9.7)
// DROPS a record whose expanded dynaFile path leaves the template's fixed
// prefix, so the pre-#363 receiver can no longer be seen to escape on it.
// The same change adds the action parameter below, which opts an action out;
// an rsyslogd without the change rejects the parameter when it reads the
// config. `rsyslogd -v` prints the same version string on both kinds of build
// (8.2512.0 and 8.2312.0 above), so the only reliable way to tell them apart
// is to ask the daemon: rsyslogDynafileContainment does, and the log-server
// receiver harness (log_server_hostname_path_regression_test.go) uses the
// answer to reproduce #363 on either kind.

// dynafileContainmentOptOut is the omfile action parameter that turns the
// containment off. It exists only on a daemon that has the containment.
const dynafileContainmentOptOut = "dynafile.dangerousPermitPathEscape"

// rsyslogDynafileContainmentProbeConf is the smallest config that names the
// opt-out on an omfile dynaFile action, the shape of the receiver's actions.
// The probe must carry the parameter: a config without it is accepted by
// every build and would report containment everywhere.
func rsyslogDynafileContainmentProbeConf(dir string) string {
	return `template(name="ContainmentProbe" type="string" string="` + dir + `/probe/%HOSTNAME%/x.log")` + "\n" +
		`action(type="omfile" dynaFile="ContainmentProbe" ` + dynafileContainmentOptOut + `="on")` + "\n"
}

// dynafileContainmentVerdict decides from the result of `rsyslogd -N1` on the
// probe config. runErr is what exec returned and out the combined output:
//
//   - exit status 0: the daemon knows the parameter, so it has the containment;
//   - a non-zero exit whose output says the parameter is not known: it does not;
//   - anything else (the daemon could not be run, or the config was refused for
//     another reason) cannot be told apart from either, so it is an error: a
//     guess here would make the oracle control look at the wrong behaviour.
//
// The decision is separate from the exec so the three branches are locked on
// real daemon output (TestRsyslogDynafileContainmentVerdict).
func dynafileContainmentVerdict(runErr error, out string) (contained bool, err error) {
	if runErr == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if !errors.As(runErr, &exit) {
		return false, fmt.Errorf("cannot run the daemon: %w", runErr)
	}
	notKnown := strings.ToLower("parameter '" + dynafileContainmentOptOut + "' not known")
	if strings.Contains(strings.ToLower(out), notKnown) {
		return false, nil
	}
	return false, fmt.Errorf("rsyslogd -N1 failed (%v) for a reason other than %s being unknown:\n%s", runErr, dynafileContainmentOptOut, out)
}

// rsyslogDynafileContainment reports whether daemon contains dynaFile paths
// by default, by asking it to read the probe config from dir.
func rsyslogDynafileContainment(daemon, dir string) (bool, error) {
	conf := filepath.Join(dir, "containment-probe.conf")
	if err := os.WriteFile(conf, []byte(rsyslogDynafileContainmentProbeConf(dir)), 0o600); err != nil {
		return false, err
	}
	out, err := exec.Command(daemon, "-N1", "-f", conf).CombinedOutput()
	return dynafileContainmentVerdict(err, string(out))
}

// Real `rsyslogd -N1` output (AGENTS.md 5.6), captured from the Ubuntu packages
// rsyslog 8.2512.0-1ubuntu4.5 (hardened), 8.2512.0-1ubuntu4 (before the fix) and
// 8.2312.0-3ubuntu9.7 (hardened), for the probe config and for a config with an
// unrelated unknown parameter. Only the master config path is replaced by the
// fixed name probe.conf.
const (
	containedDaemonOutput = `rsyslogd: version 8.2512.0, config validation run (level 1), master config probe.conf
rsyslogd: End of config validation run. Bye.
`
	containedNobleDaemonOutput = `rsyslogd: version 8.2312.0, config validation run (level 1), master config probe.conf
rsyslogd: End of config validation run. Bye.
`
	uncontainedDaemonOutput = `rsyslogd: version 8.2512.0, config validation run (level 1), master config probe.conf
rsyslogd: error during parsing file probe.conf, on or before line 1: parameter 'dynafile.dangerousPermitPathEscape' not known -- typo in config file? [v8.2512.0 try https://www.rsyslog.com/e/2207 ]
`
	otherUnknownParameterOutput = `rsyslogd: version 8.2512.0, config validation run (level 1), master config probe.conf
rsyslogd: error during parsing file probe.conf, on or before line 1: parameter 'bogusparam' not known -- typo in config file? [v8.2512.0 try https://www.rsyslog.com/e/2207 ]
`
)

// exitStatus runs a shell that exits with rc, and returns the *exec.ExitError
// (or nil for 0) the way exec reports a daemon's exit.
func exitStatus(t *testing.T, rc int) error {
	t.Helper()
	err := exec.Command("sh", "-c", fmt.Sprintf("exit %d", rc)).Run()
	if rc == 0 {
		if err != nil {
			t.Fatal(err)
		}
		return nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("exit %d did not give an ExitError: %v", rc, err)
	}
	return err
}

// TestRsyslogDynafileContainmentVerdict locks the three branches of the
// probe's decision on the real daemon output above (AGENTS.md 5.12: a matcher
// needs the case that passes and the cases that fire). The two verdicts the
// oracle control relies on must come out right, and every output the probe
// cannot interpret must be an error, never a guess.
func TestRsyslogDynafileContainmentVerdict(t *testing.T) {
	exit1, exit2 := exitStatus(t, 1), exitStatus(t, 2)
	notRunnable := exec.Command(filepath.Join(t.TempDir(), "no-such-rsyslogd")).Run()
	if notRunnable == nil {
		t.Fatal("a missing program ran")
	}
	for _, tc := range []struct {
		name       string
		runErr     error
		out        string
		contained  bool
		wantErr    bool
		errMention string
	}{
		{name: "hardened 8.2512 accepts the parameter", out: containedDaemonOutput, contained: true},
		{name: "hardened 8.2312 accepts the parameter", out: containedNobleDaemonOutput, contained: true},
		{name: "unhardened 8.2512 does not know the parameter", runErr: exit1, out: uncontainedDaemonOutput, contained: false},
		{name: "the parameter name is matched without regard to case", runErr: exit1, out: strings.ToUpper(uncontainedDaemonOutput), contained: false},
		{name: "another unknown parameter is not the opt-out being unknown", runErr: exit1, out: otherUnknownParameterOutput, wantErr: true, errMention: "bogusparam"},
		{name: "another dynafile parameter being unknown is not the opt-out being unknown", runErr: exit1,
			out:     strings.Replace(uncontainedDaemonOutput, "dynafile.dangerousPermitPathEscape", "dynafile.somethingElse", 1),
			wantErr: true, errMention: "somethingElse"},
		{name: "the opt-out being refused for its value is not it being unknown", runErr: exit1,
			out:     strings.Replace(uncontainedDaemonOutput, "' not known", "' has an invalid value", 1),
			wantErr: true, errMention: "invalid value"},
		{name: "a failing daemon with no output", runErr: exit1, wantErr: true},
		{name: "a failing daemon with another exit status", runErr: exit2, out: otherUnknownParameterOutput, wantErr: true},
		{name: "a daemon that cannot be run", runErr: notRunnable, out: "", wantErr: true, errMention: "cannot run the daemon"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dynafileContainmentVerdict(tc.runErr, tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("verdict (%v, nil); want an error, never a guess", got)
				}
				if got {
					t.Errorf("an error came with contained=true")
				}
				if tc.errMention != "" && !strings.Contains(err.Error(), tc.errMention) {
					t.Errorf("the error does not say why (%q): %v", tc.errMention, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.contained {
				t.Errorf("contained = %v, want %v", got, tc.contained)
			}
		})
	}
}

// TestRsyslogDynafileContainmentRunsTheProbeConfig runs rsyslogDynafileContainment
// itself against stand-in daemons that behave like the real builds: the
// unhardened one rejects the config only because the config names the opt-out,
// as the captures above show; the hardened one accepts it. A probe config that
// stopped naming the opt-out would make the unhardened stand-in accept it and
// report containment everywhere, so the arguments and the config are part of
// the oracle. The stand-ins are written with execfile.WriteFile because they
// are executed at once (AGENTS.md 8, v1.103).
func TestRsyslogDynafileContainmentRunsTheProbeConfig(t *testing.T) {
	dir := t.TempDir()
	standIn := func(name, onOptOut string, rcOnOptOut int, rcWithout int) string {
		t.Helper()
		bin := filepath.Join(dir, name)
		if err := os.WriteFile(bin+".out", []byte(onOptOut), 0o600); err != nil {
			t.Fatal(err)
		}
		// The captured outputs are fed through cat, so no quoting of them is needed.
		script := fmt.Sprintf(`#!/bin/sh
[ "$1" = "-N1" ] && [ "$2" = "-f" ] && [ $# -eq 3 ] || { echo "unexpected arguments: $*"; exit 99; }
if grep -q 'dynafile.dangerousPermitPathEscape="on"' "$3"; then
	cat %[1]q
	exit %[2]d
fi
echo "rsyslogd: End of config validation run. Bye."
exit %[3]d
`, bin+".out", rcOnOptOut, rcWithout)
		if err := execfile.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return bin
	}
	hardened := standIn("hardened", containedDaemonOutput, 0, 0)
	unhardened := standIn("unhardened", uncontainedDaemonOutput, 1, 0)

	if got, err := rsyslogDynafileContainment(hardened, t.TempDir()); err != nil || !got {
		t.Errorf("hardened stand-in: (%v, %v), want (true, nil)", got, err)
	}
	if got, err := rsyslogDynafileContainment(unhardened, t.TempDir()); err != nil || got {
		t.Errorf("unhardened stand-in: (%v, %v), want (false, nil): the probe config did not reach the daemon naming the opt-out", got, err)
	}

	// The probe config is what makes the two differ: without the parameter even the
	// unhardened stand-in accepts it, which is why the probe may not drop it.
	conf := rsyslogDynafileContainmentProbeConf("/probe")
	if !strings.Contains(conf, dynafileContainmentOptOut+`="on"`) || strings.Count(conf, `type="omfile"`) != 1 || !strings.Contains(conf, `dynaFile="ContainmentProbe"`) {
		t.Errorf("the probe config must be one omfile dynaFile action that names the opt-out:\n%s", conf)
	}

	// A daemon that is not there, and one that fails for another reason, are errors.
	if got, err := rsyslogDynafileContainment(filepath.Join(dir, "missing"), t.TempDir()); err == nil || got {
		t.Errorf("missing daemon: (%v, %v), want an error", got, err)
	}
	other := standIn("other", otherUnknownParameterOutput, 1, 1)
	if got, err := rsyslogDynafileContainment(other, t.TempDir()); err == nil || got {
		t.Errorf("a daemon failing for another reason: (%v, %v), want an error", got, err)
	}
}

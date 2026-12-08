package hotfix

import (
	"os"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: the marker lines are printed by ansible.builtin.debug, so ansible-core 2.22 masks a
// vault-decrypted value in them: a host name or a version that holds one reads as
// `h<placeholder>` or `4.1<placeholder>.<placeholder>`. The fixtures are real ansible-core 2.22.1
// captures (a vault value of one digit; the playbook prints the same markers as the hotfix
// playbook for hosts h1 and h2). Nothing that is not a placeholder is a secret in them.

func readFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseObservationRefusesAMaskedRun(t *testing.T) {
	masked := readFixture(t, "ansible-2.22-masked-markers.txt")
	obs, err := ParseObservation(masked)
	if err == nil {
		t.Fatalf("a run whose markers Ansible masked was read as an observation: manager %q %q, hosts %v", obs.ManagerHost, obs.ManagerVersion, obs.SkewedHosts())
	}
	if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "PILOT_HOTFIX") {
		t.Fatalf("the refusal does not name the masking and the markers: %v", err)
	}
	if strings.Contains(err.Error(), "4.1") {
		t.Fatalf("the refusal echoes part of a masked value: %v", err)
	}
}

// The twin: the same run with the placeholder not there (the 2.19 capture of the same two plays)
// is read as before, so the refusal is not "any run".
func TestParseObservationReadsTheSameRunWhenNothingIsMasked(t *testing.T) {
	text := strings.NewReplacer(ansible.MaskPlaceholder, "2").Replace(readFixture(t, "ansible-2.22-masked-markers.txt"))
	obs, err := ParseObservation(text)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ManagerHost != "mgr1" || len(obs.Hosts) != 2 || strings.Join(obs.SkewedHosts(), ",") != "h1,h2" {
		t.Fatalf("observation = %+v", obs)
	}
}

func TestParseResultsRefusesAMaskedRun(t *testing.T) {
	masked := readFixture(t, "ansible-2.22-masked-results.txt")
	results, err := ParseResults(masked)
	if err == nil {
		t.Fatalf("a run whose result markers Ansible masked was read as results %v", results)
	}
	if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "PILOT_HOTFIX") {
		t.Fatalf("the refusal does not name the masking and the markers: %v", err)
	}
	// This capture predates the result marker's kind/source/manager fields (issue #522) and cannot be regenerated
	// without an ansible-core 2.22 (testdata/README.md): any masked PILOT_HOTFIX_ line is refused whatever its
	// shape, which is what it proves. Without the placeholder the same text is refused for what it IS, a result line
	// of the old shape (it lacks the fields), so the masking refusal is not what rejects every run; the twin that is
	// read is the unmasked real capture in TestParseResults.
	_, err = ParseResults(strings.NewReplacer(ansible.MaskPlaceholder, "2").Replace(masked))
	if err == nil || strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "lacks a field") {
		t.Fatalf("the unmasked old-shape text must be refused as a malformed result line, not as masked: %v", err)
	}
}

// A placeholder in a line that is not a marker (a task name, a timing line) is not a masked marker:
// the refusal is about the lines a decision is read from.
func TestParseObservationIgnoresAPlaceholderOutsideTheMarkers(t *testing.T) {
	text := strings.NewReplacer(ansible.MaskPlaceholder, "2").Replace(readFixture(t, "ansible-2.22-masked-markers.txt"))
	text = "TASK [gather " + ansible.MaskPlaceholder + "] ***\n" + text
	if _, err := ParseObservation(text); err != nil {
		t.Fatalf("a placeholder in a task name refused the run: %v", err)
	}
}

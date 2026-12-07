package hotfix

import (
	"os"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455 for `pilot hotfix wazuh-manager-upgrade`: the version-only marker and the manager-version report
// are DISPLAYED Ansible output, which ansible-core 2.22 masks. The ansible-2.22-* fixtures are real ansible-core
// 2.22.1 captures of a stand-in for the coordinator with one invented vault value each (testdata/README.md);
// the one that is derived (a vault value that masks the marker's name) is built by applying the substitution
// 2.22 applies to the real capture.

func manifest(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseCentralOutcomeRefusesAMaskedMarker(t *testing.T) {
	unmasked := manifest(t, "ansible-2.22-hotfix-outcome-unmasked.txt")
	want := CentralOutcome{Outcome: OutcomeUpgraded, Source: "4.14.1", Target: "4.14.11"}
	if got, err := ParseCentralOutcome(unmasked); err != nil || got != want {
		t.Fatalf("the unmasked 2.22 capture: ParseCentralOutcome = %+v, %v; want %+v", got, err, want)
	}
	refused := map[string]string{
		// A vault value "11" prints the target as 4.14.<placeholder>; "upgraded" masks the outcome.
		"a masked target":  manifest(t, "ansible-2.22-masked-outcome-target.txt"),
		"a masked outcome": manifest(t, "ansible-2.22-masked-outcome-outcome.txt"),
		// A vault value "PILOT" masks the marker's own name: the line is no longer found by its name.
		"a masked marker name": strings.ReplaceAll(unmasked, "PILOT", ansible.MaskPlaceholder),
	}
	for name, output := range refused {
		got, err := ParseCentralOutcome(output)
		if err == nil {
			t.Errorf("%s: ParseCentralOutcome accepted %+v", name, got)
			continue
		}
		if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), ansible.MaskedRemedy) {
			t.Errorf("%s: the refusal does not say the output is masked and what to do: %v", name, err)
		}
		if strings.Contains(err.Error(), "沒有 version-only 的 coordinator 回報") || strings.Contains(err.Error(), "4.14.") {
			t.Errorf("%s: the refusal reads as a missing marker or echoes a partly real version: %v", name, err)
		}
	}
	// A masked host name in the recap is not a masked marker: the marker line is whole and is read.
	if got, err := ParseCentralOutcome(manifest(t, "ansible-2.22-masked-manager-host.txt")); err != nil || got != want {
		t.Errorf("a masked host name, a whole marker: ParseCentralOutcome = %+v, %v", got, err)
	}
	// A placeholder in a line that is not the marker (a task name) does not refuse a whole marker.
	if got, err := ParseCentralOutcome("TASK [gather " + ansible.MaskPlaceholder + "] ***\n" + unmasked); err != nil || got != want {
		t.Errorf("a placeholder in a task name: ParseCentralOutcome = %+v, %v", got, err)
	}
}

func TestParseManagerVersionRefusesMaskedStdout(t *testing.T) {
	good, rc := adHocStdout(t, "ansible-2.22-adhoc-manager-version-unmasked.json", "mgr-1")
	if got, err := ParseManagerVersion(good); err != nil || rc != 0 || got != "4.14.1" {
		t.Fatalf("the unmasked 2.22 capture: ParseManagerVersion = %q, %v (rc %d)", got, err, rc)
	}
	masked, _ := adHocStdout(t, "ansible-2.22-masked-adhoc-version.json", "mgr-1")
	if !strings.Contains(masked, ansible.MaskPlaceholder) {
		t.Fatalf("the capture holds no placeholder: %q", masked)
	}
	got, err := ParseManagerVersion(masked)
	if err == nil {
		t.Fatalf("ParseManagerVersion read %q from masked output", got)
	}
	if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), ansible.MaskedRemedy) {
		t.Errorf("the refusal does not say the output is masked and what to do: %v", err)
	}
	if strings.Contains(err.Error(), "正式版本") || strings.Contains(err.Error(), "4.1") {
		t.Errorf("the refusal reads the placeholder as a version or echoes a partly real one: %v", err)
	}
}

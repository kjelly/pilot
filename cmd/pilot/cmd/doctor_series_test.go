package cmd

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// `pilot doctor` warns about an ansible-core series pilot is not tested on and says nothing about
// the supported ones (issue #455).
func TestAnsibleSeriesNote(t *testing.T) {
	for _, supported := range ansible.SupportedSeries {
		if note := ansibleSeriesNote("ansible [core " + supported + ".3]"); note != "" {
			t.Errorf("series %s is supported and drew the warning %q", supported, note)
		}
	}
	for _, line := range []string{"ansible [core 2.20.1]", "ansible [core 2.21.6]", "ansible [core 2.23.0rc1]"} {
		note := ansibleSeriesNote(line)
		if note == "" || !strings.Contains(note, "not a series pilot is tested on") || !strings.Contains(note, ansible.DefaultSeries) {
			t.Errorf("%q drew %q, want a warning that names the default series", line, note)
		}
	}
	if note := ansibleSeriesNote("ansible 2.9.27"); note != "" {
		t.Errorf("a line with no [core X.Y.Z] drew %q: nothing is known about its series", note)
	}
}

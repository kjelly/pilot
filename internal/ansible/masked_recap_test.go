package ansible

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The recap fixtures are real captures of the same playbooks on ansible-core 2.19.15 and 2.22.1 (a
// vault value of one digit; hosts h1/h2 or ha/hb). Nothing in them is secret: they hold the
// placeholder where Ansible 2.22 put it.
func recapFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "masked-recap", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRecapMaskedReadsOnlyTheRecap(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		want    bool
	}{
		{"a219-unchanged.txt", false},
		{"a219-changed.txt", false},
		{"a222-unchanged.txt", false}, // 2.22 masks only what the vault holds: a recap without it is clean
		{"a222-host-masked.txt", true},
		{"a222-changed-masked.txt", true},
		{"a222-counts-masked.txt", true},
	} {
		if got := RecapMasked(recapFixture(t, tc.fixture)); got != tc.want {
			t.Errorf("RecapMasked(%s) = %v, want %v", tc.fixture, got, tc.want)
		}
	}
	// The placeholder before the banner (a task result, a host named in a TASK line) is not a masked recap.
	if RecapMasked("ok: [h" + MaskPlaceholder + "]\n\nPLAY RECAP ***\nh1 : ok=1 changed=0\n") {
		t.Error("a placeholder above the PLAY RECAP banner was read as a masked recap")
	}
	if RecapMasked("no recap here " + MaskPlaceholder) {
		t.Error("output with no banner was read as a masked recap")
	}
}

func TestErrMaskedRecapSaysWhyAndWhatToDo(t *testing.T) {
	err := errors.New("wrapped: " + ErrMaskedRecap.Error())
	for _, want := range []string{MaskPlaceholder, "not the real ones", "exit status", "ansible-core 2.19"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, ErrMaskedRecap)
		}
	}
}

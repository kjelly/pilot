package evidence

import (
	"errors"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455, merge gate P2: a vault value that is a word of "PLAY RECAP" prints the banner as
// "<placeholder> RECAP ***". ParseRecap used to find no banner there and return found=false with no
// error, which the evidence step read as "this step has no recap". The captures are real runs on
// ansible-core 2.19.2 and 2.22.1 (internal/ansible/testdata/masked-recap).
func TestParseRecapRefusesAMaskedBanner(t *testing.T) {
	for _, name := range []string{"a222-banner-masked-changed.txt", "a222-banner-masked-check-skipped.txt", "a222-banner-masked-nomatch.txt"} {
		hosts, found, err := ParseRecap(recapFixture(t, name))
		if !errors.Is(err, ansible.ErrMaskedRecap) || hosts != nil {
			t.Errorf("%s: ParseRecap = (%v, %v, %v), want (nil, _, ansible.ErrMaskedRecap): a masked banner is not \"no recap\"", name, hosts, found, err)
		}
	}
	// The 2.19 twins are read as before.
	hosts, found, err := ParseRecap(recapFixture(t, "a219-banner-changed.txt"))
	if err != nil || !found || hosts["h1"].Changed != 1 || hosts["h2"].Changed != 0 || len(hosts) != 2 {
		t.Fatalf("2.19 twin: ParseRecap = (%v, %v, %v)", hosts, found, err)
	}
	hosts, found, err = ParseRecap(recapFixture(t, "a219-banner-nomatch.txt"))
	if err != nil || !found || len(hosts) != 0 {
		t.Fatalf("2.19 twin with no host: ParseRecap = (%v, %v, %v), want a recap with no host", hosts, found, err)
	}
}

// Output with no recap at all, which holds the placeholder in a note or a task name, stays "no
// recap" and no error: the syntax check's output (L1) is not a masked recap.
func TestParseRecapOfOutputWithNoRecapIsNotRefused(t *testing.T) {
	for name, out := range map[string]string{
		"a syntax check": "\nplaybook: playbooks/apply/x-apply.yml\n",
		"a note":         "playbook: x.yml\n[NOTE]: a value of " + ansible.MaskPlaceholder + " was passed\n",
		"a play header":  "PLAY [" + ansible.MaskPlaceholder + "] ***\n",
		"empty":          "",
	} {
		hosts, found, err := ParseRecap(out)
		if err != nil || found || len(hosts) != 0 {
			t.Errorf("%s: ParseRecap = (%v, %v, %v), want (empty, false, nil)", name, hosts, found, err)
		}
	}
}

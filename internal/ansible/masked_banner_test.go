package ansible

import (
	"errors"
	"testing"
)

// Issue #455, merge gate P2: a vault value that is a word of "PLAY RECAP" masks the banner
// itself, so the anchor every reader of a recap searches for is not in the output. The fixtures are
// real captures of the same playbooks on ansible-core 2.19.2 and 2.22.1 (hosts h1/h2; the vault
// value is the synthetic word PLAY or RECAP): the 2.19 twin keeps the banner, the 2.22 capture
// prints it as "PLAY <placeholder> ***" or "<placeholder> RECAP ***".

func TestRecapMaskedFindsAMaskedBanner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fixture string
		want    bool
	}{
		{"2.22 check run, banner masked (vault value PLAY), exit 0", "a222-banner-masked-check-skipped.txt", true},
		{"2.19 twin of it", "a219-banner-check-skipped.txt", false},
		{"2.22 changed run, banner masked (vault value RECAP)", "a222-banner-masked-changed.txt", true},
		{"2.19 twin of it", "a219-banner-changed.txt", false},
		{"2.22 no host matched, the play header and the banner both masked", "a222-banner-masked-nomatch.txt", true},
		{"2.19 twin of it", "a219-banner-nomatch.txt", false},
	} {
		if got := RecapMasked(recapFixture(t, tc.fixture)); got != tc.want {
			t.Errorf("%s: RecapMasked(%s) = %v, want %v", tc.name, tc.fixture, got, tc.want)
		}
	}
}

// The shape of a masked banner, and what must not be mistaken for it: a recap that holds the
// placeholder is the half that already existed, a line that only looks a little like the banner is
// not one (the reader of a run with no recap, a syntax check, keeps its answer).
func TestRecapMaskedBannerShape(t *testing.T) {
	const p = MaskPlaceholder
	for _, tc := range []struct {
		name   string
		output string
		want   bool
	}{
		{"one word of the banner masked", "x\nPLAY " + p + " ***\nh1 : ok=1\n", true},
		{"the other word masked", "x\n" + p + " RECAP ***\n", true},
		{"a part of a word masked", "x\nPLA" + p + " RECAP ***\n", true},
		{"both words masked", "x\n" + p + " " + p + " *****\n", true},
		{"the whole banner masked", "x\n" + p + " *****\n", true},
		{"the whole banner masked, nothing after", p + " *****", true},
		{"colour codes around it", "\x1b[0;32mPLAY " + p + " ***\x1b[0m\n", true},
		{"colour codes around a whole masked banner", "\x1b[0;32m" + p + " *****\x1b[0m\n", true},
		{"a carriage return", "x\r\n" + p + " RECAP ***\r\n", true},

		{"a play header with the placeholder in its name", "PLAY [" + p + "] ***\n", false},
		{"a play header with a longer name", "PLAY [x " + p + " y] ***\n", false},
		{"only the placeholder on a line", p + "\n", false},
		{"a note that has the placeholder", "no recap here " + p, false},
		{"a task result", "ok: [h" + p + "]\n", false},
		{"a host line", "h" + p + "   : ok=1 changed=0\n", false},
		{"a task header", "TASK [x " + p + "] ***\n", false},
		{"no placeholder at all", "PLAY [x] ***\nTASK [y] ***\n", false},
		{"a clean banner", "PLAY RECAP ***\nh1 : ok=1 changed=0\n", false},
		{"the placeholder above a clean banner", "ok: [h" + p + "]\n\nPLAY RECAP ***\nh1 : ok=1 changed=0\n", false},
		{"a masked line that is not a banner, with a clean banner after it", "TASK [" + p + "] ***\nPLAY RECAP ***\nh1 : ok=1 changed=0\n", false},
	} {
		if got := RecapMasked(tc.output); got != tc.want {
			t.Errorf("%s: RecapMasked(%q) = %v, want %v", tc.name, tc.output, got, tc.want)
		}
	}
}

// RecapMasked must not be "the placeholder is anywhere in the output": the syntax check's output
// has no recap and may name the placeholder.
func TestRecapMaskedIsNotMaskedOutputInGeneral(t *testing.T) {
	out := "playbook: x.yml\n[NOTE]: a value of " + MaskPlaceholder + " was passed\n"
	if !Masked(out) {
		t.Fatal("the control is not masked output")
	}
	if RecapMasked(out) {
		t.Error("output with the placeholder and no recap was read as a masked recap")
	}
}

func TestLocateRecap(t *testing.T) {
	recap, ok, err := LocateRecap(recapFixture(t, "a219-banner-changed.txt"))
	if err != nil || !ok || len(recap) == 0 || recap[:10] != "PLAY RECAP" {
		t.Fatalf("LocateRecap(2.19) = (%q, %v, %v), want the recap from the banner", recap, ok, err)
	}
	if recap, ok, err := LocateRecap("playbook: x.yml\n"); err != nil || ok || recap != "" {
		t.Fatalf("LocateRecap(no recap) = (%q, %v, %v), want (\"\", false, nil)", recap, ok, err)
	}
	// A masked banner is neither a recap nor the absence of one.
	for _, name := range []string{"a222-banner-masked-check-skipped.txt", "a222-banner-masked-changed.txt", "a222-banner-masked-nomatch.txt", "a222-host-masked.txt"} {
		recap, ok, err := LocateRecap(recapFixture(t, name))
		if !errors.Is(err, ErrMaskedRecap) || ok || recap != "" {
			t.Errorf("LocateRecap(%s) = (%q, %v, %v), want ErrMaskedRecap", name, recap, ok, err)
		}
	}
}

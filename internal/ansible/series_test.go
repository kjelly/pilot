package ansible

import (
	"regexp"
	"slices"
	"testing"
)

func TestSeriesOfVersionLine(t *testing.T) {
	for _, tc := range []struct {
		line   string
		series string
		ok     bool
	}{
		{"ansible [core 2.19.2]", "2.19", true},
		{"ansible [core 2.22.0]", "2.22", true},
		{"ansible-playbook [core 2.22.1]", "2.22", true},
		{"ansible [core 2.23.0rc1]", "2.23", true},
		{"ansible [core 2.9.27]", "2.9", true},
		{"ansible 2.9.27", "", false},
		{"ansible [core]", "", false},
		{"", "", false},
		{"config file = None", "", false},
	} {
		series, ok := SeriesOfVersionLine(tc.line)
		if series != tc.series || ok != tc.ok {
			t.Errorf("SeriesOfVersionLine(%q) = (%q, %v), want (%q, %v)", tc.line, series, ok, tc.series, tc.ok)
		}
	}
}

// The supported series are a list of X.Y series with the default first and no repeats: the
// pin guard (cmd/pilot/cmd/ansible_core_pin_consistency_test.go) reads it as the single source
// and derives one CI lane per series that is not the default.
func TestSupportedSeriesAreWellFormed(t *testing.T) {
	if len(SupportedSeries) == 0 || SupportedSeries[0] != DefaultSeries {
		t.Fatalf("SupportedSeries = %v, want the default series %q first", SupportedSeries, DefaultSeries)
	}
	shape := regexp.MustCompile(`^\d+\.\d+$`)
	seen := map[string]bool{}
	for _, s := range SupportedSeries {
		if !shape.MatchString(s) {
			t.Errorf("series %q is not X.Y", s)
		}
		if seen[s] {
			t.Errorf("series %q is listed twice", s)
		}
		seen[s] = true
		if !SeriesSupported(s) {
			t.Errorf("SeriesSupported(%q) = false for a listed series", s)
		}
	}
	for _, s := range []string{"2.20", "2.21", "2.19.2", ""} {
		if !slices.Contains(SupportedSeries, s) && SeriesSupported(s) {
			t.Errorf("SeriesSupported(%q) = true for a series that is not listed", s)
		}
	}
}

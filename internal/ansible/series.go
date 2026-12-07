package ansible

import (
	"regexp"
	"slices"
)

// DefaultSeries is the ansible-core series pilot ships and documents against: the series the
// delivery image pins (images/Dockerfile.pilot-cli) and the CI jobs that are not a lane of
// another series install. It is the one place the default is named in Go;
// cmd/pilot/cmd/ansible_core_pin_consistency_test.go requires the image's pin to be this series.
const DefaultSeries = "2.19"

// SupportedSeries lists every ansible-core series pilot supports, the default first. A series
// is supported when pilot's reading of what Ansible prints and writes is tested against it:
// each series other than DefaultSeries has a CI lane that runs the whole Go test matrix on it
// (kjelly/pilot#455: 2.22 prints a placeholder for every vault value in what it displays, so
// every reader of displayed output refuses that, AGENTS.md section 4.5 item 20). Adding a series
// here without such a lane fails the pin guard; dropping one needs its lane removed too.
var SupportedSeries = []string{DefaultSeries, "2.22"}

var versionLineSeries = regexp.MustCompile(`\[core (\d+\.\d+)\.\d+[^\]]*\]`)

// SeriesOfVersionLine returns the series ("2.22") in the first line `ansible --version` prints
// ("ansible [core 2.22.0]"), and false when the line carries no ansible-core version.
func SeriesOfVersionLine(line string) (string, bool) {
	m := versionLineSeries.FindStringSubmatch(line)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// SeriesSupported reports whether series (as SeriesOfVersionLine returns it) is one of
// SupportedSeries.
func SeriesSupported(series string) bool {
	return slices.Contains(SupportedSeries, series)
}

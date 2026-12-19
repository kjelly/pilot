package diagnose

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func dcgmSpec() ComponentSpec {
	return ComponentSpec{RuntimeKind: "docker", RuntimeName: testContainer, LogsSource: "docker", LogsLookback: 30 * time.Minute}
}

func runtimeResult(t *testing.T, fixture string) []StepResult {
	t.Helper()
	return []StepResult{{Step: Step{ID: "runtime-state"}, Result: inspectResult(t, fixture)}}
}

func TestComponentLogsStep_WindowFollowsTheContainerState(t *testing.T) {
	spec := dcgmSpec()
	cases := []struct {
		name    string
		results []StepResult
		want    string
		ok      bool
	}{
		{"running container: the last lookback up to now", runtimeResult(t, "inspect-running.json"),
			"docker logs --timestamps --since 1800s --tail 50 'pilot-dcgm-exporter'", true},
		// The container exited 2026-12-04T01:22:51.204381096Z (real capture):
		// the window is the lookback BEFORE that exit, so the output of the run
		// that failed is read even when it failed hours ago.
		{"exited container: the lookback before its last exit", runtimeResult(t, "inspect-exited-0.json"),
			"docker logs --timestamps --since 2026-12-04T00:52:51.204381096Z --until 2026-12-04T01:22:51.204381096Z --tail 50 'pilot-dcgm-exporter'", true},
		{"created container has no exit: relative window", runtimeResult(t, "inspect-created.json"),
			"docker logs --timestamps --since 1800s --tail 50 'pilot-dcgm-exporter'", true},
		{"absent container: nothing to read", []StepResult{absentInspectResult(t, testContainer)}, "", false},
		{"inspect that could not be answered still tries the log", []StepResult{{Step: Step{ID: "runtime-state"}, Result: AdHocResult{Unreachable: true}}},
			"docker logs --timestamps --since 1800s --tail 50 'pilot-dcgm-exporter'", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step, ok := ComponentLogsStep(spec, tc.results)
			if ok != tc.ok || step.Command != tc.want {
				t.Fatalf("step = %q ok=%v, want %q ok=%v", step.Command, ok, tc.want, tc.ok)
			}
			if ok && (step.Evidence != EvidenceDockerLogs || step.Module != "command" || containsJinja(step.Command)) {
				t.Fatalf("step = %+v", step)
			}
		})
	}
	// The contract's lookback drives the window; without one it is 30 minutes.
	spec.LogsLookback = 0
	if step, _ := ComponentLogsStep(spec, runtimeResult(t, "inspect-running.json")); !strings.Contains(step.Command, "--since 1800s") {
		t.Fatalf("default lookback: %q", step.Command)
	}
	spec.LogsLookback = 2 * time.Hour
	if step, _ := ComponentLogsStep(spec, runtimeResult(t, "inspect-running.json")); !strings.Contains(step.Command, "--since 7200s") {
		t.Fatalf("contract lookback: %q", step.Command)
	}
	// Only docker runtimes with a docker log source read a docker log.
	for _, other := range []ComponentSpec{
		{RuntimeKind: "systemd", RuntimeName: "docker.service", LogsSource: "systemd"},
		{RuntimeKind: "docker", RuntimeName: testContainer},
	} {
		if _, ok := ComponentLogsStep(other, runtimeResult(t, "inspect-running.json")); ok {
			t.Fatalf("%+v produced a docker log step", other)
		}
	}
}

func logResult(stdout, stderr string) AdHocResult {
	return AdHocResult{RCKnown: true, Stdout: stdout, Stderr: stderr}
}

func TestParseDockerLogs_RealCapture(t *testing.T) {
	// docker logs of a container that logs to stderr: the whole output is on
	// the CLI's stderr and stdout is empty (testdata/dcgm/docker-logs.stderr).
	running := ParseDockerLogs(dcgmSpec(), ParseDockerInspect(testContainer, inspectResult(t, "inspect-running.json")).Section,
		logResult("", string(readTestdata(t, "dcgm/docker-logs.stderr"))))
	if running.Status != StatusOK || len(running.Lines) != 4 || running.Truncated || running.Redacted {
		t.Fatalf("logs = %+v", running)
	}
	if !strings.HasPrefix(running.Lines[0], "2026-12-17T06:57:16.806277000Z ts=") || !strings.Contains(running.Lines[3], "Completed loading of configuration file") {
		t.Fatalf("lines = %v", running.Lines)
	}
	if running.LineLimit != 50 || running.ByteLimit != 16384 || running.LineByteLimit != 1024 || running.Window != "last 30m0s" {
		t.Fatalf("bounds = %+v", running)
	}
	exited := ParseDockerLogs(dcgmSpec(), ParseDockerInspect(testContainer, inspectResult(t, "inspect-exited-0.json")).Section, logResult("", ""))
	if exited.Status != StatusOK || len(exited.Lines) != 0 || !strings.Contains(exited.Window, "before the container's last exit (2026-12-04T01:22:51.204381096Z)") || exited.Reason == "" {
		t.Fatalf("an empty window = %+v", exited)
	}
}

func TestParseDockerLogs_MergesBothStreamsByTimestamp(t *testing.T) {
	out := logResult(
		"2026-12-17T06:00:01.000000000Z out first\n2026-12-17T06:00:03.000000000Z out third\n",
		"2026-12-17T06:00:02.000000000Z err second\ncontinuation of second\n2026-12-17T06:00:04.000000000Z err fourth\n")
	got := ParseDockerLogs(dcgmSpec(), ContainerSection{Running: true}, out)
	want := []string{
		"2026-12-17T06:00:01.000000000Z out first", "2026-12-17T06:00:02.000000000Z err second", "continuation of second",
		"2026-12-17T06:00:03.000000000Z out third", "2026-12-17T06:00:04.000000000Z err fourth",
	}
	if strings.Join(got.Lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines = %q", got.Lines)
	}
}

func TestParseDockerLogs_BoundsAreEnforcedAndFlagged(t *testing.T) {
	container := ContainerSection{Running: true}
	line := func(i int) string { return fmt.Sprintf("2026-12-17T06:%02d:%02d.000000000Z event %d", i/60, i%60, i) }

	// Docker was asked for 50 lines; 50 back means older ones may exist.
	var fifty []string
	for i := 0; i < LogTailLines; i++ {
		fifty = append(fifty, line(i))
	}
	got := ParseDockerLogs(dcgmSpec(), container, logResult(strings.Join(fifty, "\n"), ""))
	if !got.Truncated || strings.Join(got.TruncatedBy, ",") != "line_limit" || len(got.Lines) != 50 {
		t.Fatalf("a full tail was not flagged: %+v", got)
	}
	// 49 lines is under the limit: nothing is missing, nothing is flagged.
	got = ParseDockerLogs(dcgmSpec(), container, logResult(strings.Join(fifty[:49], "\n"), ""))
	if got.Truncated || len(got.TruncatedBy) != 0 {
		t.Fatalf("a short tail was flagged: %+v", got)
	}

	// One line over the per-line limit is shortened and flagged.
	long := "2026-12-17T06:00:00.000000000Z " + strings.Repeat("x", 5000)
	got = ParseDockerLogs(dcgmSpec(), container, logResult(long, ""))
	if !got.Truncated || got.TruncatedBy[0] != "line_length" || len(got.Lines[0]) > LogMaxLineBytes+len("…[line shortened]") {
		t.Fatalf("a long line was not bounded: %d bytes, %+v", len(got.Lines[0]), got.TruncatedBy)
	}

	// 49 lines of 600 bytes exceed the byte limit: the oldest are dropped.
	var fat []string
	for i := 0; i < 49; i++ {
		fat = append(fat, fmt.Sprintf("2026-12-17T06:00:%02d.000000000Z %04d %s", i, i, strings.Repeat("y", 600)))
	}
	got = ParseDockerLogs(dcgmSpec(), container, logResult(strings.Join(fat, "\n"), ""))
	total := 0
	for _, l := range got.Lines {
		total += len(l) + 1
	}
	if !got.Truncated || got.TruncatedBy[0] != "byte_limit" || total > LogMaxBytes || !strings.Contains(got.Lines[len(got.Lines)-1], " 0048 ") {
		t.Fatalf("byte bound: total=%d lines=%d by=%v", total, len(got.Lines), got.TruncatedBy)
	}
	if strings.Contains(strings.Join(got.Lines, "\n"), " 0000 ") {
		t.Fatal("the oldest line was kept while newer ones were dropped")
	}
}

// A log line holding a credential is masked before anything is shortened or
// shown. The sentinel is generated at run time and never written to a file.
func TestParseDockerLogs_RedactsBeforeShowing(t *testing.T) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	secret := "tok" + hex.EncodeToString(buf)
	stdout := "2026-12-17T06:00:00.000000000Z level=error msg=\"scrape failed\" password=" + secret + " user=prometheus\n"
	stderr := "2026-12-17T06:00:01.000000000Z api_key: " + secret + "\n2026-12-17T06:00:02.000000000Z DCGM_EXPORTER_BASIC_AUTH_PASSWORD=" + secret + "\n"
	got := ParseDockerLogs(dcgmSpec(), ContainerSection{Running: true}, logResult(stdout, stderr))
	if !got.Redacted || len(got.Lines) != 3 {
		t.Fatalf("logs = %+v", got)
	}
	for _, l := range got.Lines {
		if strings.Contains(l, secret) || !strings.Contains(l, "[REDACTED]") {
			t.Fatalf("a line was not redacted: %q", l)
		}
	}
	// Redaction happens before the cut: a credential that straddles the line
	// limit is never half shown.
	padded := "2026-12-17T06:00:00.000000000Z " + strings.Repeat("p", LogMaxLineBytes-40) + " password=" + secret
	cut := ParseDockerLogs(dcgmSpec(), ContainerSection{Running: true}, logResult(padded, ""))
	if strings.Contains(cut.Lines[0], secret[:6]) {
		t.Fatalf("a credential straddling the line limit leaked: %q", cut.Lines[0][len(cut.Lines[0])-80:])
	}
}

func TestParseDockerLogs_FailuresAreNamed(t *testing.T) {
	for name, tc := range map[string]struct {
		r    AdHocResult
		want string
	}{
		"permission": {AdHocResult{RCKnown: true, RC: 1, Stderr: string(readTestdata(t, "dcgm/docker-permission-denied.stderr"))}, StatusPermissionDenied},
		"gone":       {AdHocResult{RCKnown: true, RC: 1, Stderr: string(readTestdata(t, "dcgm/docker-no-such-container.stderr"))}, StatusNotApplicable},
		"daemon":     {AdHocResult{RCKnown: true, RC: 1, Stderr: string(readTestdata(t, "dcgm/docker-daemon-unreachable.stderr"))}, StatusUnknown},
		"other":      {AdHocResult{RCKnown: true, RC: 1, Stderr: "unrecognised"}, StatusUnknown},
		"timeout":    {AdHocResult{RunErr: fmt.Errorf("ansible diagnose step timed out after 5s")}, StatusTimeout},
		"unreached":  {AdHocResult{Unreachable: true}, StatusUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			got := ParseDockerLogs(dcgmSpec(), ContainerSection{Running: true}, tc.r)
			if got.Status != tc.want || got.Reason == "" || len(got.Lines) != 0 {
				t.Fatalf("logs = %+v, want %s", got, tc.want)
			}
		})
	}
}

// docker logs --timestamps puts its own error text on stderr too; the evidence
// view must keep that (it is docker's message, not container output) and
// reduce a successful read to the bounded, redacted lines.
func TestEvidenceView_DockerLogs(t *testing.T) {
	step := Step{ID: "recent-errors", Evidence: EvidenceDockerLogs, Subject: testContainer}
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	secret := "tk" + hex.EncodeToString(buf) // made at run time, never written to a file
	var many []string
	for i := 0; i < 80; i++ {
		many = append(many, fmt.Sprintf("2026-12-17T06:%02d:%02d.000000000Z line %d password=%s", i/60, i%60, i, secret))
	}
	view := EvidenceView(StepResult{Step: step, Result: logResult("", strings.Join(many, "\n"))})
	lines := strings.Split(view.Stdout, "\n")
	if len(lines) != LogTailLines || view.Stderr != "" || strings.Contains(view.Stdout, secret) || !strings.Contains(lines[len(lines)-1], "[REDACTED]") {
		t.Fatalf("view = %d lines, stderr %q, last %q", len(lines), view.Stderr, lines[len(lines)-1])
	}
	failed := AdHocResult{RCKnown: true, RC: 1, Stderr: string(readTestdata(t, "dcgm/docker-no-such-container.stderr"))}
	if got := EvidenceView(StepResult{Step: step, Result: failed}); got.Stderr != failed.Stderr {
		t.Fatalf("docker's own error text was changed: %+v", got)
	}
}

// The evidence of a log read is the lines the diagnosis kept, not whatever fits
// the line count: fifty maximum-size lines are about 50 KiB, more than
// LogMaxBytes, and the step evidence used to carry all of them next to a logs
// section that carried 16 KiB (kjelly/pilot#632 review). Both are built from
// keepLogLines now, so the evidence is the section's lines, and when the byte
// limit dropped some, the evidence says how many.
func TestEvidenceView_DockerLogsHoldsNoMoreThanTheDiagnosisKeeps(t *testing.T) {
	step := Step{ID: "recent-errors", Evidence: EvidenceDockerLogs, Subject: testContainer}
	var many []string
	for i := 0; i < LogTailLines; i++ {
		many = append(many, fmt.Sprintf("2026-12-17T06:00:%02d.000000000Z %03d %s", i, i, strings.Repeat("x", LogMaxLineBytes-40)))
	}
	r := logResult("", strings.Join(many, "\n"))
	section := ParseDockerLogs(dcgmSpec(), ContainerSection{Running: true}, r)
	if !section.Truncated || strings.Join(section.TruncatedBy, ",") != "line_limit,byte_limit" {
		t.Fatalf("section = truncated %v by %v; the fixture does not exceed the byte limit", section.Truncated, section.TruncatedBy)
	}
	sectionBytes := len(strings.Join(section.Lines, "\n"))
	if sectionBytes > LogMaxBytes {
		t.Fatalf("the section keeps %d bytes, over %d", sectionBytes, LogMaxBytes)
	}

	view := EvidenceView(StepResult{Step: step, Result: r})
	lines := strings.Split(view.Stdout, "\n")
	if !strings.HasPrefix(lines[0], "[pilot omitted ") || !strings.Contains(lines[0], fmt.Sprintf("%d-byte log limit", LogMaxBytes)) {
		t.Fatalf("the evidence does not say lines were dropped: %q", lines[0])
	}
	var omitted int
	if _, err := fmt.Sscanf(lines[0], "[pilot omitted %d older log lines", &omitted); err != nil || omitted != LogTailLines-len(section.Lines) {
		t.Fatalf("omitted %d (%v), want %d: %q", omitted, err, LogTailLines-len(section.Lines), lines[0])
	}
	if strings.Join(lines[1:], "\n") != strings.Join(section.Lines, "\n") {
		t.Fatalf("the evidence is not the lines the diagnosis kept: %d lines against %d", len(lines)-1, len(section.Lines))
	}
	if len(view.Stdout) > LogMaxBytes+len(lines[0])+1 {
		t.Fatalf("the evidence holds %d bytes, over the %d-byte log limit plus its one-line note", len(view.Stdout), LogMaxBytes)
	}

	// Within the limit nothing is dropped and nothing is added.
	small := logResult("", strings.Join(many[:5], "\n"))
	if v := EvidenceView(StepResult{Step: step, Result: small}); strings.Contains(v.Stdout, "[pilot omitted") || len(strings.Split(v.Stdout, "\n")) != 5 {
		t.Fatalf("a read inside the limits was changed: %q", v.Stdout)
	}
}

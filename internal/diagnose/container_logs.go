package diagnose

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kjelly/pilot/internal/ansible"
)

// The bounds of the container log read. All three dimensions are limited: the
// time window the contract declares (DefaultLogLookback when it declares none),
// the number of lines Docker is asked for, and the bytes pilot keeps.
const (
	// DefaultLogLookback is the log window when the contract declares none.
	DefaultLogLookback = 30 * time.Minute
	// LogTailLines is the `docker logs --tail` limit.
	LogTailLines = 50
	// LogMaxBytes is the most log text a diagnosis keeps, counted after
	// redaction; the oldest lines are dropped first.
	LogMaxBytes = 16 * 1024
	// LogMaxLineBytes is the most one log line keeps, counted after redaction.
	LogMaxLineBytes = 1024
)

// LogsSection is the bounded, redacted tail of a container's log.
type LogsSection struct {
	Section
	Source string `json:"source"`
	// Window says which part of time the lines were read from: the last
	// <lookback> up to now for a running container, the <lookback> before the
	// container's last exit for one that is not running.
	Window        string   `json:"window,omitempty"`
	LineLimit     int      `json:"line_limit"`
	ByteLimit     int      `json:"byte_limit"`
	LineByteLimit int      `json:"line_byte_limit"`
	Lines         []string `json:"lines,omitempty"`
	// Redacted is true when the redaction policy masked something in a kept
	// line. Truncated is true when a line was shortened, the oldest lines were
	// dropped for the byte limit, or Docker returned as many lines as it was
	// asked for (older ones in the window may exist); TruncatedBy names which.
	Redacted    bool     `json:"redacted"`
	Truncated   bool     `json:"truncated"`
	TruncatedBy []string `json:"truncated_by,omitempty"`
}

// ComponentLogsStep builds the bounded `docker logs` step for a docker
// runtime, from the phase-1 results: it needs the container's observed state
// to choose the window. ok is false when there is nothing to read (not a
// docker log source, or the container does not exist).
//
// The window of a running container is relative to now (`--since`). That of a
// container that is not running ends at its last exit (`--since`/`--until`
// from State.FinishedAt): a container that crashed an hour ago has nothing in
// the last 30 minutes, and that would read as a quiet, healthy log. Every
// value in the command is a number or a timestamp pilot formatted itself,
// except the container name: the contract linter restricts it, and it is quoted
// as one argv element here too (shlexQuote).
func ComponentLogsStep(spec ComponentSpec, results []StepResult) (step Step, ok bool) {
	if spec.LogsSource != "docker" || spec.RuntimeKind != "docker" || spec.RuntimeName == "" {
		return Step{}, false
	}
	obs := ParseDockerInspect(spec.RuntimeName, resultOf(results, "runtime-state"))
	if obs.Section.Status == StatusAbsent {
		return Step{}, false
	}
	flags, _ := logWindow(spec, obs.Section)
	return Step{ID: "recent-errors", Description: "bounded recent container log tail", Module: "command",
		Command:  fmt.Sprintf("docker logs --timestamps %s --tail %d %s", flags, LogTailLines, shlexQuote(spec.RuntimeName)),
		Evidence: EvidenceDockerLogs, Subject: spec.RuntimeName}, true
}

// logWindow returns the `docker logs` window flags and a description of the
// same window for the report.
func logWindow(spec ComponentSpec, container ContainerSection) (flags, description string) {
	lookback := spec.logLookback()
	if !container.Running && container.ExitRecorded {
		if finished, err := time.Parse(time.RFC3339Nano, container.FinishedAt); err == nil {
			start, end := finished.Add(-lookback).UTC().Format(time.RFC3339Nano), finished.UTC().Format(time.RFC3339Nano)
			return fmt.Sprintf("--since %s --until %s", start, end), fmt.Sprintf("%s before the container's last exit (%s)", lookback, end)
		}
	}
	return fmt.Sprintf("--since %ds", int64(lookback/time.Second)), fmt.Sprintf("last %s", lookback)
}

// ParseDockerLogs turns one `docker logs` result into the LogsSection. The
// container's stdout and stderr both reach the docker CLI's own stdout and
// stderr (captured: a Prometheus container logs entirely to stderr), so both
// are read; each line starts with the timestamp --timestamps adds, which
// merges the two streams back into one order. Every line is redacted by
// ansible.RedactSecrets before it is shortened, so a cut never exposes half a
// secret.
func ParseDockerLogs(spec ComponentSpec, container ContainerSection, r AdHocResult) LogsSection {
	_, window := logWindow(spec, container)
	section := LogsSection{
		Section: Section{StepIDs: stepIDs("recent-errors")}, Source: "docker",
		LineLimit: LogTailLines, ByteLimit: LogMaxBytes, LineByteLimit: LogMaxLineBytes, Window: window,
	}
	if status, reason, unavailable := stepUnavailable("docker logs", r); unavailable {
		section.Status, section.Reason = status, reason
		return section
	}
	if r.RC != 0 {
		stderr := strings.TrimSpace(r.Stderr)
		switch {
		case dockerPermissionDenied.MatchString(stderr):
			section.Status, section.Reason = StatusPermissionDenied, "the connection user may not use the docker daemon socket"
		case dockerNoSuchContainer.MatchString(stderr):
			section.Status, section.Reason = StatusNotApplicable, "the container disappeared before its log could be read"
		case dockerDaemonUnreachable.MatchString(stderr):
			section.Status, section.Reason = StatusUnknown, "the docker daemon is not reachable"
		default:
			section.Status = StatusUnknown
			section.Reason = clipReason(fmt.Sprintf("docker logs exited %d: %s", r.RC, ansible.RedactSecrets(stderr)))
		}
		return section
	}

	lines, redacted, cutLine := mergeLogStreams(r.Stdout, r.Stderr)
	section.Status, section.Redacted = StatusOK, redacted
	if cutLine {
		section.truncate("line_length")
	}
	if len(lines) >= LogTailLines {
		section.truncate("line_limit")
	}
	kept, byBytes := keepLogLines(lines)
	if byBytes > 0 {
		section.truncate("byte_limit")
	}
	section.Lines = kept
	if len(section.Lines) == 0 {
		section.Reason = "no log lines in the window"
	}
	return section
}

// keepLogLines is the one selection of which log lines a diagnosis keeps: the
// newest LogTailLines, and of those the newest that fit LogMaxBytes. Both the
// logs section and the step evidence (EvidenceView) are built from it, so the
// evidence cannot hold more than the diagnosis reports. droppedForBytes is how
// many lines the byte limit dropped (lines past the line limit are not
// counted: Docker's --tail already cut those, and the section flags them).
func keepLogLines(lines []string) (kept []string, droppedForBytes int) {
	if len(lines) > LogTailLines {
		lines = lines[len(lines)-LogTailLines:]
	}
	total, start := 0, len(lines)
	for start > 0 && total+len(lines[start-1])+1 <= LogMaxBytes {
		start--
		total += len(lines[start]) + 1
	}
	return lines[start:], start
}

func (l *LogsSection) truncate(by string) {
	l.Truncated = true
	for _, existing := range l.TruncatedBy {
		if existing == by {
			return
		}
	}
	l.TruncatedBy = append(l.TruncatedBy, by)
}

type logLine struct {
	at     time.Time
	stream int
	seq    int
	text   string
}

// mergeLogStreams returns the redacted lines of both streams in timestamp
// order. A line without a leading timestamp (a continuation of a multi-line
// message) keeps the timestamp of the line before it in its stream.
func mergeLogStreams(stdout, stderr string) (lines []string, redacted, shortened bool) {
	var all []logLine
	for stream, text := range []string{stdout, stderr} {
		var at time.Time
		for i, raw := range strings.Split(text, "\n") {
			raw = strings.TrimRight(raw, "\r")
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if head, _, found := strings.Cut(raw, " "); found {
				if ts, err := time.Parse(time.RFC3339Nano, head); err == nil {
					at = ts
				}
			}
			safe := ansible.RedactSecrets(raw)
			if safe != raw || strings.Contains(safe, "[REDACTED]") {
				redacted = true
			}
			if len(safe) > LogMaxLineBytes {
				cut := LogMaxLineBytes
				for cut > 0 && !utf8.RuneStart(safe[cut]) {
					cut--
				}
				safe, shortened = safe[:cut]+"…[line shortened]", true
			}
			all = append(all, logLine{at: at, stream: stream, seq: i, text: safe})
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].at.Equal(all[j].at) {
			return all[i].at.Before(all[j].at)
		}
		if all[i].stream != all[j].stream {
			return all[i].stream < all[j].stream
		}
		return all[i].seq < all[j].seq
	})
	for _, l := range all {
		lines = append(lines, l.text)
	}
	return lines, redacted, shortened
}

// resultOf returns the result of the step with the given id, or an empty
// result that says nothing ran.
func resultOf(results []StepResult, id string) AdHocResult {
	for _, r := range results {
		if r.Step.ID == id {
			return r.Result
		}
	}
	return AdHocResult{RunErr: fmt.Errorf("no result was returned for step %s", id)}
}

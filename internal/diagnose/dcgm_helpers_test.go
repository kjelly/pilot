package diagnose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readTestdata reads a fixture under testdata/.
func readTestdata(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fullResult is a command result with both streams, the way Ansible reports a
// finished command.
func fullResult(id string, rc int, stdout, stderr string) StepResult {
	return StepResult{Step: Step{ID: id}, Result: AdHocResult{RCKnown: true, RC: rc, Stdout: stdout, Stderr: stderr}}
}

// absentInspectResult is docker's real answer for a container that does not
// exist (testdata/dcgm/docker-no-such-container.stderr: rc 1, stdout "[]").
func absentInspectResult(t *testing.T, name string) StepResult {
	t.Helper()
	stderr := strings.ReplaceAll(strings.TrimSpace(string(readTestdata(t, "dcgm/docker-no-such-container.stderr"))),
		"pilot-dcgm-exporter-nonexistent", name)
	return fullResult("runtime-state", 1, "[]", stderr)
}

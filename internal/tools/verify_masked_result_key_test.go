package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/spec"
)

// Issue #455, the second half: ansible-core 2.22 masks the NAMES of a result's fields as well as
// their values. A vault value that is `stdout` (or `unreachable`, `failed`, `stderr`, `std`, `out`)
// prints that key as the placeholder, a colliding key gets " (2)" after it, and the one-line
// callback's "(stdout)" label is masked the same way. The decoder reads fields by name and ignores
// the names it does not know, so the field was simply not there: stdout "" and failed false and no
// rc, and a probe that failed or never connected passed. The captures in testdata/ansible-masked
// are real runs of `ansible h1 -m shell|command` on 2.19.15 (every name is printed) and 2.22.0/2.22.1
// (the name is the placeholder), each with a vault-encrypted vars file whose one value is the field's
// name; the host and the id prefix are anonymised.

func perHostFixtureRow(t *testing.T, fixture string, row spec.Row, schemaVersion int) VerifyRow {
	t.Helper()
	tool := &VerifySpecTool{
		Inventory: "inventory.yml",
		runJSON: func(context.Context, []string, int) ansibleJSONInvocation {
			return ansibleJSONInvocation{Stdout: maskedVerifyFixture(t, fixture)}
		},
	}
	rows := tool.runAnsiblePerHost(context.Background(), row, []string{"h1"}, 5, schemaVersion, nil)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	return rows[0]
}

func notContainsRow(stdoutOrStderr, text string) spec.Row {
	m := &spec.StringMatcher{NotContains: &text}
	if stdoutOrStderr == "stderr" {
		return spec.Row{ID: "C1", Command: "x", Expect: spec.Expect{Stderr: m}}
	}
	return spec.Row{ID: "C1", Command: "x", Expect: spec.Expect{Stdout: m}}
}

func TestPerHostVerifyRefusesAMaskedResultKey(t *testing.T) {
	// Each capture lacks the field the row would have judged by: a row that expects a clean result
	// (Expected 0, a notContains) is satisfied by what is not there, so every one used to pass.
	masked := []struct{ name, fixture string }{
		{"stdout key", "json-key-stdout-a222-masked.json"},
		{"partly masked key (std + out)", "json-key-partial-a222-masked.json"},
		{"stderr key", "json-key-stderr-a222-masked.json"},
		{"unreachable key (the host never connected)", "json-key-unreachable-a222-masked.json"},
		{"failed key (chdir failed, no rc)", "json-key-failed-a222-masked.json"},
		{"two colliding keys (\" (2)\")", "json-key-collision-a222-masked.json"},
	}
	for _, tc := range masked {
		for _, mode := range []struct {
			name    string
			row     spec.Row
			version int
		}{
			{"v1 Expected 0", spec.Row{ID: "C1", Command: "x", Expected: "0"}, 1},
			{"v2 notContains", notContainsRow("stdout", "FAILED"), 2},
		} {
			row := perHostFixtureRow(t, tc.fixture, mode.row, mode.version)
			if row.Status != "fail" || row.ProbeStatus != string(callbackStatusRunnerError) {
				t.Errorf("%s, %s: %+v, want fail with probe_status runner_error: a field of the result is the placeholder, so what is not in it is unknown", tc.name, mode.name, row)
			}
			for _, want := range []string{ansible.MaskPlaceholder, "field name", "ansible-core 2.19"} {
				if !strings.Contains(row.Detail, want) {
					t.Errorf("%s, %s: detail %q does not say %q", tc.name, mode.name, row.Detail, want)
				}
			}
		}
	}
}

// The same documents from ansible-core 2.19, which prints every name: nothing about a row's verdict
// changes there (AGENTS.md section 4.5 item 20: 2.19 behaves byte for byte as before).
func TestPerHostVerifyReadsTheSameResultsWhenNothingIsMasked(t *testing.T) {
	if row := perHostFixtureRow(t, "json-key-stdout-a219.json", spec.Row{ID: "C1", Command: "x", Expected: "0"}, 1); row.Status != "fail" || !strings.Contains(row.Detail, "rc-from-stdout=2") {
		t.Errorf("echoed 2, Expected 0: %+v, want fail (rc-from-stdout=2)", row)
	}
	if row := perHostFixtureRow(t, "json-key-stdout-a219.json", spec.Row{ID: "C1", Command: "x", Expected: "2"}, 1); row.Status != "pass" {
		t.Errorf("echoed 2, Expected 2: %+v, want pass", row)
	}
	if row := perHostFixtureRow(t, "json-key-unreachable-a219.json", notContainsRow("stdout", "FAILED"), 2); row.Status != "fail" || row.ProbeStatus != string(callbackStatusUnreachable) {
		t.Errorf("unreachable host: %+v, want fail with probe_status unreachable", row)
	}
	if row := perHostFixtureRow(t, "json-key-failed-a219.json", notContainsRow("stdout", "FAILED"), 2); row.Status != "fail" || row.ProbeStatus != string(callbackStatusModuleError) {
		t.Errorf("chdir failure: %+v, want fail with probe_status module_error", row)
	}
	// stderr "ERR" is read from the field the masked capture lost.
	if row := perHostFixtureRow(t, "json-key-stderr-a219.json", notContainsRow("stderr", "ERR"), 2); row.Status != "fail" || row.ProbeStatus != string(callbackStatusOK) {
		t.Errorf("stderr ERR, notContains ERR: %+v, want a plain mismatch that read the stderr", row)
	}
	if row := perHostFixtureRow(t, "json-key-stderr-a219.json", notContainsRow("stderr", "WARN"), 2); row.Status != "pass" {
		t.Errorf("stderr ERR, notContains WARN: %+v, want pass", row)
	}
}

// What the refusal must not do is refuse a masked VALUE that no verdict reads: a vault value of 2
// masks the 2s of the document's dates, and the row's own echo is the real 0. The key rule is
// strict (any masked key), the value rule is not. The capture is a real run of `true; echo $?` with
// a vault value of 2 on 2.22.1: the stdout is "0", the start and end are masked.
func TestMaskedTimestampValuesAreStillJudged(t *testing.T) {
	doc := maskedVerifyFixture(t, "json-timestamps-a222-masked.json")
	if !ansible.Masked(doc) {
		t.Fatal("the capture has no placeholder: it does not test what it is for")
	}
	if row := perHostFixtureRow(t, "json-timestamps-a222-masked.json", spec.Row{ID: "C1", Command: "true; echo $?", Expected: "0"}, 1); row.Status != "pass" {
		t.Errorf("Expected 0: %+v, want pass: the echoed 0 is in the document, the placeholders are in its dates", row)
	}
	row := perHostFixtureRow(t, "json-timestamps-a222-masked.json", spec.Row{ID: "C1", Command: "true; echo $?", Expected: "2"}, 1)
	if row.Status != "fail" || row.ProbeStatus != string(callbackStatusOK) || !strings.Contains(row.Detail, "rc-from-stdout=0") {
		t.Errorf("Expected 2: %+v, want a plain mismatch (rc-from-stdout=0), judged and not refused", row)
	}
}

func TestOneLineVerifyRefusesAMaskedLabel(t *testing.T) {
	tool := &VerifySpecTool{Inventory: "inventory.yml"}
	run := func(fixture, expected string) VerifyRow {
		fakeAdHocAnsible(t, fixture)
		return tool.runAnsibleAdHoc(context.Background(), echoedRCRow(expected), "h1", 5)
	}
	// 2.19: the label and the 2 are printed; the command exited 2.
	if row := run("oneline-label-a219.txt", "0"); row.Status != "fail" || !strings.Contains(row.Detail, "rc-from-stdout=2") {
		t.Fatalf("unmasked, Expected 0: %+v, want fail (rc-from-stdout=2)", row)
	}
	if row := run("oneline-label-a219.txt", "2"); row.Status != "pass" {
		t.Fatalf("unmasked, Expected 2: %+v, want pass", row)
	}
	// 2.22: the "(stdout)" label is the placeholder, whole or in part. No stdout segment is found,
	// which used to read as an empty output and fall back to the process rc (0).
	for _, fixture := range []string{"oneline-label-a222-masked.txt", "oneline-label-partial-a222-masked.txt"} {
		for _, expected := range []string{"0", "2"} {
			row := run(fixture, expected)
			if row.Status != "fail" || row.ProbeStatus != string(callbackStatusRunnerError) || !strings.Contains(row.Detail, ansible.MaskPlaceholder) || !strings.Contains(row.Detail, "ansible-core 2.19") {
				t.Errorf("%s, Expected %s: %+v, want fail that names the placeholder and says what to do", fixture, expected, row)
			}
		}
	}
}

func TestProbeRefusesAMaskedLabel(t *testing.T) {
	tool := &VerifySpecTool{Inventory: "inventory.yml", Host: "h1"}
	for _, fixture := range []string{"oneline-label-a222-masked.txt", "oneline-label-partial-a222-masked.txt"} {
		fakeAdHocAnsible(t, fixture)
		res := tool.Probe(context.Background(), "sh -c 'exit 2'; echo $?", "0", "h1", 5)
		if res.Pass || !strings.Contains(res.Verdict, ansible.MaskPlaceholder) {
			t.Errorf("%s: Probe = %+v, want not pass, with a verdict that names the placeholder", fixture, res)
		}
	}
	fakeAdHocAnsible(t, "oneline-label-a219.txt")
	if res := tool.Probe(context.Background(), "sh -c 'exit 2'; echo $?", "2", "h1", 5); !res.Pass {
		t.Fatalf("the unmasked twin: Probe = %+v, want pass", res)
	}
}

// adHocOutputMasked reads the part of the line after the rc, and nothing before it.
func TestAdHocOutputMaskedReadsOnlyWhatTheRowPrinted(t *testing.T) {
	cases := []struct {
		name   string
		detail string
		want   bool
	}{
		{"nothing masked", "(rc=0) h1 | CHANGED | rc=0 | (stdout) 0", false},
		{"the stdout label", "(rc=0) h1 | CHANGED | rc=0 | ($REDACTED$) ", true},
		{"a part of the stdout label", "(rc=0) h1 | CHANGED | rc=0 | (std$REDACTED$) ", true},
		{"the stderr label", "(rc=0) h1 | CHANGED | rc=0 | (stdout) 0 ($REDACTED$) ERR", true},
		{"the stderr text", "(rc=0) h1 | CHANGED | rc=0 | (stdout) 0 (stderr) $REDACTED$", true},
		{"the stdout text", "(rc=0) h1 | CHANGED | rc=0 | (stdout) $REDACTED$", true},
		{"the host column is the wrapper's own word", "(rc=0) h$REDACTED$ | CHANGED | rc=0 | (stdout) 0", false},
		{"the status word is the wrapper's own word", "(rc=0) h1 | CH$REDACTED$GED | rc=0 | (stdout) 0", false},
		{"a deprecation warning before the result line", "(rc=0) [DEPRECATION WARNING]: removed in $REDACTED$.$REDACTED$3.\nh1 | CHANGED | rc=0 | (stdout) 0", false},
		{"no result line, a placeholder anywhere", "(rc=4) h1 | UNREACHABLE! => {\"$REDACTED$\": true}", true},
		{"no result line, nothing masked", "(rc=4) h1 | UNREACHABLE! => {\"unreachable\": true}", false},
	}
	for _, tc := range cases {
		if got := adHocOutputMasked(tc.detail); got != tc.want {
			t.Errorf("%s: adHocOutputMasked(%q) = %v, want %v", tc.name, tc.detail, got, tc.want)
		}
	}
}

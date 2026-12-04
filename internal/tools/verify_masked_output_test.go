package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/spec"
)

// Issue #455: the number a v1 row echoes (`cmd; echo $?`) is read from what Ansible DISPLAYS, and
// ansible-core 2.22 masks it when it equals a vault value. The captures are real runs of
// `ansible h1 -m shell -a "sh -c 'exit 2'; echo $?"` (testdata/ansible-masked) with a vault-encrypted
// vars file whose one value is the number 2: 2.19 prints the 2, 2.22 prints the placeholder. The
// reader found no integer in the placeholder and fell back to the process rc, which for this idiom
// is always 0: the row `Expected: 0` passed for a command that failed with 2.

func maskedVerifyFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ansible-masked", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// echoedRCRow is the row the capture answers: the command exited with 2 and echoed it.
func echoedRCRow(expected string) spec.Row {
	return spec.Row{ID: "C1", Command: "sh -c 'exit 2'; echo $?", Expected: expected}
}

func perHostRowFor(t *testing.T, fixture, expected string) VerifyRow {
	t.Helper()
	tool := &VerifySpecTool{
		Inventory: "inventory.yml",
		runJSON: func(context.Context, []string, int) ansibleJSONInvocation {
			return ansibleJSONInvocation{Stdout: maskedVerifyFixture(t, fixture)}
		},
	}
	rows := tool.runAnsiblePerHost(context.Background(), echoedRCRow(expected), []string{"h1"}, 5, 1, nil)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	return rows[0]
}

func TestPerHostVerifyDoesNotPassARowWhoseEchoedRCIsMasked(t *testing.T) {
	// 2.19: the 2 is printed. Expected 0 fails (the command failed), Expected 2 passes.
	if row := perHostRowFor(t, "json-rc-echo-a219.json", "0"); row.Status != "fail" {
		t.Fatalf("unmasked, Expected 0: %+v, want fail (the command exited 2)", row)
	}
	if row := perHostRowFor(t, "json-rc-echo-a219.json", "2"); row.Status != "pass" {
		t.Fatalf("unmasked, Expected 2: %+v, want pass", row)
	}
	// 2.22: the 2 is the placeholder. Neither Expected is compared with a number that is not there.
	for _, expected := range []string{"0", "2"} {
		row := perHostRowFor(t, "json-rc-echo-a222-masked.json", expected)
		if row.Status != "fail" || row.ProbeStatus != string(callbackStatusRunnerError) {
			t.Errorf("masked, Expected %s: %+v, want fail with probe_status runner_error: the placeholder is not the echoed rc, and the process rc (0) is not either", expected, row)
		}
		if !strings.Contains(row.Detail, ansible.MaskPlaceholder) || !strings.Contains(row.Detail, "ansible-core 2.19") {
			t.Errorf("masked, Expected %s: detail %q does not name the placeholder and say what to do", expected, row.Detail)
		}
	}
}

// A document whose numbers are masked (a vault value of 1 hides ok=1 and changed=1 in the stats)
// is not JSON; that always failed closed, now it says why.
func TestPerHostVerifyExplainsAMaskedDocumentThatIsNotJSON(t *testing.T) {
	tool := &VerifySpecTool{
		Inventory: "inventory.yml",
		runJSON: func(context.Context, []string, int) ansibleJSONInvocation {
			return ansibleJSONInvocation{Stdout: maskedVerifyFixture(t, "json-number-a222-masked.json")}
		},
	}
	rows := tool.runAnsiblePerHost(context.Background(), echoedRCRow("1"), []string{"h1"}, 5, 1, nil)
	if len(rows) != 1 || rows[0].Status != "fail" || rows[0].ProbeStatus != string(callbackStatusRunnerError) {
		t.Fatalf("rows = %+v", rows)
	}
	if !strings.Contains(rows[0].Detail, ansible.MaskPlaceholder) || !strings.Contains(rows[0].Detail, "ansible-core 2.19") {
		t.Fatalf("the detail %q says only that the JSON did not decode, not that Ansible masked it and what to do", rows[0].Detail)
	}
}

// fakeAdHocAnsible puts an `ansible` on PATH that prints the capture, the way `--one-line` does.
func fakeAdHocAnsible(t *testing.T, fixture string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(out, []byte(maskedVerifyFixture(t, fixture)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ansible"), []byte("#!/bin/sh\ncat \""+out+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestOneLineVerifyDoesNotPassARowWhoseEchoedRCIsMasked(t *testing.T) {
	tool := &VerifySpecTool{Inventory: "inventory.yml"}
	run := func(fixture, expected string) VerifyRow {
		fakeAdHocAnsible(t, fixture)
		return tool.runAnsibleAdHoc(context.Background(), echoedRCRow(expected), "h1", 5)
	}
	if row := run("oneline-rc-echo-a219.txt", "0"); row.Status != "fail" {
		t.Fatalf("unmasked, Expected 0: %+v, want fail", row)
	}
	if row := run("oneline-rc-echo-a219.txt", "2"); row.Status != "pass" {
		t.Fatalf("unmasked, Expected 2: %+v, want pass", row)
	}
	for _, expected := range []string{"0", "2"} {
		row := run("oneline-rc-echo-a222-masked.txt", expected)
		if row.Status != "fail" || !strings.Contains(row.Detail, ansible.MaskPlaceholder) || !strings.Contains(row.Detail, "ansible-core 2.19") {
			t.Errorf("masked, Expected %s: %+v, want fail that names the placeholder and says what to do", expected, row)
		}
	}
}

// --probe shows what verify sees, so it refuses the same output the same way.
func TestProbeDoesNotPassAMaskedEchoedRC(t *testing.T) {
	tool := &VerifySpecTool{Inventory: "inventory.yml", Host: "h1"}
	fakeAdHocAnsible(t, "oneline-rc-echo-a222-masked.txt")
	res := tool.Probe(context.Background(), "sh -c 'exit 2'; echo $?", "0", "h1", 5)
	if res.Pass || !strings.Contains(res.Verdict, ansible.MaskPlaceholder) {
		t.Fatalf("Probe = %+v, want not pass, with a verdict that names the placeholder", res)
	}
	fakeAdHocAnsible(t, "oneline-rc-echo-a219.txt")
	if res := tool.Probe(context.Background(), "sh -c 'exit 2'; echo $?", "2", "h1", 5); !res.Pass {
		t.Fatalf("the unmasked twin: Probe = %+v, want pass", res)
	}
}

// A placeholder that is only outside the fields a row reads (the timestamps and ids of the JSON
// document, the deprecation warning of the one-line run) does not make the row unreadable: the
// vault value is a 2 in a date there, and the row's own echo is the real 0.
func TestMaskedTextOutsideTheRowsOutputIsNotARefusal(t *testing.T) {
	doc := strings.Replace(maskedVerifyFixture(t, "json-rc-echo-a222-masked.json"), `"stdout": "$REDACTED$"`, `"stdout": "0"`, 1)
	doc = strings.Replace(doc, `"$REDACTED$"
`, `"0"
`, 1)
	tool := &VerifySpecTool{
		Inventory: "inventory.yml",
		runJSON: func(context.Context, []string, int) ansibleJSONInvocation {
			return ansibleJSONInvocation{Stdout: doc}
		},
	}
	rows := tool.runAnsiblePerHost(context.Background(), echoedRCRow("0"), []string{"h1"}, 5, 1, nil)
	if len(rows) != 1 || rows[0].Status != "pass" {
		t.Fatalf("rows = %+v, want pass: the echoed 0 is in the document, the placeholders are in its dates", rows)
	}
}

package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/spec"
)

// C13 of docs/verification/wazuh-manager-migrate-hotfix.md reads the agents that were Active on A out of the
// result marker. A marker whose list is legitimately empty (no agent was Active when A stopped) has nothing to wait
// for and must pass; a marker without the field, with a field of another shape, or with an id that is not a number
// must fail. The row is run through the real local verifier (VerifySpecTool.Probe, the pipeline `pilot verify
// --local` uses), with the marker path pointed at a temp file and a fake docker/sleep, so the matcher itself is
// what is judged: its Expected stays 0.

const migrateMarkerPath = "/var/backups/pilot/wazuh/migration-result.json"

func migrateC13Command(t *testing.T) string {
	t.Helper()
	parsed, err := spec.Parse("../../docs/verification/wazuh-manager-migrate-hotfix.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range parsed.Rows {
		if row.ID == "C13" {
			if row.Expected != "0" {
				t.Fatalf("C13 Expected = %q: the acceptance contract is 0 and a matcher fix must not move it", row.Expected)
			}
			if !strings.Contains(row.Command, migrateMarkerPath) {
				t.Fatalf("C13 no longer reads %s", migrateMarkerPath)
			}
			return row.Command
		}
	}
	t.Fatal("the spec has no C13")
	return ""
}

func TestVerifyLocal_MigrateC13ReadsTheActiveAgentList(t *testing.T) {
	command := migrateC13Command(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// A manager that reports agent 001 and 002 Active and 003 Disconnected; sleep must not make the row wait 120 s.
	fakes := map[string]string{
		"docker": "#!/bin/sh\nfor a in \"$@\"; do last=$a; done\ncase \"$last\" in 003) echo 'Status:               Disconnected';; *) echo 'Status:               Active';; esac\n",
		"sleep":  "#!/bin/sh\nexit 0\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	marker := filepath.Join(dir, "migration-result.json")
	local := strings.ReplaceAll(command, migrateMarkerPath, marker)
	if local == command {
		t.Fatal("the marker path was not found in the command")
	}
	write := func(body string) {
		if err := os.WriteFile(marker, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marked := func(role, ids string) string {
		body := "{\n  \"agent_count\": 3,\n  \"role\": \"" + role + "\""
		if ids != "" {
			body += ",\n  " + ids
		}
		return body + "\n}\n"
	}
	cases := []struct {
		name string
		body string
		pass bool
	}{
		{"agents that are all Active pass", marked("target", `"active_agent_ids": ["001", "002"]`), true},
		{"one agent that never becomes Active fails", marked("target", `"active_agent_ids": ["001", "003"]`), false},
		{"an empty list has nothing to wait for and passes", marked("target", `"active_agent_ids": []`), true},
		{"a missing field fails", marked("target", ``), false},
		{"a field that is not a list fails", marked("target", `"active_agent_ids": "001"`), false},
		{"an id that is not a number fails", marked("target", `"active_agent_ids": ["001", "abc"]`), false},
		{"an id with a shell metacharacter fails", marked("target", `"active_agent_ids": ["001;touch x"]`), false},
		{"the source side has nothing to check and passes", marked("source", ``), true},
		{"no marker role fails", "{\n  \"active_agent_ids\": []\n}\n", false},
	}
	tool := &VerifySpecTool{LocalOnly: true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.body)
			pr := tool.Probe(context.Background(), local, "0", "", 60)
			if pr.Pass != tc.pass {
				t.Errorf("pass = %v, want %v (rc=%d raw=%q verdict=%q)", pr.Pass, tc.pass, pr.RC, pr.Raw, pr.Verdict)
			}
		})
	}
	// No marker file at all is not a pass either.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if pr := tool.Probe(context.Background(), local, "0", "", 60); pr.Pass {
		t.Errorf("a missing marker passed (raw=%q verdict=%q)", pr.Raw, pr.Verdict)
	}
}

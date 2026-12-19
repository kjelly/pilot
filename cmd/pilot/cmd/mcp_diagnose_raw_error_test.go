package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A run that fails as a whole (Ansible's own failure, which carries the
// controller's stderr: paths, its configuration) is reported to the client by
// its closed kind and nothing the run said. The local tool is not changed and
// still reports the text, which the control shows.
func TestRawRunErrorFieldNeverCarriesAnsibleStderr(t *testing.T) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	sentinel := "/srv/deploy-" + hex.EncodeToString(b[:]) + "/ansible.cfg"
	cases := []struct {
		name string
		err  error
		kind string
	}{
		{"an ansible failure", fmt.Errorf("ansible produced no valid callback (exit 4): ERROR! the config file %s is not readable", sentinel), rawgrant.ErrKindRunError},
		{"a step that ran out of time", fmt.Errorf("ansible diagnose step timed out after 20s: %w: %s", context.DeadlineExceeded, sentinel), rawgrant.ErrKindTimeout},
		{"a runner that could not start", errors.New("fork/exec " + sentinel + ": no such file or directory"), rawgrant.ErrKindRunError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := func(context.Context, []string, int) (string, int, error) { return "", 4, tc.err }
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner)), "web1", "id")
			if got.result.IsError {
				t.Fatalf("call refused: %+v", got.err)
			}
			wire, err := json.Marshal(got.result)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(wire), sentinel) || strings.Contains(string(wire), "ansible.cfg") {
				t.Fatalf("the response carries what Ansible said on the deploy node: %s", wire)
			}
			if got.out.Error != rawRunErrorText(tc.kind) || got.out.Outcome != "unknown" {
				t.Fatalf("error = %q, outcome = %q, want %q", got.out.Error, got.out.Outcome, rawRunErrorText(tc.kind))
			}
			// The trail records the same closed kind.
			end := r.lastEvent(rawgrant.EventCallEnd)
			if end == nil || end.Result == nil || end.Result.ErrorKind != tc.kind {
				t.Fatalf("call_end = %+v, want error kind %s", end, tc.kind)
			}
			if hits := filesContaining(t, sentinel, r.data); len(hits) != 0 {
				t.Fatalf("the data directory carries the run's text: %v", hits)
			}

			// The control: the local tool reports the run's text as it always did.
			requireRealAnsible(t)
			inv := writeDiagnoseFixtureInventory(t)
			opts := baseDiagnoseOpts(t, inv, runner)
			opts.IdentityRunner = func(_ context.Context, args []string, _ int) (string, int, error) {
				return diagnoseOKDoc(t, args[0], 0, "operator\n"), 0, nil
			}
			server := mcp.NewServer(&mcp.Implementation{Name: "local", Version: "1"}, nil)
			registerDiagnoseRunTool(server, opts)
			local, err := connectDiagnoseTestServer(t, server).CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_diagnose_run", Arguments: map[string]any{"host": "web1", "command": "id"}})
			if err != nil || local.IsError {
				t.Fatalf("the local tool: %v, %+v", err, local)
			}
			if out := decodeStructured[diagnoseRunOutput](t, local); !strings.Contains(out.Error, sentinel) {
				t.Fatalf("the local tool's error = %q: it no longer reports the run's text, so this test no longer shows the controlled tool differs", out.Error)
			}
		})
	}
}

// A result that is not a failure of the run keeps its own words: what the
// managed host's command module said is the client's to read.
func TestRawRunKeepsWhatTheManagedHostSaid(t *testing.T) {
	r := newRawCmdRig(t)
	doc := diagnoseDocWithStderr(t, "web1", 3, "partial output", "the host's own stderr")
	runner := &recordingRunner{reply: replyDoc(t, doc)}
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "false")
	if got.result.IsError || got.out.Stdout != "partial output" || got.out.Stderr != "the host's own stderr" || got.out.Error != "" || got.out.RC != 3 {
		t.Fatalf("response = %+v", got.out)
	}
}

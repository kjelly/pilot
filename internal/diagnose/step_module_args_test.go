package diagnose

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/networkcheck"
)

// StepModuleArgs is the one function that turns a Step into the value Ansible
// is given for -a (issue #633). Its output is data: the text of the command or
// the elements of the argument vector, marked __ansible_unsafe, so that the
// deploy node reads none of it as a template, a key=value option or a JSON
// object.

func TestStepModuleArgsExactShapes(t *testing.T) {
	cases := []struct {
		name string
		step Step
		want string
	}{
		{"a command", Step{Module: "command", Command: "systemctl is-active nginx"}, `{"_raw_params":{"__ansible_unsafe":"systemctl is-active nginx"}}`},
		{"a shell step", Step{Module: "shell", Command: "ps aux | head"}, `{"_raw_params":{"__ansible_unsafe":"ps aux | head"}}`},
		{"a command Jinja would evaluate", Step{Module: "command", Command: "echo {{ 1 + 1 }}"}, `{"_raw_params":{"__ansible_unsafe":"echo {{ 1 + 1 }}"}}`},
		{"an argument vector", ArgvStep("q", "d", "curl", "-sS", "--data-urlencode", `query={a="b"} | line_format "{{.msg}}"`),
			`{"argv":[{"__ansible_unsafe":"curl"},{"__ansible_unsafe":"-sS"},{"__ansible_unsafe":"--data-urlencode"},{"__ansible_unsafe":"query={a=\"b\"} | line_format \"{{.msg}}\""}],"expand_argument_vars":false}`},
		{"an argument that is a variable reference", ArgvStep("q", "d", "echo", "$HOME", "~/x", "${PATH}"),
			`{"argv":[{"__ansible_unsafe":"echo"},{"__ansible_unsafe":"$HOME"},{"__ansible_unsafe":"~/x"},{"__ansible_unsafe":"${PATH}"}],"expand_argument_vars":false}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StepModuleArgs(tc.step)
			if err != nil {
				t.Fatalf("StepModuleArgs: %v", err)
			}
			if got != tc.want {
				t.Fatalf("StepModuleArgs =\n  %s\nwant\n  %s", got, tc.want)
			}
			decoded, ok := DecodeLiteralModuleArgs(got)
			if !ok {
				t.Fatalf("the output does not decode: %s", got)
			}
			if tc.step.Argv != nil {
				if strings.Join(decoded.Argv, "\x00") != strings.Join(tc.step.Argv, "\x00") {
					t.Fatalf("decoded argv %q, want %q", decoded.Argv, tc.step.Argv)
				}
			} else if decoded.Command != tc.step.Command {
				t.Fatalf("decoded command %q, want %q", decoded.Command, tc.step.Command)
			}
		})
	}
}

func TestStepModuleArgsRefusals(t *testing.T) {
	long := strings.Repeat("a", MaxLiteralCommandBytes)
	cases := []struct {
		name string
		step Step
		kind LiteralCommandKind
	}{
		{"a module that reads the text as something else", Step{Module: "raw", Command: "true"}, LiteralCommandEncoding},
		{"a module that is a template-bearing one", Step{Module: "ansible.builtin.shell", Command: "true"}, LiteralCommandEncoding},
		{"an empty command", Step{Module: "command", Command: ""}, LiteralCommandEmpty},
		{"a NUL in a command", Step{Module: "command", Command: "a\x00b"}, LiteralCommandNUL},
		{"an empty argument vector with a display text", Step{Module: "command", Command: "x", Argv: []string{}}, LiteralCommandEncoding},
		{"an argument vector for the shell module", Step{Module: "shell", Argv: []string{"true"}}, LiteralCommandEncoding},
		{"a blank first element", Step{Module: "command", Argv: []string{" ", "x"}}, LiteralCommandEmpty},
		{"a NUL in an element", Step{Module: "command", Argv: []string{"echo", "a\x00"}}, LiteralCommandNUL},
		{"an element that is not UTF-8", Step{Module: "command", Argv: []string{"echo", "\xff"}}, LiteralCommandNotUTF8},
		{"elements that are too long together", Step{Module: "command", Argv: []string{"echo", long, "b"}}, LiteralCommandTooLong},
		{"a display text that is not the vector's", Step{Module: "command", Command: "echo other", Argv: []string{"echo", "x"}}, LiteralCommandEncoding},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StepModuleArgs(tc.step)
			var lce *LiteralCommandError
			if !errors.As(err, &lce) || lce.Kind != tc.kind || got != "" {
				t.Fatalf("StepModuleArgs = %q, %v; want a %s refusal and no argument", got, err, tc.kind)
			}
			for _, part := range []string{"echo", "\xff"} {
				if strings.Contains(err.Error(), part) {
					t.Fatalf("the refusal repeats part of the step (%q): %q", part, err.Error())
				}
			}
		})
	}
}

// The decoder takes exactly what the encoder writes and nothing else: this is
// what the runner of every production step checks before Ansible is started.
func TestDecodeLiteralModuleArgsAcceptsOnlyTheEncodersShapes(t *testing.T) {
	refused := []string{
		``,
		`echo hi`,
		`echo {{ 1 + 1 }}`,
		`chdir=/ pwd`,
		`{"_raw_params":"echo hi"}`,
		`{"_raw_params":{"__ansible_unsafe":"echo hi"},"chdir":"/"}`,
		`{"_raw_params":{"__ansible_unsafe":"echo hi"}} `,
		` {"_raw_params":{"__ansible_unsafe":"echo hi"}}`,
		`{"_raw_params":{"__ansible_unsafe":"echo hi","x":1}}`,
		`{"argv":["echo","hi"]}`,
		`{"argv":[{"__ansible_unsafe":"echo"}]}`,
		`{"argv":[{"__ansible_unsafe":"echo"}],"expand_argument_vars":true}`,
		`{"argv":[{"__ansible_unsafe":"echo"}],"expand_argument_vars":false,"chdir":"/"}`,
		`{"argv":[],"expand_argument_vars":false}`,
		`{"_raw_params":{"__ansible_unsafe":"echo hi"},"argv":[{"__ansible_unsafe":"echo"}]}`,
		`{"_raw_params":{"__ansible_unsafe":"a&b"}}` + "\n",
		`{"_raw_params":{"__ansible_unsafe":"a\u0026b"}}`,
	}
	for _, arg := range refused {
		if got, ok := DecodeLiteralModuleArgs(arg); ok {
			t.Errorf("DecodeLiteralModuleArgs(%q) = %+v, want a refusal", arg, got)
		}
	}
	if text, ok := LiteralModuleArgsText(`{"_raw_params":{"__ansible_unsafe":"echo hi"}}`); !ok || text != "echo hi" {
		t.Errorf("LiteralModuleArgsText of the encoder's own shape = %q, %v", text, ok)
	}
}

// RunSteps applies StepModuleArgs to every step: no Step reaches the runner as
// anything but a literal argument, and a Step that cannot be encoded is not run.
func TestRunStepsHandsTheRunnerOnlyLiteralArguments(t *testing.T) {
	var seen []string
	runner := func(_ context.Context, args []string, _ int) (string, int, error) {
		if err := requireLiteral(args); err != nil {
			t.Errorf("the runner was handed %q: %v", args, err)
		}
		seen = append(seen, args[len(args)-1])
		return `{"plays":[{"tasks":[{"hosts":{"web1":{"rc":0,"stdout":"ok"}}}]}]}`, 0, nil
	}
	steps := []Step{
		{ID: "a", Module: "command", Command: "echo {{ lookup('pipe','id') }}"},
		{ID: "b", Module: "shell", Command: "echo {# x #}"},
		ArgvStep("c", "d", "curl", "-sS", "--data-urlencode", `query={a="b"}`),
		{ID: "bad", Module: "command", Command: "a\x00b"},
		{ID: "d", Module: "raw", Command: "true"},
	}
	results := RunSteps(context.Background(), runner, "inv.yml", "web1", steps, 5*time.Second)
	if len(results) != len(steps) {
		t.Fatalf("got %d results for %d steps", len(results), len(steps))
	}
	if len(seen) != 3 {
		t.Fatalf("the runner was called %d times, want 3 (the steps that cannot be encoded are not run)", len(seen))
	}
	for _, i := range []int{3, 4} {
		var lce *LiteralCommandError
		if !errors.As(results[i].Result.RunErr, &lce) {
			t.Fatalf("step %s: RunErr = %v, want a *LiteralCommandError", results[i].Step.ID, results[i].Result.RunErr)
		}
	}
}

func requireLiteral(args []string) error {
	var arg string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-a" {
			if arg != "" {
				return errors.New("two -a arguments")
			}
			arg = args[i+1]
		}
	}
	if _, ok := DecodeLiteralModuleArgs(arg); !ok {
		return errors.New("-a is not a literal module argument")
	}
	return nil
}

// CheckClientText and PrecheckSteps give a fixed refusal that names the field
// and never repeats the value.
func TestClientTextRefusalsNameTheFieldAndNeverRepeatTheValue(t *testing.T) {
	secret := "TOP-SECRET-VALUE"
	cases := []struct {
		field, text, want string
	}{
		{"query", "", "query is not accepted: the value is empty"},
		{"query", secret + "\x00", "query is not accepted: the value holds a NUL byte"},
		{"search", secret + "\xff", "search is not accepted: the value is not valid UTF-8"},
		{"query", secret + strings.Repeat("a", MaxLiteralCommandBytes), "query is not accepted: the value is longer than 16384 bytes"},
	}
	for _, tc := range cases {
		err := CheckClientText(tc.field, tc.text)
		if err == nil || err.Error() != tc.want || strings.Contains(err.Error(), secret) {
			t.Errorf("CheckClientText(%q) = %v, want %q", tc.field, err, tc.want)
		}
	}
	if err := CheckClientText("query", `{a="b"} | line_format "{{.msg}}"`); err != nil {
		t.Errorf("a LogQL query was refused: %v", err)
	}
	if err := CheckOptionalClientText("direction", ""); err != nil {
		t.Errorf("an empty optional field was refused: %v", err)
	}
	if err := CheckOptionalClientText("direction", "a\x00"); err == nil {
		t.Error("a NUL in an optional field was accepted")
	}
	steps := []Step{ArgvStep("q", "d", "curl", secret+"\x00")}
	if err := PrecheckSteps("query", steps); err == nil || strings.Contains(err.Error(), secret) || !strings.HasPrefix(err.Error(), "query is not accepted: ") {
		t.Errorf("PrecheckSteps = %v, want a fixed refusal naming query", err)
	}
	if err := PrecheckSteps("query", []Step{ArgvStep("q", "d", "curl", "x")}); err != nil {
		t.Errorf("PrecheckSteps of a good step: %v", err)
	}
}

// A host name goes to ansible as its pattern and into the display of every
// step: what could be read as Jinja, an option, an inventory file reference or
// a control character is refused. An IPv6 zone identifier is a valid name.
func TestValidateHostRefusesWhatAnsibleOrAShellWouldReadAsSomethingElse(t *testing.T) {
	for _, host := range []string{"{{x}}", "a{b", "a}b", "{% x %}", "{#c#}", "a#b", "#x", "-x", "--help", "@file", "a\x01b", "a\nb", "a\xffb", "a b", "a&b", "a,b", "a:b:c:d", "a*b", "a?b", "a[b", "a!b", ""} {
		if err := checkHostName(t, host); err == nil {
			t.Errorf("host %q was accepted", host)
		}
	}
	for _, host := range []string{"web1", "web-1.example.test", "10.0.0.1", "db_1", "fe80::1%eth0"} {
		if err := checkHostName(t, host); err != nil {
			t.Errorf("host %q was refused: %v", host, err)
		}
	}
}

// checkHostName validates host against an inventory that lists it as a host,
// so that only the name's own shape decides.
func checkHostName(t *testing.T, host string) error {
	t.Helper()
	resolved := networkcheck.ResolvedInventory{
		GroupHosts: map[string][]string{"pool": {host}},
		HostVars:   map[string]map[string]any{host: {}},
	}
	return ValidateHost(resolved, host)
}

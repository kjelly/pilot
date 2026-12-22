// mcp_diagnose_raw_remote.go is pilot_diagnose_run as a raw pilot-mcp session
// serves it: the same command runner `pilot mcp serve --enable-diagnose-raw`
// has, behind the deploy node's raw gate (internal/mcpremote/rawgrant). Every
// call is authorized again from the grant on disk and recorded as call_start
// before the command runs, and as call_end after it, by the gate; a call whose
// start cannot be recorded never runs.
//
// It differs from the local tool where the local tool's evidence would defeat
// the gate's promise that the trail holds no command output: it writes no
// diagnose evidence (that record carries stdout and stderr), runs no extra
// `id -un` probe (the identity is what the inventory configures, recorded by
// the gate), and reports the call's trail status in the response. The command
// runs through realDiagnoseAdHocRunner, which keeps the result out of
// ansible.log (issue #632). The response to the client may carry the (redacted,
// bounded) output; nothing on the deploy node does.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// remoteDiagnoseStepTimeout is how long one ad-hoc step of a remote session
// may take, and how long one inventory resolution may take.
const remoteDiagnoseStepTimeout = 20 * time.Second

// diagnoseRawGate is the part of *rawgrant.Gate the controlled
// pilot_diagnose_run needs.
type diagnoseRawGate interface {
	// BeginCall authorizes and records the start of one command.
	BeginCall(ctx context.Context, req rawgrant.CallRequest) (*rawgrant.Call, error)
	// NotAfter is when the grant ends; no command outlives it.
	NotAfter() time.Time
}

// rawGateIsNil reports a gate that is nil or a typed nil pointer: either must
// fail closed.
func rawGateIsNil(g diagnoseRawGate) bool {
	if g == nil {
		return true
	}
	v := reflect.ValueOf(g)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// registerDiagnoseRunToolGated adds the controlled pilot_diagnose_run.
func registerDiagnoseRunToolGated(server *mcp.Server, opts diagnoseMCPToolsOptions, gate diagnoseRawGate) {
	addRecoveredTool(server, &mcp.Tool{
		Name:        "pilot_diagnose_run",
		Description: "run a caller-supplied command against one real inventory host via ansible's `command` module, as the Ansible account (and with become, if the inventory configures it). The command is passed to Ansible as data, exactly as written: the host's command module splits it into an argument vector the way Python's shlex.split does (quotes group words) and execs it — there is no shell, so pipes, redirects, `;`/`&&`, `$(...)`, backquotes and globs do nothing, and key=value words such as chdir= or stdin= are ordinary arguments, not options (use `env -C <dir> cmd` to change directory). Nothing in the command is evaluated on the deploy node, so `docker ps --format '{{.Names}}'` works as written. The command module on the host still expands `$NAME`, `${NAME}`, a leading `~` and a leading `~user` in an argument from the remote account's environment and user database. A command is refused (command_refused, nothing is run) only when it is longer than 16384 bytes, holds a NUL byte or is not valid UTF-8; an empty or all-whitespace command is rejected earlier as invalid_param (nothing is run, nothing is recorded). UNLIKE pilot_diagnose_sudo/pilot_diagnose_dns this is NOT a fixed read-only allow-list: it runs anything the connecting ansible_user (and become, if the inventory configures it) is permitted to run, including commands that mutate the target. Only available in a raw pilot-mcp session, which a signed one-use grant authorized for specific hosts and a limited time. Every call is checked against that grant again and recorded on the deploy node before it runs (a redacted summary of the command and its outcome, never its output); a call that cannot be recorded does not run. Do not put secrets on the command line. Prefer pilot_diagnose_sudo/pilot_diagnose_dns when they already answer the question.",
	}, diagnoseRunRawHandler(opts, gate))
}

// diagnoseRawRunInput is the controlled tool's input. It is not
// diagnoseRunInput, the local tool's, because what the command field says
// differs: the controlled tool passes the command to Ansible as data
// (diagnose.LiteralCommandArgs, through rawgrant.Call.ModuleArgs) and refuses
// only what cannot be carried that way, and the schema is where an agent reads
// that.
type diagnoseRawRunInput struct {
	Host    string `json:"host" jsonschema:"exact inventory hostname — must be an exact ansible-inventory key, never a pattern/group/wildcard, and one of the hosts the session's grant names"`
	Command string `json:"command" jsonschema:"command and its arguments, run by ansible's command module and passed as data, exactly as written: split like Python's shlex.split and exec'd on the host with no shell, so pipes, redirects, chaining, $(...) and globs do nothing, key=value words such as chdir= are ordinary arguments, and {{ }} or backslash escapes are not evaluated on the deploy node; the host expands $NAME, ${NAME}, a leading ~ and a leading ~user in an argument. Not run: an empty or all-whitespace command (invalid_param), more than 16384 bytes, a NUL byte, or text that is not valid UTF-8 (the last three are command_refused)"`
}

// diagnoseRawRunOutput is the response of a controlled call. It has no
// audit_directory: the trail is on the deploy node and not the agent's to read.
type diagnoseRawRunOutput struct {
	diagnoseAuditStatus
	// RawCallID is the call_id of this call's events in the deploy node's trail.
	RawCallID string `json:"raw_call_id"`
	Host      string `json:"host"`
	// ConfiguredRemoteUser and ConfiguredBecome are what the inventory sets for
	// the host (an empty user means Ansible's default): the identity the
	// command runs as is not probed.
	ConfiguredRemoteUser string `json:"configured_remote_user,omitempty"`
	ConfiguredBecome     bool   `json:"configured_become"`
	ResolvedAddr         string `json:"resolved_addr,omitempty"`
	Command              string `json:"command"`
	RC                   int    `json:"rc"`
	RCKnown              bool   `json:"rc_known"`
	Stdout               string `json:"stdout,omitempty"`
	Stderr               string `json:"stderr,omitempty"`
	Message              string `json:"message,omitempty"`
	ModuleStdout         string `json:"module_stdout,omitempty"`
	ModuleStderr         string `json:"module_stderr,omitempty"`
	ModuleFailed         bool   `json:"module_failed,omitempty"`
	CommandStartFailed   bool   `json:"command_start_failed,omitempty"`
	LauncherRC           int    `json:"launcher_rc"`
	LauncherRCKnown      bool   `json:"launcher_rc_known"`
	Failed               bool   `json:"failed,omitempty"`
	Outcome              string `json:"outcome"`
	Unreachable          bool   `json:"unreachable,omitempty"`
	Error                string `json:"error,omitempty"`
}

// rawCallRefusal is the tool error for a call the gate did not begin. The
// command was not run.
func rawCallRefusal(err error) *mcp.CallToolResult {
	var deny *rawgrant.DenyError
	var audit *rawgrant.AuditError
	switch {
	case errors.As(err, &deny):
		failure := mcpToolError{Code: mcpErrRawNotAuthorized, Message: deny.Error() + " (the command was not run)"}
		if deny.AuditErr != nil {
			failure.AuditStatus, failure.AuditError = "failed", deny.AuditErr.Error()
		}
		return toolErrorResult(failure)
	case errors.As(err, &audit):
		return toolErrorResult(mcpToolError{Code: mcpErrRecordingFailed, Message: audit.Error() + ": the call was not recorded, so the command was not run", AuditStatus: "failed", AuditError: audit.Error()})
	case errors.Is(err, rawgrant.ErrClosed):
		return toolErrorResult(mcpToolError{Code: mcpErrRawNotAuthorized, Message: "the raw session has ended (the command was not run)"})
	default:
		return toolErrorResult(mcpToolError{Code: mcpErrInternal, Message: fmt.Sprintf("raw gate: %v (the command was not run)", err)})
	}
}

// rawRunErrorText is the error a controlled call reports when the ansible run
// itself failed: the closed kind the trail records, and nothing the run said.
func rawRunErrorText(kind string) string {
	return fmt.Sprintf("the ansible run did not complete (%s); the deploy node's diagnostics are not returned by this tool", kind)
}

// rawCallResult maps what a step returned to what the trail records: sizes
// and a closed set of outcomes, never text. requestErr is the request
// context's error at the end of the call.
func rawCallResult(res diagnose.AdHocResult, requestErr error) rawgrant.CallResult {
	rcKnown := res.RCKnown && !res.ModuleFailed && !res.CommandStartFailed
	outcome, kind := rawgrant.ClassifyOutcome(rawgrant.ClassifyInput{
		RunErr: res.RunErr, RequestErr: requestErr, Unreachable: res.Unreachable, RC: res.RC, RCKnown: rcKnown,
	})
	// Ansible's own wrapper failing, or reporting failure for a command that
	// exited 0, is a result no exit status describes.
	wrapperFailed := res.ModuleFailed || res.CommandStartFailed || (res.Failed && rcKnown && res.RC == 0)
	if wrapperFailed && (outcome == rawgrant.OutcomeCompleted || outcome == rawgrant.OutcomeUnknown) {
		outcome, kind = rawgrant.OutcomeUnknown, rawgrant.ErrKindModuleFailed
	}
	rc := res.RC
	if !rcKnown {
		rc = 0
	}
	return rawgrant.CallResult{
		Outcome: outcome, RC: rc, RCKnown: rcKnown,
		StdoutBytes: len(res.Stdout) + len(res.ModuleStdout), StderrBytes: len(res.Stderr) + len(res.ModuleStderr),
		ErrorKind: kind,
	}
}

func diagnoseRunRawHandler(opts diagnoseMCPToolsOptions, gate diagnoseRawGate) mcp.ToolHandlerFor[diagnoseRawRunInput, diagnoseRawRunOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in diagnoseRawRunInput) (*mcp.CallToolResult, diagnoseRawRunOutput, error) {
		if strings.TrimSpace(in.Command) == "" {
			return toolErrorResult(mcpToolError{Code: mcpErrInvalidParam, Message: "command must not be empty"}), diagnoseRawRunOutput{}, nil
		}
		requestCtx := ctx
		if opts.StepTimeout <= 0 {
			opts.StepTimeout = remoteDiagnoseStepTimeout
		}

		// Authorization and the recording of the start come first, and are the
		// only way to the runner below: nothing here reaches a host until
		// BeginCall has returned a call whose call_start is on disk. The host
		// is checked by the gate (an exact inventory host, in the grant, over
		// ssh) against the inventory as it is now.
		call, err := gate.BeginCall(ctx, rawgrant.CallRequest{Host: in.Host, Command: in.Command, MCPClient: mcpClientString(req)})
		if err != nil {
			return rawCallRefusal(err), diagnoseRawRunOutput{}, nil
		}
		ended := false
		defer func() {
			// A panic below must not leave the call open: the trail would
			// show a command that never finished.
			if !ended {
				_ = call.End(rawgrant.CallResult{Outcome: rawgrant.OutcomeUnknown, ErrorKind: rawgrant.ErrKindRunError})
			}
		}()

		// No command outlives its grant.
		execCtx, cancel := context.WithDeadline(ctx, gate.NotAfter())
		defer cancel()
		execCtx = withDeployAnsibleRuntime(execCtx, scopedDiagnoseAnsibleRuntime(opts.AnsibleRuntime))
		runner := opts.AdHocRunner
		if runner == nil {
			runner = realDiagnoseAdHocRunner()
		}
		// The step carries the command the gate approved. RunSteps turns it into
		// the literal module argument (diagnose.StepModuleArgs, the one encoder
		// of every step), and that argument must be the very one the gate built
		// for this call (call.ModuleArgs): the command is encoded once, by one
		// function, and what runs is what the gate authorized and recorded. A
		// difference is a defect, and the call does not run.
		step := diagnose.Step{ID: "run", Description: "caller-supplied command", Module: "command", Command: in.Command}
		var result diagnose.AdHocResult
		if moduleArgs, encodeErr := diagnose.StepModuleArgs(step); encodeErr != nil || moduleArgs != call.ModuleArgs {
			result = diagnose.AdHocResult{RunErr: &diagnose.LiteralCommandError{Kind: diagnose.LiteralCommandEncoding}}
		} else {
			result = diagnose.RunSteps(execCtx, runner, opts.Inventory, in.Host, []diagnose.Step{step}, opts.StepTimeout)[0].Result
		}

		ended = true
		status := diagnoseAuditStatus{AuditStatus: "persisted"}
		callResult := rawCallResult(result, requestCtx.Err())
		if endErr := call.End(callResult); endErr != nil {
			status = diagnoseAuditStatus{AuditStatus: "incomplete", AuditError: endErr.Error()}
		}

		ev := commandEvidence(result)
		if result.RunErr != nil {
			// What the run's error says is Ansible's own stderr on the deploy node
			// (paths, its configuration, what it was started with): the tool says
			// only how the run ended, in the closed words the trail uses.
			ev.Error = rawRunErrorText(callResult.ErrorKind)
		}
		status.Redacted, status.Truncated = ev.Redacted, ev.Truncated
		out := diagnoseRawRunOutput{
			diagnoseAuditStatus: status,
			RawCallID:           call.ID, Host: in.Host, ResolvedAddr: call.Authorized.Host.ResolvedAddr,
			ConfiguredRemoteUser: call.Authorized.Host.RemoteUser, ConfiguredBecome: call.Authorized.Host.Become,
			Command: in.Command, RC: ev.RC, RCKnown: ev.RCKnown, Outcome: ev.Outcome,
			Stdout: ev.Stdout, Stderr: ev.Stderr, Message: ev.Message,
			ModuleStdout: ev.ModuleStdout, ModuleStderr: ev.ModuleStderr,
			ModuleFailed: ev.ModuleFailed, CommandStartFailed: ev.CommandStartFailed,
			LauncherRC: ev.LauncherRC, LauncherRCKnown: ev.LauncherRCKnown,
			Failed: ev.Failed, Unreachable: ev.Unreachable, Error: ev.Error,
		}
		safe, err := sanitizeDiagnoseOutput(out)
		if err != nil {
			return nil, out, err
		}
		return nil, safe, nil
	}
}

// rawAnsibleVersion is mcpremote.Config.AnsibleVersion: the first line
// `ansible --version` prints on this deploy node, run with the same Ansible
// runtime the session's commands use. The gate refuses a series that raw does
// not support (rawgrant.Config.AnsibleVersion), so a failure here is returned
// as it is and refuses the session as well.
func rawAnsibleVersion(ctx context.Context) (string, error) {
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return "", fmt.Errorf("prepare ansible runtime: %w", err)
	}
	ctx, cancel := context.WithTimeout(withDeployAnsibleRuntime(ctx, runtime), remoteDiagnoseStepTimeout)
	defer cancel()
	out, err := deployAnsibleCommand(ctx, "ansible", "--version").Output()
	if err != nil {
		return "", fmt.Errorf("run ansible --version: %w", err)
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line, nil
}

// rawInventoryResolver answers the raw gate's questions about a host from the
// session's generated inventory, by asking ansible-inventory again every time:
// the gate never holds an answer from before the call.
type rawInventoryResolver struct {
	inventory string
	timeout   time.Duration
	runtime   deployAnsibleRuntime
}

// newRawInventoryResolver is mcpremote.Config.NewHostResolver.
func newRawInventoryResolver(inventory string) (rawgrant.HostResolver, error) {
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return nil, fmt.Errorf("prepare ansible runtime: %w", err)
	}
	return &rawInventoryResolver{inventory: inventory, timeout: remoteDiagnoseStepTimeout, runtime: runtime}, nil
}

// ResolveHost implements rawgrant.HostResolver. A name that is not exactly one
// inventory host (diagnose.ValidateHost: an unambiguous name Ansible would
// not expand to a group or pattern) is rawgrant.ErrHostNotInInventory. Other
// failures (ansible-inventory itself) are returned as they are, and the gate
// refuses the call on them. The inventory is only read: a raw call never
// regenerates it from hosts.yml.
func (r *rawInventoryResolver) ResolveHost(ctx context.Context, host string) (rawgrant.HostInfo, error) {
	ctx = withDeployAnsibleRuntime(ctx, scopedDiagnoseAnsibleRuntime(r.runtime))
	resolved, err := resolveDiagnoseInventoryReadOnly(ctx, diagnoseMCPToolsOptions{Inventory: r.inventory, StepTimeout: r.timeout, AnsibleRuntime: r.runtime})
	if err != nil {
		return rawgrant.HostInfo{}, fmt.Errorf("resolve the inventory: %w", err)
	}
	if err := diagnose.ValidateHost(resolved, host); err != nil {
		return rawgrant.HostInfo{}, rawgrant.ErrHostNotInInventory
	}
	vars := resolved.HostVars[host]
	// A variable that is read by name may be the one that is missing: the
	// gate reads an absent ansible_connection as ssh. A host entry with a
	// masked variable name is not read at all (the same predicate the deploy
	// snapshot's accessor asks).
	if maskedVariableName(vars) {
		return rawgrant.HostInfo{}, fmt.Errorf("the host entry of %s holds a variable whose name Ansible masked (%s): it cannot be read for a decision", host, ansible.MaskedCause)
	}
	info := rawgrant.HostInfo{
		Connection:   rawConnectionOf(vars),
		ResolvedAddr: resolved.HostAddr(host),
		RemoteUser:   rawStringVar(vars, "ansible_user"),
		Become:       rawAnsibleBool(vars["ansible_become"]),
	}
	return info, nil
}

// rawConnectionOf is the host's effective ansible_connection, with "" only
// when it is not set at all: the gate reads "" as Ansible's default (ssh), so
// a value that is set but empty, or is not a string, must not look unset.
func rawConnectionOf(vars map[string]any) string {
	v, ok := vars["ansible_connection"]
	if !ok {
		return ""
	}
	s, isString := v.(string)
	switch {
	case !isString:
		return fmt.Sprintf("<%T>", v)
	case s == "":
		return "<empty>"
	}
	return s
}

func rawStringVar(vars map[string]any, name string) string {
	s, _, _ := ansibleliteral.StringVar(vars[name])
	return s
}

// rawAnsibleBool mirrors Ansible's `bool` filter for what an inventory holds.
func rawAnsibleBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "yes", "on", "1", "true":
			return true
		}
	case float64:
		return t == 1
	}
	return false
}

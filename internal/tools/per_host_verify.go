package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/spec"
)

// ansibleJSONInvocation is the controller-level result of one isolated
// ansible ad-hoc process. The callback payload, rather than ExitCode, is the
// authority for the remote host result: Ansible returns 2 for a module error
// even when the module's own rc contains the useful evidence.
type ansibleJSONInvocation struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

type ansibleHostLister func(context.Context, string, string) ([]string, error)
type ansibleJSONRunner func(context.Context, []string, int) ansibleJSONInvocation
type ansibleInventoryHostRunner func(context.Context, string, string) (string, string, error)

const defaultPerHostWorkers = 8

// resolveRemoteHosts converts all user-facing host selectors through Ansible
// itself. It deliberately does not parse inventory YAML or Ansible host
// patterns in Go: Ansible's --list-hosts remains the single source of truth.
func (t *VerifySpecTool) resolveRemoteHosts(ctx context.Context, parsed *spec.Spec, host string) (expectedHostResolution, error) {
	list := t.listHosts
	if list == nil {
		list = t.listAnsibleHosts
	}
	inventoryHosts, err := list(ctx, "all", "")
	if err != nil {
		return expectedHostResolution{}, fmt.Errorf("resolve inventory hosts: %w", err)
	}
	selections := make([]hostSelection, 0, 2)
	if host != "" {
		hosts, err := list(ctx, host, "")
		if err != nil {
			return expectedHostResolution{}, fmt.Errorf("resolve --host %q: %w", host, err)
		}
		selections = append(selections, hostSelection{Name: "--host", Provided: true, Hosts: hosts})
	}
	if t.Limit != "" {
		hosts, err := list(ctx, "all", t.Limit)
		if err != nil {
			return expectedHostResolution{}, fmt.Errorf("resolve --limit %q: %w", t.Limit, err)
		}
		selections = append(selections, hostSelection{Name: "--limit", Provided: true, Hosts: hosts})
	}

	specHosts := make([]string, 0, len(parsed.Hosts))
	specTargetsDeclared := parsed.HasTargets()
	if parsed.SchemaVersion == 2 && len(parsed.Roles) > 0 {
		rolePattern := strings.Join(parsed.Roles, ":")
		roleHosts, err := list(ctx, rolePattern, "")
		if err != nil {
			return expectedHostResolution{}, fmt.Errorf("resolve spec target roles %q: %w", rolePattern, err)
		}
		specHosts = roleHosts
		specTargetsDeclared = true
		if parsed.HasTargets() {
			declared := make([]string, 0, len(parsed.Hosts))
			for _, target := range parsed.Hosts {
				declared = append(declared, target.Hostname)
			}
			if !equalHostSets(declared, roleHosts) {
				return expectedHostResolution{}, fmt.Errorf("v2 targets.hosts and targets.roles resolve to different hosts: hosts=%v roles=%v", sortedUniqueHosts(declared), sortedUniqueHosts(roleHosts))
			}
		}
	} else if groups := v1TargetGroups(parsed.Hosts); len(groups) > 0 {
		groupPattern := strings.Join(groups, ":")
		groupHosts, err := list(ctx, groupPattern, "")
		if err != nil {
			return expectedHostResolution{}, fmt.Errorf("resolve spec target groups %q: %w", groupPattern, err)
		}
		specHosts = groupHosts
	} else {
		for _, target := range parsed.Hosts {
			specHosts = append(specHosts, target.Hostname)
		}
	}
	resolution, err := resolveExpectedHosts(expectedHostInput{
		InventoryHosts:      inventoryHosts,
		ExecutionSelections: selections,
		SpecTargetsDeclared: specTargetsDeclared,
		SpecTargetHosts:     specHosts,
	})
	if err != nil {
		return expectedHostResolution{}, err
	}
	return resolution, nil
}

// v1TargetGroups returns explicit role groups from the legacy Targets table.
// Hostnames in portable v1 specs are examples (for example, "site-a"); the
// inventory group is the executable target contract. A default "all" group
// carries no such contract, so those specs retain their literal host scope.
func v1TargetGroups(hosts []spec.Host) []string {
	groups := make([]string, 0, len(hosts))
	for _, target := range hosts {
		group := strings.TrimSpace(target.Group)
		if group == "" || group == "all" {
			return nil
		}
		groups = append(groups, group)
	}
	return sortedUniqueHosts(groups)
}

// listAnsibleHosts asks Ansible to resolve a host pattern against the exact
// inventory that will execute verification. list-hosts emits a stable,
// human-readable inventory subset; parseAnsibleListHosts accepts only that
// shape and fails closed on anything ambiguous.
func (t *VerifySpecTool) listAnsibleHosts(ctx context.Context, pattern, limit string) ([]string, error) {
	args := []string{pattern, "-i", t.Inventory, "--list-hosts"}
	if limit != "" {
		args = append(args, "-l", limit)
	}
	cmd := exec.CommandContext(ctx, "ansible", args...)
	cmd.Env = append(os.Environ(), t.Env...)
	var out []byte
	release, err := ansible.HoldCommandLog(ctx, cmd)
	if err == nil {
		out, err = cmd.CombinedOutput()
		release()
	}
	if err != nil {
		return nil, fmt.Errorf("ansible --list-hosts: %w: %s", err, strings.TrimSpace(string(out)))
	}
	hosts, err := parseAnsibleListHosts(string(out))
	if err != nil {
		return nil, err
	}
	return hosts, nil
}

func (t *VerifySpecTool) resolveHostInputs(ctx context.Context, parsed *spec.Spec, host string) (map[string]string, error) {
	load := t.hostInputs
	if load == nil {
		load = t.listAnsibleHostInputs
	}
	values, err := load(ctx, host)
	if err != nil {
		return nil, err
	}
	declared := make(map[string]spec.Input, len(parsed.Inputs))
	for _, input := range parsed.Inputs {
		declared[input.Name] = input
	}
	resolved := make(map[string]string, len(values)+len(t.Inputs)+len(t.EnvironmentInputs))
	for name, value := range t.EnvironmentInputs {
		input, ok := declared[name]
		if !ok || input.SecretRef != nil {
			continue
		}
		resolved[name] = value
	}
	for name, value := range values {
		input, ok := declared[name]
		if !ok || input.SecretRef != nil {
			continue
		}
		resolved[name] = value
	}
	for name, value := range t.Inputs {
		resolved[name] = value
	}
	if err := spec.ValidateInputValues(parsed.Inputs, resolved); err != nil {
		return nil, err
	}
	return resolved, nil
}

func (t *VerifySpecTool) listAnsibleHostInputs(ctx context.Context, host string) (map[string]string, error) {
	run := t.runInventoryHost
	if run == nil {
		run = t.runAnsibleInventoryHost
	}
	stdout, stderr, err := run(ctx, t.Inventory, host)
	if err != nil {
		return nil, fmt.Errorf("ansible-inventory --host %s: %w: %s", host, err, strings.TrimSpace(stderr))
	}
	var hostVars struct {
		PilotInputs map[string]any `json:"pilot_inputs"`
	}
	if ansible.Masked(stdout) {
		// The listing is written with --output (ansible.InventoryArgs), which ansible-core 2.22 does
		// not mask; a document that holds the placeholder anyway (an Ansible that masks that
		// channel too) holds no real pilot_inputs value, and a probe that ran with the placeholder
		// would judge the wrong thing. Nothing of the document is echoed: a part of it may be real.
		return nil, fmt.Errorf("ansible-inventory --host %s: the document holds %s, so pilot_inputs is not what the inventory says: %s", host, ansible.MaskPlaceholder, ansible.MaskedCause)
	}
	if err := json.Unmarshal([]byte(stdout), &hostVars); err != nil {
		return nil, fmt.Errorf("ansible-inventory --host %s returned invalid JSON: %w (stderr: %s)", host, err, strings.TrimSpace(stderr))
	}
	values := make(map[string]string, len(hostVars.PilotInputs))
	for name, value := range hostVars.PilotInputs {
		text, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("pilot_inputs.%s on %s must be a string", name, host)
		}
		values[name] = text
	}
	return values, nil
}

func (t *VerifySpecTool) runAnsibleInventoryHost(ctx context.Context, inventory, host string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "ansible-inventory", ansible.InventoryArgs("-i", inventory, "--host", host)...)
	cmd.Env = append(os.Environ(), t.Env...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	release, err := ansible.HoldCommandLog(ctx, cmd)
	if err != nil {
		return "", "", err
	}
	err = cmd.Run()
	release()
	return stdout.String(), stderr.String(), err
}

func parseAnsibleListHosts(raw string) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	found := false
	var hosts []string
	for scanner.Scan() {
		line := scanner.Text()
		if !found {
			if strings.Contains(line, "hosts (") && strings.Contains(line, "):") {
				found = true
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) == len(strings.TrimLeft(line, " \t")) {
			break
		}
		host := strings.Fields(line)
		if len(host) != 1 {
			return nil, fmt.Errorf("ansible --list-hosts: malformed host line %q", line)
		}
		hosts = append(hosts, host[0])
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("ansible --list-hosts: read output: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("ansible --list-hosts: no host-list header in output %q", strings.TrimSpace(raw))
	}
	sort.Strings(hosts)
	return hosts, nil
}

func sortedUniqueHosts(hosts []string) []string {
	set := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if host != "" {
			set[host] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for host := range set {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

func equalHostSets(left, right []string) bool {
	left = sortedUniqueHosts(left)
	right = sortedUniqueHosts(right)
	return sameHostSet(left, right)
}

// runAnsiblePerHost invokes a row separately for every resolved host. No
// failed host cancels its siblings; output order is deterministic by host.
func (t *VerifySpecTool) runAnsiblePerHost(ctx context.Context, row spec.Row, hosts []string, timeoutSec int, schemaVersion int, inputsByHost map[string]map[string]string) []VerifyRow {
	probes := runBoundedPerHost(ctx, hosts, t.perHostWorkers(), func(ctx context.Context, host string) callbackProbeResult {
		return t.invokeAnsibleJSON(ctx, host, row, timeoutSec, schemaVersion, inputsByHost[host])
	})
	rows := make([]VerifyRow, 0, len(probes))
	for _, probe := range probes {
		vr := VerifyRow{
			ID:          row.ID,
			Host:        probe.Host,
			ExitCode:    probe.ExitCode,
			ProbeStatus: string(probe.Status),
			Stdout:      probe.Stdout,
			Stderr:      probe.Stderr,
			Message:     probe.Message,
		}
		if probe.Status != callbackStatusOK {
			vr.Status = "fail"
			vr.Detail = callbackFailureDetail(probe)
			rows = append(rows, vr)
			continue
		}
		ok, mismatch := evaluateRow(row, schemaVersion, probe.Stdout, probe.Stderr, probe.ExitCode, fmt.Sprintf("(rc=%d) %s", probe.ExitCode, probe.Stdout))
		vr.Detail = mismatch
		vr.Status = "pass"
		if !ok {
			vr.Status = "fail"
		}
		rows = append(rows, vr)
	}
	return rows
}

func callbackFailureDetail(probe callbackProbeResult) string {
	parts := []string{fmt.Sprintf("probe_status=%s", probe.Status), fmt.Sprintf("rc=%d", probe.ExitCode)}
	if probe.Message != "" {
		parts = append(parts, probe.Message)
	} else if probe.Stderr != "" {
		parts = append(parts, probe.Stderr)
	}
	return strings.Join(parts, ": ")
}

func (t *VerifySpecTool) perHostWorkers() int {
	if t.PerHostWorkers > 0 && t.PerHostWorkers <= defaultPerHostWorkers {
		return t.PerHostWorkers
	}
	return defaultPerHostWorkers
}

func (t *VerifySpecTool) invokeAnsibleJSON(ctx context.Context, host string, row spec.Row, timeoutSec int, schemaVersion int, inputs map[string]string) callbackProbeResult {
	if err := ctx.Err(); err != nil {
		return callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: "parent_cancelled: " + err.Error()}
	}
	command := row.Command
	module := adHocModule(command)
	if schemaVersion == 2 && len(inputs) > 0 {
		module = "shell"
		command = posixEnvironmentPrefix(inputs) + command
	}
	args := []string{host, "-i", t.Inventory, "-m", module, "-a", command}
	if spec.NeedsBecome(row) {
		args = append(args, "-b")
	}
	// VaultArgs contains only Ansible vault references/password mechanisms,
	// never plaintext. Passing it through the normal Ansible vars pipeline is
	// what makes a validated secretRef available to the probe without exposing
	// it in an environment prefix, evidence payload, or command output.
	args = append(args, t.VaultArgs...)
	run := t.runJSON
	if run == nil {
		run = t.execAnsibleJSON
	}
	result := run(ctx, args, timeoutSec)
	if ctx.Err() != nil {
		return callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: "parent_cancelled: " + ctx.Err().Error()}
	}
	if result.Err != nil && errors.Is(result.Err, context.DeadlineExceeded) {
		return callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusTimeout, Message: "per-host invocation timed out"}
	}
	probes, err := decodeAnsibleCallbackSpike([]byte(result.Stdout), []string{host})
	if err != nil {
		message := fmt.Sprintf("callback decode: %v", err)
		if result.Err != nil {
			message += "; invocation: " + result.Err.Error()
		}
		if result.Stderr != "" {
			message += "; stderr: " + normalizeCallbackText(result.Stderr)
		}
		return callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: message}
	}
	return probes[0]
}

// posixEnvironmentPrefix renders one `export NAME='value'` statement per
// line, not a single-command `VAR=value cmd` prefix. POSIX shells apply a
// same-line `VAR=value` prefix only to the environment of the ONE command
// it precedes — it is invisible to that command's own "$VAR" argument
// expansion (the shell expands arguments using its existing variable table
// before splicing in the temporary child-process environment), and it
// never persists to subsequent lines of a multi-line probe script either.
// Confirmed empirically (2026-08-14): `VAR=x echo "$VAR"` prints an empty
// line, every time, on every POSIX shell — this silently made every
// PILOT_VAR_* reference in every per-host Spec v2 probe evaluate to empty,
// which any `equals`-style row whose expected side also happened to
// resolve to empty (e.g. a failed lookup, or another blank PILOT_VAR_*)
// would then silently false-positive PASS on. `export NAME=value` followed
// by a newline is a real, persistent shell variable for every line that
// follows in the same `/bin/sh -c "..."` script, which is what a
// multi-line probe actually needs.
func posixEnvironmentPrefix(inputs map[string]string) string {
	keys := make([]string, 0, len(inputs))
	for key := range inputs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString("export PILOT_VAR_")
		b.WriteString(inputEnvironmentSuffix(key))
		b.WriteByte('=')
		b.WriteString(posixSingleQuote(inputs[key]))
		b.WriteByte('\n')
	}
	return b.String()
}
func posixSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func (t *VerifySpecTool) execAnsibleJSON(ctx context.Context, args []string, timeoutSec int) ansibleJSONInvocation {
	cctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "ansible", args...)
	cmd.Env = append(os.Environ(), t.Env...)
	cmd.Env = append(cmd.Env, t.ProbeEnv...)
	cmd.Env = append(cmd.Env, "ANSIBLE_LOAD_CALLBACK_PLUGINS=1", "ANSIBLE_STDOUT_CALLBACK=ansible.posix.json")
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	release, err := ansible.HoldCommandLog(cctx, cmd)
	if err == nil {
		err = cmd.Run()
		release()
	}
	rc := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		rc = exitErr.ExitCode()
	}
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		err = context.DeadlineExceeded
	}
	return ansibleJSONInvocation{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: rc, Err: err}
}

// runBoundedPerHost supplies the isolation and cancellation semantics shared
// by every verification row. Pending work becomes runner_error on parent
// cancellation; work already started receives the context and reports its own
// result. Each host appears exactly once in the returned sorted slice.
func runBoundedPerHost(ctx context.Context, hosts []string, workers int, invoke func(context.Context, string) callbackProbeResult) []callbackProbeResult {
	unique := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if host != "" {
			unique[host] = struct{}{}
		}
	}
	hosts = make([]string, 0, len(unique))
	for host := range unique {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	if workers < 1 {
		workers = 1
	}
	if workers > defaultPerHostWorkers {
		workers = defaultPerHostWorkers
	}
	results := make(map[string]callbackProbeResult, len(hosts))
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				result := invoke(ctx, host)
				mu.Lock()
				results[host] = result
				mu.Unlock()
			}
		}()
	}
dispatch:
	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		select {
		case jobs <- host:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(jobs)
	wg.Wait()
	for _, host := range hosts {
		if _, ok := results[host]; !ok {
			results[host] = callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: "parent_cancelled: " + ctx.Err().Error()}
		}
	}
	out := make([]callbackProbeResult, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, results[host])
	}
	return out
}

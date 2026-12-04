package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
)

type callbackProbeStatus string

const (
	callbackStatusOK          callbackProbeStatus = "ok"
	callbackStatusTimeout     callbackProbeStatus = "timeout"
	callbackStatusUnreachable callbackProbeStatus = "unreachable"
	callbackStatusModuleError callbackProbeStatus = "module_error"
	callbackStatusRunnerError callbackProbeStatus = "runner_error"
	callbackStatusMissing     callbackProbeStatus = "missing"
)

type callbackProbeResult struct {
	Host       string
	Stdout     string
	Stderr     string
	ExitCode   int
	Status     callbackProbeStatus
	Message    string
	StartedAt  string
	FinishedAt string
}

type callbackDocument struct {
	Plays []struct {
		Tasks []struct {
			Hosts map[string]json.RawMessage `json:"hosts"`
		} `json:"tasks"`
	} `json:"plays"`
}

type callbackHostPayload struct {
	Stdout       string `json:"stdout"`
	Stderr       string `json:"stderr"`
	ModuleStderr string `json:"module_stderr"`
	Message      string `json:"msg"`
	Start        string `json:"start"`
	End          string `json:"end"`
	RC           *int   `json:"rc"`
	Failed       bool   `json:"failed"`
	Unreachable  bool   `json:"unreachable"`
}

// decodeAnsibleCallbackSpike decodes the complete ansible.posix.json document
// emitted by one isolated ad-hoc task. Its historical name is retained so the
// M0.2 fixture tests remain traceable; it is now the production per-host
// callback decoder.
func decodeAnsibleCallbackSpike(raw []byte, expectedHosts []string) ([]callbackProbeResult, error) {
	var doc callbackDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		if ansible.Masked(string(raw)) {
			// A masked number is printed unquoted, which is not JSON (issue #455).
			return nil, fmt.Errorf("decode ansible callback JSON: %w: %s", err, maskedProbeCause)
		}
		return nil, fmt.Errorf("decode ansible callback JSON: %w", err)
	}

	observed := make(map[string]callbackHostPayload)
	// maskedKey holds the hosts whose result has a field NAME that Ansible masked (issue #455): the
	// field is missing from the document, so a payload decoded from it reads "" and false for what
	// is not there. Such a host is a runner_error below, whatever the fields that did decode say.
	maskedKey := make(map[string]bool)
	for _, play := range doc.Plays {
		for _, task := range play.Tasks {
			for host, raw := range task.Hosts {
				if _, duplicate := observed[host]; duplicate {
					return nil, fmt.Errorf("ansible callback contains duplicate host result %q", host)
				}
				var payload callbackHostPayload
				if err := ansible.DecodeResult(raw, &payload); err != nil {
					if !errors.Is(err, ansible.ErrMaskedResultKey) {
						return nil, fmt.Errorf("decode ansible callback JSON: %w", err)
					}
					maskedKey[host] = true
				}
				observed[host] = payload
			}
		}
	}

	expected := make(map[string]struct{}, len(expectedHosts))
	for _, host := range expectedHosts {
		if host == "" {
			return nil, fmt.Errorf("expected host set contains an empty host")
		}
		if _, duplicate := expected[host]; duplicate {
			return nil, fmt.Errorf("expected host set contains duplicate %q", host)
		}
		expected[host] = struct{}{}
	}
	if len(expected) == 0 {
		return nil, fmt.Errorf("expected host set is empty")
	}

	var unexpected []string
	for host := range observed {
		if _, ok := expected[host]; !ok {
			unexpected = append(unexpected, host)
		}
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		if ansible.Masked(strings.Join(unexpected, ",")) {
			// A host name that holds a vault value is masked in the document (issue #455).
			return nil, fmt.Errorf("callback returned unexpected hosts: %s: %s", strings.Join(unexpected, ", "), maskedProbeCause)
		}
		return nil, fmt.Errorf("callback returned unexpected hosts: %s", strings.Join(unexpected, ", "))
	}

	results := make([]callbackProbeResult, 0, len(expectedHosts))
	for _, host := range expectedHosts {
		payload, ok := observed[host]
		if !ok {
			results = append(results, callbackProbeResult{
				Host:     host,
				ExitCode: -1,
				Status:   callbackStatusMissing,
				Message:  "host absent from complete callback document",
			})
			continue
		}

		// What a row is judged by is the host's stdout, stderr and message (issue #455): a
		// placeholder in any of them is output that is not the host's, and nothing is read from it.
		// A field name that is the placeholder is a field that is not there at all. The values of
		// the document's own timestamps and ids are masked too when a vault value is a digit, and
		// are not read, so they are not a refusal; a key that is masked always is (ansible.DecodeResult).
		if maskedKey[host] {
			results = append(results, callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: ansible.ErrMaskedResultKey.Error()})
			continue
		}
		if ansible.Masked(payload.Stdout) || ansible.Masked(payload.Stderr) || ansible.Masked(payload.ModuleStderr) || ansible.Masked(payload.Message) {
			results = append(results, callbackProbeResult{Host: host, ExitCode: -1, Status: callbackStatusRunnerError, Message: maskedProbeCause})
			continue
		}

		result := callbackProbeResult{
			Host:       host,
			Stdout:     normalizeCallbackText(payload.Stdout),
			Stderr:     normalizeCallbackText(firstNonEmpty(payload.Stderr, payload.ModuleStderr)),
			ExitCode:   -1,
			Status:     callbackStatusOK,
			Message:    payload.Message,
			StartedAt:  payload.Start,
			FinishedAt: payload.End,
		}
		if payload.RC != nil {
			result.ExitCode = *payload.RC
		}
		switch {
		case payload.Unreachable:
			result.Status = callbackStatusUnreachable
		case payload.Failed || (payload.RC != nil && *payload.RC != 0):
			result.Status = callbackStatusModuleError
		}
		results = append(results, result)
	}
	return results, nil
}

func callbackRunnerErrorResults(expectedHosts []string, cause error) []callbackProbeResult {
	results := make([]callbackProbeResult, 0, len(expectedHosts))
	for _, host := range expectedHosts {
		results = append(results, callbackProbeResult{
			Host:     host,
			ExitCode: -1,
			Status:   callbackStatusRunnerError,
			Message:  cause.Error(),
		})
	}
	return results
}

func normalizeCallbackText(value string) string {
	return strings.ReplaceAll(value, "\r\n", "\n")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

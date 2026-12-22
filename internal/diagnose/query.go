package diagnose

import (
	"strconv"
	"strings"
)

// shlexQuote wraps s in single quotes (escaping embedded single quotes via
// the standard '"'"' technique) so ansible's command-module argument
// tokenizer — which follows POSIX-shell/shlex quoting rules even though no
// shell is ever invoked — treats s as one opaque token, regardless of
// spaces, double quotes, or braces inside it (LogQL/PromQL routinely have
// all three). Module stays "command", never "shell": this is purely about
// surviving ansible's own tokenization step, not shell execution.
func shlexQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// httpStatusMarker prefixes the HTTP status curlQueryCommand appends to
// stdout; SplitHTTPStatus looks for this same literal to separate it back
// out from the response body.
const httpStatusMarker = "HTTP_STATUS:"

// curlQueryArgv builds the argument vector of a curl query: curl -sS -G url,
// one --data-urlencode word per non-empty (key, value) pair in params (order
// preserved), plus a trailing -w that appends the HTTP status on its own
// line. Deliberately no -f: a 4xx/5xx response's body (often the most useful
// part of a bad LogQL/PromQL query) is preserved instead of being swallowed
// by curl's own failure handling. The -w format's "\n" is a literal
// two-character escape curl itself substitutes for a newline when writing
// output (see curl(1) -w/--write-out) — not a raw newline byte in this
// element.
//
// The values of params may be text a client sent (a LogQL or PromQL query).
// They are one element each of an argument vector, which the step runs as it
// is (ArgvStep): no quoting is needed, nothing is split, and neither the
// deploy node nor the managed host reads them as anything but data, so a
// query reaches curl byte for byte. curlOptions come before -sS.
func curlQueryArgv(url string, params [][2]string, curlOptions ...string) []string {
	argv := []string{"curl"}
	argv = append(argv, curlOptions...)
	argv = append(argv, "-sS", "-G", url)
	for _, kv := range params {
		if kv[1] == "" {
			continue
		}
		argv = append(argv, "--data-urlencode", kv[0]+"="+kv[1])
	}
	return append(argv, "-w", "\\n"+httpStatusMarker+"%{http_code}")
}

// curlQueryStep is the step of curlQueryArgv.
func curlQueryStep(id, description, url string, params [][2]string, curlOptions ...string) Step {
	return ArgvStep(id, description, curlQueryArgv(url, params, curlOptions...)...)
}

// SNMPExporterProbeSteps is the only active network probe exposed by the
// structured diagnosis surface.  The target and module have already been
// resolved from the workspace registry by the caller; the exporter resolves
// credentials from its server-side configuration.
func SNMPExporterProbeSteps(target, module string) []Step {
	return []Step{curlQueryStep("snmp_probe", "bounded SNMP exporter probe using the registered target and module",
		"http://127.0.0.1:9116/snmp", [][2]string{{"target", target}, {"module", module}}, "--max-time", "5")}
}

// ArtifactSteps returns fixed metadata-only commands for contract-declared
// paths. Content is never requested. The caller bounds directory output when
// converting the command results into the MCP response.
func ArtifactSteps(paths []string) []Step {
	steps := make([]Step, 0, len(paths)*3)
	for i, path := range paths {
		quoted := shlexQuote(path)
		prefix := "artifact_" + strconv.Itoa(i)
		steps = append(steps,
			Step{ID: prefix + "_stat", Description: "artifact metadata", Module: "command", Command: "stat -c '%F\\t%Y\\t%s' -- " + quoted},
			Step{ID: prefix + "_hash", Description: "artifact sha256 metadata", Module: "command", Command: "sha256sum -- " + quoted},
			Step{ID: prefix + "_entries", Description: "bounded artifact directory entry sample", Module: "command", Command: "find " + quoted + " -maxdepth 1 -mindepth 1 -printf '%f\\n' -quit"},
		)
	}
	return steps
}

// SplitHTTPStatus extracts the "\nHTTP_STATUS:nnn" suffix
// curlQueryCommand's -w appends (curl itself turns the literal "\n" it
// was given into a real newline before writing this), returning the
// response body and status separately. ok is false if the marker isn't
// present (e.g. curl never produced output at all) or the status isn't a
// valid integer.
func SplitHTTPStatus(stdout string) (body string, status int, ok bool) {
	marker := "\n" + httpStatusMarker
	idx := strings.LastIndex(stdout, marker)
	if idx < 0 {
		return stdout, 0, false
	}
	body = stdout[:idx]
	statusStr := strings.TrimSpace(stdout[idx+len(marker):])
	n, err := strconv.Atoi(statusStr)
	if err != nil {
		return stdout, 0, false
	}
	return body, n, true
}

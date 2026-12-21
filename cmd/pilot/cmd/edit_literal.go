package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/inventory"
)

// What an edit session writes into a file Ansible loads is decided by one
// trust policy (internal/ansibleliteral, issue #633, spec
// 2026-10-30-pilot-mcp-remote-access-spec.md §16 item 28): the local `pilot edit`
// and the local `pilot mcp serve --allow-write` write the operator's values as
// they always did; a remote MCP session (remoteServeOptions) writes a value it
// changed and that Ansible could treat as a template as an `!unsafe` literal.
// The policy is set where the session is built (mcpServeOptions.LiteralTrust ->
// editMCPToolsOptions -> editAgentSessionOptions -> editRouterModel) and read by
// every writer through editRouterModel.literalPolicy.

// derivedValuePolicy is the policy of a value pilot copies out of another file
// (a role host's address from hosts.yml into a group_vars line): whatever the
// source says, a copy that Ansible could treat as a template is a literal, so a
// literal in one file is never turned back into a template by being copied.
// A legitimate address, name or path is not a template and is written as it
// always was.
var derivedValuePolicy = ansibleliteral.Policy{Trust: ansibleliteral.Client}

// literalPolicy is the policy for a write into file (a label for the warning, not
// a path that is opened): the session's trust, and a Warn that remembers each
// value the policy turned into a literal.
func (r *editRouterModel) literalPolicy(file string) ansibleliteral.Policy {
	return ansibleliteral.Policy{Trust: r.literalTrust, Warn: func(what string) {
		r.noteLiteral(fmt.Sprintf("%s: %s", filepath.ToSlash(file), what))
	}}
}

// noteLiteral records, once, a value the policy stored as a literal.
func (r *editRouterModel) noteLiteral(what string) {
	for _, w := range r.literalWarnings {
		if w == what {
			return
		}
	}
	r.literalWarnings = append(r.literalWarnings, what)
}

// literalWarningTexts is what a plan or an apply tells its caller about the
// values it stored as literals: a template reference they wrote is data now.
func (r *editRouterModel) literalWarningTexts() []string {
	out := make([]string, 0, len(r.literalWarnings))
	for _, w := range r.literalWarnings {
		out = append(out, fmt.Sprintf("stored as a literal (!unsafe), so Ansible will not evaluate template syntax in it: %s", w))
	}
	return out
}

// saveHosts is saveHostsWith for an operator writer.
func saveHosts(out io.Writer, path string, hf *inventory.HostsFile) error {
	return saveHostsWith(out, path, hf, ansibleliteral.Policy{})
}

// saveHostsWith writes hf to path after the policy has decided which of its
// values are literals (inventory.ApplyLiteralPolicy), comparing with the file as
// it is on disk now. It is the only way hosts.yml is written by an edit session.
func saveHostsWith(out io.Writer, path string, hf *inventory.HostsFile, policy ansibleliteral.Policy) error {
	var baseline *inventory.HostsFile
	if data, err := os.ReadFile(path); err == nil {
		if parsed, perr := inventory.Parse(data); perr == nil {
			baseline = parsed
		}
	}
	inventory.ApplyLiteralPolicy(hf, baseline, policy)
	return writeHostsFile(out, path, hf)
}

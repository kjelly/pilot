// Package rawgrant is the deploy node's side of `pilot-mcp` raw mode: the
// check that decides whether a raw session may exist and whether one tool
// call may run, and the record of what was decided and done.
//
// A raw session exposes pilot_diagnose_run, a caller-supplied command on one
// inventory host. Nothing the client sends authorizes it. The authority is a
// grant file an approver signed (SSHSIG, `ssh-keygen -Y sign -n
// pilot-mcp-raw-grant`) and an operator installed under the environment's
// .vault/mcp-raw/ on the deploy node:
//
//	mcp-raw/allowed_signers            who may approve (OpenSSH allowed_signers)
//	mcp-raw/grants/<id>.json           the grant (see Grant)
//	mcp-raw/grants/<id>.json.sig       its signature
//
// Start verifies the grant, checks that the deploy node's ansible-core is a
// series raw supports, records session_start, claims the grant (a
// create-exclusive file under the data dir, so one grant is one session) and
// records grant_claimed. Every call then re-reads and re-verifies all of it
// (BeginCall): a grant that was revoked, replaced, expired or whose host
// left the inventory stops the next call, not the next session. BeginCall
// writes call_start before it returns, so a command whose start could not be
// recorded never runs, and Call.End writes call_end.
//
// The command is untrusted data. Ansible reads the argument it is given on the
// deploy node before the command module sees anything (key=value options, a
// JSON object, Jinja, escapes), so the client's text is never that argument:
// BeginCall turns it into the literal argument diagnose.LiteralCommandArgs
// builds (Call.ModuleArgs), which Ansible decodes as data, and refuses, with
// ReasonCommandRefused and before any call_start, a command that cannot be
// carried that way (empty, too long, a NUL, not UTF-8). That Ansible leaves the
// literal argument alone was verified for ansible.SupportedSeries only, which
// is why a session on another series does not start (ReasonAnsibleUnsupported).
//
// The audit trail is one file per event under
// <data>/mcp/audit/raw/<session id>/. It holds a redacted summary of each
// command and the outcome, never stdout or stderr. It is as trustworthy as
// the data dir: whoever can write .pilot-data can delete a claim (and so
// replay a grant until it expires) or edit the trail. The trust boundary
// is the deploy node, not this package (spec D5, D9-D11).
//
// The package is the part of raw mode that is not tied to MCP or to running
// Ansible: the host it is told about (HostResolver), the ansible version
// (Config.AnsibleVersion) and the command it is told to summarize come from
// the caller.
package rawgrant

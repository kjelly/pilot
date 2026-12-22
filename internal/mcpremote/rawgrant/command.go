package rawgrant

import (
	"errors"

	"github.com/kjelly/pilot/internal/diagnose"
)

// A raw command is data a remote client sent. It is run as
// `ansible <host> -m command -a <argument>`, and the Ansible on the deploy node
// reads the argument with its own grammars before the command module on the
// managed host sees anything: key=value options, a JSON object, Jinja and
// backslash escapes. This package does not try to find what in the client's
// text those grammars would act on (a list of that was incomplete twice). It
// removes the client's text from them: BeginCall turns the command into the
// argument diagnose.LiteralCommandArgs builds, a JSON object that Ansible
// decodes as data and does not evaluate, and hands only that argument out
// (Call.ModuleArgs). What a command may hold, and what the managed host does
// with it, is documented where LiteralCommandArgs is defined and in the spec
// (section 8.5).
//
// What remains to refuse are the commands that cannot be carried unchanged:
// empty, over the length limit, with a NUL, or not valid UTF-8. They are
// command_refused, and the detail names which, never the command.

// moduleArgsFor returns the argument to give Ansible for command, or the
// refusal. The refusal's text is fixed for each kind of failure
// (diagnose.LiteralCommandError) and holds none of the command.
func moduleArgsFor(command string) (string, *DenyError) {
	args, err := diagnose.LiteralCommandArgs(command)
	if err == nil {
		return args, nil
	}
	var lce *diagnose.LiteralCommandError
	if errors.As(err, &lce) {
		return "", deny(ReasonCommandRefused, "%s: %s", lce.Kind, lce.Error())
	}
	return "", deny(ReasonCommandRefused, "%s", "the command could not be used as a literal module argument")
}

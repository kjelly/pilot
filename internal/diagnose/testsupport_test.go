package diagnose

import "testing"

// stepWords is what a runner that stands in for a managed host reads of the -a
// argument of one ad-hoc call: the command text, or the argument vector as one
// line (ArgvText). The production runner refuses an argument that is not the
// literal one StepModuleArgs makes, so a fake runner that keys on a command
// asserts the same thing and keys on the words, not on the encoding.
func stepWords(t testing.TB, args []string) string {
	t.Helper()
	text, ok := LiteralModuleArgsText(args[len(args)-1])
	if !ok {
		t.Fatalf("the -a argument %q is not a literal module argument", args[len(args)-1])
	}
	return text
}

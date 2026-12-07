package ansible

// InventoryOutputPath is where pilot has every `ansible-inventory` it starts write its document:
// the process's own standard output, opened by name.
//
// ansible-core 2.22 and later mask every vault-decrypted value in what Ansible DISPLAYS, and
// `ansible-inventory` displays its listing unless it is told to write a file: with `--output` it
// opens the file and writes the document itself (cli/inventory.py), so what comes out is the real
// document, byte for byte what 2.19 prints (ansible-core 2.19.15, 2.22.0 and 2.22.1; the one
// difference is that there is no trailing newline). The upstream documentation does not promise
// that, which is why every reader of a listing also keeps refusing a document that holds
// MaskPlaceholder (the cmd package's listingParseError, listingStructureError and hostVarsOf): the
// refusal is the second line of defence if a later Ansible masks this channel too.
//
// "/dev/stdout" rather than a file: nothing lands on disk (the document holds every decrypted
// value of the run), and a file would have to be created first with mode 0600 in a private
// directory, because Ansible creates a missing --output file with 0666 minus the umask. The
// command's Stdout must be a pipe or a buffer (an *os.File that is a regular file would be
// truncated: Ansible opens the output with "wb").
const InventoryOutputPath = "/dev/stdout"

// InventoryArgs is the argument list of an `ansible-inventory` command with the listing directed
// to InventoryOutputPath. It returns a new slice and changes nothing else: every start of
// `ansible-inventory` in cmd/ and internal/ builds its arguments through it
// (TestRegression_ListingReadersAreClassifiedAgainstMasking keeps it so).
func InventoryArgs(args ...string) []string {
	out := make([]string, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "--output", InventoryOutputPath)
}

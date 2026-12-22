# ssh-keygen captures

`openssh-9.2p1/` and `openssh-10.2p1/` hold what `ssh-keygen -Y find-principals`
and `-Y verify` really did for a set of inputs (`capture.json`: exit status,
stdout, stderr of each case), together with the inputs themselves: public keys
in `allowed_signers` form, a grant, signatures and a tampered copy. The tests
parse the outputs, and run the committed inputs through the local `ssh-keygen`.

Findings the code relies on (both versions behave the same):

- Success is exit status 0; every failure (no matching key, bad signature,
  tampered content, wrong namespace, unreadable signature, empty signers file)
  is exit status 255. Status cannot tell failures apart.
- `find-principals` prints the principal pattern of the matching line as
  written, so a wildcard line prints `*`. `verify -I <name>` succeeds for any
  `<name>` when the matching line is a wildcard.
- A signer line restricted to another namespace still matches
  `find-principals` (which takes no namespace), and fails at `verify`.

Made by generating two throwaway ed25519 keys, signing the grant in this
repository's namespace (`-n pilot-mcp-raw-grant`) with one of them, and
running the commands in the tests' `verify.go` against the files. Only public
keys, signatures and outputs are kept; the private keys were discarded.

package rawgrant

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Verifier checks a grant's SSHSIG signature with the deploy node's own
// ssh-keygen (the pilot-cli image has openssh-client). The zero value is
// ready to use.
type Verifier struct {
	// Binary is the ssh-keygen to run. Empty means ssh-keygen found in
	// /usr/bin or /bin only: the process PATH is not consulted.
	Binary string
	// Timeout bounds each ssh-keygen run (default 10s).
	Timeout time.Duration
	// TempDir is where the private working directory is made (default
	// os.TempDir()).
	TempDir string
}

// Verification is what a verified signature says about its signer.
type Verification struct {
	// KeyType and Fingerprint are the signer's key type and SHA256
	// fingerprint as ssh-keygen printed them ("ED25519", "SHA256:..."), or
	// "unknown" when the output had neither. They are for the audit trail
	// and never part of the decision.
	KeyType     string
	Fingerprint string
}

const (
	verifyTimeout   = 10 * time.Second
	maxVerifyOutput = 64 << 10
	sigFileName     = "grant.sig"
	signersFileName = "allowed_signers"
)

// goodSignature is the line `ssh-keygen -Y verify` prints on success:
//
//	Good "pilot-mcp-raw-grant" signature for alice@example.invalid with ED25519 key SHA256:...
//
// (OpenSSH 9.2p1 and 10.2p1 print the same; see testdata/sshsig.)
var goodSignature = regexp.MustCompile(`(?m)^Good "[^"\n]*" signature for \S+ with ([A-Za-z0-9-]+) key (SHA256:[A-Za-z0-9+/=]+)$`)

func (v *Verifier) timeout() time.Duration {
	if v != nil && v.Timeout > 0 {
		return v.Timeout
	}
	return verifyTimeout
}

// binary resolves the ssh-keygen to run. Only absolute paths and the two
// system directories are used, never the process's PATH.
func (v *Verifier) binary() (string, error) {
	if v != nil && v.Binary != "" {
		if !filepath.IsAbs(v.Binary) {
			return "", errors.New("the verifier binary must be an absolute path")
		}
		return v.Binary, nil
	}
	for _, dir := range []string{"/usr/bin", "/bin"} {
		p := filepath.Join(dir, "ssh-keygen")
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", errors.New("ssh-keygen is not installed in /usr/bin or /bin")
}

// Verify checks that sig is a valid SSHSIG signature, in the grant
// namespace, over grant, made by a key that allowed_signers lists for
// principal, and that principal is listed there by that exact name.
//
// The exact-name check is what makes allowed_signers lines like
// `* ssh-ed25519 AAAA…` harmless: `ssh-keygen -Y verify -I <anything>`
// succeeds for a wildcard line, whatever -I says, so the principal named by
// the (client-influenced) grant is first looked up with find-principals,
// which prints the line's pattern literally, and compared to it as text.
//
// A refusal is a *DenyError: ReasonVerifierUnavailable when ssh-keygen
// could not be run, did not finish or was killed (the answer is unknown, so
// the answer is no), ReasonSignatureInvalid when it ran and said no,
// ReasonPrincipalNotListed when the signing key is listed, but not for
// principal.
func (v *Verifier) Verify(ctx context.Context, signers, grant, sig []byte, principal string) (Verification, error) {
	if !principalPattern.MatchString(principal) || strings.HasPrefix(principal, "-") {
		return Verification{}, deny(ReasonGrantInvalid, "the principal is not a plain name")
	}
	bin, err := v.binary()
	if err != nil {
		return Verification{}, deny(ReasonVerifierUnavailable, "%v", err)
	}
	parent := ""
	if v != nil {
		parent = v.TempDir
	}
	dir, err := os.MkdirTemp(parent, "pilot-rawgrant-*")
	if err != nil {
		return Verification{}, deny(ReasonVerifierUnavailable, "cannot make a private working directory: %v", err)
	}
	defer os.RemoveAll(dir)
	// MkdirTemp creates the directory 0700, but only the process's umask
	// narrows files, so write them 0600 explicitly.
	if err := os.WriteFile(filepath.Join(dir, signersFileName), signers, 0o600); err != nil {
		return Verification{}, deny(ReasonVerifierUnavailable, "cannot write the working copy of allowed_signers: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, sigFileName), sig, 0o600); err != nil {
		return Verification{}, deny(ReasonVerifierUnavailable, "cannot write the working copy of the signature: %v", err)
	}

	out, status, err := v.run(ctx, bin, dir, nil, "-Y", "find-principals", "-f", signersFileName, "-s", sigFileName)
	if err != nil {
		return Verification{}, err
	}
	if status != 0 {
		return Verification{}, deny(ReasonSignatureInvalid, "the signing key is not listed in allowed_signers, or the signature cannot be read")
	}
	if !slices.Contains(parsePrincipals(out), principal) {
		return Verification{}, deny(ReasonPrincipalNotListed, "allowed_signers does not list the signing key under the principal the grant names")
	}

	out, status, err = v.run(ctx, bin, dir, grant, "-Y", "verify", "-f", signersFileName, "-I", principal, "-n", Namespace, "-s", sigFileName)
	if err != nil {
		return Verification{}, err
	}
	if status != 0 {
		return Verification{}, deny(ReasonSignatureInvalid, "the signature does not verify (wrong key, namespace or content)")
	}
	keyType, fingerprint := parseSigner(out)
	return Verification{KeyType: keyType, Fingerprint: fingerprint}, nil
}

// run runs ssh-keygen with a minimal environment in dir, with stdin as its
// input, and returns its stdout and exit status. An error means the answer
// is unknown (it could not be started, ran out of time or was killed) and is
// already a *DenyError.
func (v *Verifier) run(ctx context.Context, bin, dir string, stdin []byte, args ...string) ([]byte, int, error) {
	cctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + dir}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr limitedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 2 * time.Second
	isolate(cmd)
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, 0, deny(ReasonVerifierUnavailable, "the request ended before ssh-keygen finished")
	case cctx.Err() != nil:
		return nil, 0, deny(ReasonVerifierUnavailable, "ssh-keygen did not finish within %s", v.timeout())
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return stdout.Bytes(), 0, nil
	case errors.As(err, &exitErr) && exitErr.ExitCode() > 0:
		return stdout.Bytes(), exitErr.ExitCode(), nil
	case errors.As(err, &exitErr):
		return nil, 0, deny(ReasonVerifierUnavailable, "ssh-keygen was killed (%v)", exitErr)
	default:
		return nil, 0, deny(ReasonVerifierUnavailable, "cannot run ssh-keygen: %v", err)
	}
}

// parsePrincipals reads `ssh-keygen -Y find-principals` output: one
// principal per line, as written in allowed_signers (a comma-separated list
// is printed as separate lines).
func parsePrincipals(out []byte) []string {
	var principals []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			principals = append(principals, line)
		}
	}
	return principals
}

func parseSigner(out []byte) (keyType, fingerprint string) {
	if m := goodSignature.FindSubmatch(out); m != nil {
		return string(m[1]), string(m[2])
	}
	return "unknown", "unknown"
}

// limitedBuffer keeps the first maxVerifyOutput bytes written to it and
// discards the rest, so a verifier cannot make the gate hold unbounded
// output.
type limitedBuffer struct{ buf bytes.Buffer }

// Write keeps what fits and reports everything as written.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxVerifyOutput - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Bytes returns what was kept.
func (b *limitedBuffer) Bytes() []byte { return b.buf.Bytes() }

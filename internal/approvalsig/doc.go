// Package approvalsig defines the signed approval and revocation format of
// kjelly/pilot#706 and is the one implementation that signs and verifies it.
// pilot, pilot-approve and pilot-admin-intake all use this package; it must
// not import the deploy engine, the inventory or any code that reads secrets
// (TestPackageDependenciesStayMinimal).
//
// An approval or a revocation is a small canonical text (fixed fields, fixed
// order, a version in its first line; see canonical.go) signed in the OpenSSH
// signature format (PROTOCOL.sshsig, the format of "ssh-keygen -Y sign").
// The two kinds are signed under different namespaces, so one can never be
// taken for the other, nor for a signature made by other software.
//
// The signed result is one line of text, "<namespace>.<payload>.<signature>"
// in unpadded base64url, short enough for a CI trigger input. Verifying it
// returns the signer's public key and the parsed content. Whether that key
// may approve for an environment is a separate question, answered by a
// Roster built from OpenSSH allowed-signers files.
//
// What this package does not do: it does not compute a plan digest (plan id
// and digest are opaque strings here), it does not apply policy limits, and
// it does not store or consume approvals.
//
// The format is documented in docs/approval-signature-format.md, and
// testdata/vectors.json holds vectors other implementations can check.
package approvalsig

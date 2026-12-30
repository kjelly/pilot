package approvalsig

import (
	"regexp"
	"strconv"

	"golang.org/x/crypto/ssh"
)

// purpose is one kind of signed content: what a signature is for.
//
// Adding a purpose is one entry in builtinPurposes plus the content type
// that entry parses. The signature code (sshsig.go), the output string
// (token.go) and the roster (roster.go) ask this table and name no purpose
// themselves.
type purpose struct {
	// name is the purpose, as it appears in the namespace: "approval".
	name string
	// version is the format version of this purpose's signed content.
	version int
	// parse reads signed content of this purpose and returns it parsed. It
	// must accept only the canonical form: any other spelling of the same
	// values is refused. Each purpose defines its own protection against
	// replay (a nonce, an expiry time, a signing time) in its content;
	// nothing outside the content provides one.
	parse func(payload []byte) (any, error)
}

// namespace is the purpose's SSH signature namespace, which is also the
// first line of its signed content and the first part of its output string:
// "pilot-<name>-v<version>".
func (p purpose) namespace() string {
	return "pilot-" + p.name + "-v" + strconv.Itoa(p.version)
}

// purposes is the table of purposes. It is fixed: nothing outside this
// package can add to it, and a namespace that is not on it is refused
// everywhere. (Tests of the table itself replace it for their duration.)
var purposes []purpose

// It is filled in init, not in the declaration: the parse functions read
// the table to check the header.
func init() { purposes = builtinPurposes() }

func builtinPurposes() []purpose {
	return []purpose{
		{name: "approval", version: FormatVersion, parse: func(b []byte) (any, error) { return ParseApproval(b) }},
		{name: "revocation", version: FormatVersion, parse: func(b []byte) (any, error) { return ParseRevocation(b) }},
	}
}

// purposeOf finds the purpose of a namespace.
func purposeOf(namespace string) (purpose, bool) {
	for _, p := range purposes {
		if p.namespace() == namespace {
			return p, true
		}
	}
	return purpose{}, false
}

// namespaceRe is the shape of every namespace of the table. The name is
// matched greedily, so it may itself contain "-".
var namespaceRe = regexp.MustCompile(`^pilot-([a-z][a-z0-9]*(?:-[a-z0-9]+)*)-v([0-9]{1,9})$`)

// checkNamespace decides what a namespace found in a signed string or in
// signed content (got) means to a caller that wants want: nil when it is
// want, otherwise why not. what names the thing got was read from.
func checkNamespace(what, got, want string) error {
	if got == want {
		return nil
	}
	wanted, ok := purposeOf(want)
	if !ok {
		return refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	m := namespaceRe.FindStringSubmatch(got)
	if m == nil {
		return refuse(CodeMalformed, "%s does not start with a pilot namespace", what)
	}
	known := m[1] == wanted.name
	for _, p := range purposes {
		known = known || p.name == m[1]
	}
	switch {
	case !known:
		return refuse(CodeMalformed, "%s does not start with a pilot namespace", what)
	case m[1] != wanted.name:
		return refuse(CodeNamespaceMismatch, "%s is a %s, not what %s signs", what, m[1], want)
	default:
		return refuse(CodeFormatVersionUnsupported, "%s states format version %s; this implementation supports version %d", what, m[2], wanted.version)
	}
}

// signPayload signs payload, which must already be the canonical signed
// content of the purpose of namespace, and returns the one-line signed
// string. A string longer than MaxTokenLen is refused with CodeTooLarge, not
// returned.
func signPayload(signer ssh.Signer, namespace string, payload []byte) (string, error) {
	blob, err := signBlob(signer, namespace, payload)
	if err != nil {
		return "", err
	}
	return encodeToken(namespace, payload, blob)
}

// verifyToken checks a signed string offered as the purpose of namespace:
// its shape, the key type, the namespace, the signature, and that the
// signed content is valid for that purpose. It returns the signed content
// byte for byte, the key that signed and the parsed content.
func verifyToken(token, namespace string) (payload []byte, pub ssh.PublicKey, content any, err error) {
	p, ok := purposeOf(namespace)
	if !ok {
		return nil, nil, nil, refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	payload, blob, err := decodeToken(token, namespace)
	if err != nil {
		return nil, nil, nil, err
	}
	if pub, err = verifyBlob(blob, namespace, payload); err != nil {
		return nil, nil, nil, err
	}
	if content, err = p.parse(payload); err != nil {
		return nil, nil, nil, err
	}
	return payload, pub, content, nil
}

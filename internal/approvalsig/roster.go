package approvalsig

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// RosterFileSuffix ends the name of every roster file: the approvers of
// environment "prod" are listed in "prod.allowed_signers".
const RosterFileSuffix = ".allowed_signers"

var (
	identityRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)
	optionNameRe = regexp.MustCompile(`^[a-z-]{1,32}$`)
)

// Approver is one line of a roster file: a key that may sign for the
// environment of the file it is listed in.
type Approver struct {
	// Identity is the approver's identity code.
	Identity string
	// PublicKey is the approver's signing key.
	PublicKey ssh.PublicKey
	// Namespaces lists what the key may sign (NamespaceApproval,
	// NamespaceRevocation). Empty means both, as in OpenSSH.
	Namespaces []string
	// ValidAfter and ValidBefore bound when the key is accepted, both ends
	// included, as in OpenSSH. The zero time means no bound.
	ValidAfter  time.Time
	ValidBefore time.Time
}

// Roster is the approver list of a deploy host: for each environment, the
// keys that may sign for it. It is read-only; nothing here writes a roster.
type Roster struct {
	byEnv map[string][]Approver
}

// splitOptions splits an options field on commas outside double quotes.
func splitOptions(s string) ([]string, bool) {
	var out []string
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			quoted = !quoted
		case s[i] == ',' && !quoted:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:]), !quoted
}

// rosterTime reads an OpenSSH allowed-signers time. Only the forms with a
// trailing "Z" (UTC) are accepted: without it OpenSSH reads the time in the
// local zone of whichever machine is verifying.
func rosterTime(v string) (time.Time, bool) {
	for _, layout := range []string{"20060102Z", "200601021504Z", "20060102150405Z"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ParseAllowedSigners reads one roster file. The syntax is the OpenSSH
// allowed-signers format (ssh-keygen(1), ALLOWED SIGNERS), so the same file
// can be given to "ssh-keygen -Y verify -f"; this reader accepts a strict
// subset of it and refuses the whole file on anything else:
//
//	identity [namespaces="...",valid-after="...Z",valid-before="...Z"] keytype base64-key [comment]
//
// One identity per line and no patterns; no cert-authority; times in UTC;
// only the key types this package verifies.
func ParseAllowedSigners(r io.Reader) ([]Approver, error) {
	var out []Approver
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func(format string, args ...any) ([]Approver, error) {
			e := refuse(CodeRosterInvalid, format, args...)
			e.Detail = "line " + strconv.Itoa(n) + ": " + e.Detail
			return nil, e
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return bad("expected identity, optional options, key type and key")
		}
		ap := Approver{Identity: f[0]}
		if !identityRe.MatchString(ap.Identity) {
			return bad("the identity must be one plain name, not a list or a pattern")
		}
		rest := f[1:]
		if !strings.HasPrefix(rest[0], "ssh-") && !strings.HasPrefix(rest[0], "ecdsa-") && !strings.HasPrefix(rest[0], "sk-") {
			opts, ok := splitOptions(rest[0])
			if !ok {
				return bad("unbalanced quotes in the options")
			}
			seen := map[string]bool{}
			for _, o := range opts {
				k, v, hasValue := strings.Cut(o, "=")
				if seen[k] {
					return bad("option %s is given twice", safeName(k))
				}
				seen[k] = true
				if !hasValue || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' || strings.Contains(v[1:len(v)-1], `"`) {
					return bad("option %s is not supported or has no quoted value", safeName(k))
				}
				v = v[1 : len(v)-1]
				switch k {
				case "namespaces":
					ap.Namespaces = strings.Split(v, ",")
					for _, ns := range ap.Namespaces {
						if ns != NamespaceApproval && ns != NamespaceRevocation {
							return bad("namespaces may only list %s and %s", NamespaceApproval, NamespaceRevocation)
						}
					}
					if len(ap.Namespaces) > 2 || (len(ap.Namespaces) == 2 && ap.Namespaces[0] == ap.Namespaces[1]) {
						return bad("namespaces lists a namespace twice")
					}
				case "valid-after", "valid-before":
					t, ok := rosterTime(v)
					if !ok {
						return bad("%s must be a UTC time: YYYYMMDDZ, YYYYMMDDHHMMZ or YYYYMMDDHHMMSSZ", k)
					}
					if k == "valid-after" {
						ap.ValidAfter = t
					} else {
						ap.ValidBefore = t
					}
				default:
					return bad("option %s is not supported", safeName(k))
				}
			}
			rest = rest[1:]
			if len(rest) < 2 {
				return bad("the key type or the key is missing")
			}
		}
		if !ap.ValidAfter.IsZero() && !ap.ValidBefore.IsZero() && ap.ValidBefore.Before(ap.ValidAfter) {
			return bad("valid-before is earlier than valid-after")
		}
		blob, err := base64.StdEncoding.DecodeString(rest[1])
		if err != nil {
			return bad("the key is not base64")
		}
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil || pub.Type() != rest[0] {
			return bad("the key cannot be read as a key of the stated type")
		}
		if _, err := signatureFormat(pub); err != nil {
			return bad("%s", err.(*Error).Detail)
		}
		ap.PublicKey = pub
		for _, other := range out {
			if bytes.Equal(other.PublicKey.Marshal(), blob) && other.Identity != ap.Identity {
				return bad("the same key is listed under two identities")
			}
		}
		out = append(out, ap)
	}
	if err := sc.Err(); err != nil {
		return nil, refuse(CodeRosterInvalid, "the file cannot be read")
	}
	return out, nil
}

// safeName keeps an option name from a roster file printable in an error.
func safeName(s string) string {
	if optionNameRe.MatchString(s) {
		return s
	}
	return "(unreadable name)"
}

// NewRoster builds a Roster from approvers already in memory, keyed by
// environment.
func NewRoster(byEnv map[string][]Approver) (*Roster, error) {
	r := &Roster{byEnv: map[string][]Approver{}}
	for env, list := range byEnv {
		if !nameRe.MatchString(env) {
			return nil, refuse(CodeRosterInvalid, "an environment name is not valid")
		}
		r.byEnv[env] = slices.Clone(list)
	}
	return r, nil
}

// LoadRoster reads a roster directory: one OpenSSH allowed-signers file per
// environment, named "<environment>.allowed_signers". Which environments an
// approver may approve for is which files list the key. Other files in the
// directory are ignored; an unreadable or invalid roster file fails the
// whole load, so a broken file never silently shrinks to "nobody".
func LoadRoster(dir string) (*Roster, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, refuse(CodeRosterInvalid, "the roster directory cannot be read")
	}
	byEnv := map[string][]Approver{}
	for _, e := range entries {
		env, ok := strings.CutSuffix(e.Name(), RosterFileSuffix)
		if !ok {
			continue
		}
		if !nameRe.MatchString(env) {
			return nil, refuse(CodeRosterInvalid, "a roster file is not named after a valid environment")
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, refuse(CodeRosterInvalid, "the roster file of environment %s cannot be read", env)
		}
		list, err := ParseAllowedSigners(f)
		f.Close()
		if err != nil {
			e := err.(*Error)
			return nil, refuse(e.Code, "environment %s: %s", env, e.Detail)
		}
		byEnv[env] = list
	}
	return NewRoster(byEnv)
}

// Environments lists the environments that have a roster, sorted.
func (r *Roster) Environments() []string {
	out := make([]string, 0, len(r.byEnv))
	for env := range r.byEnv {
		out = append(out, env)
	}
	slices.Sort(out)
	return out
}

// Lookup finds the approver behind key for a signature of kind namespace in
// environment at time at. It answers "may this key sign this, here, now";
// it does not look at the signature or the signed content.
//
// When a key is listed more than once for the environment (a renewed
// validity window, for example), any line that allows the signature is
// enough.
func (r *Roster) Lookup(environment string, key ssh.PublicKey, namespace string, at time.Time) (Approver, error) {
	if key == nil {
		return Approver{}, refuse(CodeSignerUnknown, "no key")
	}
	if namespace != NamespaceApproval && namespace != NamespaceRevocation {
		return Approver{}, refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	blob := key.Marshal()
	failure := refuse(CodeSignerUnknown, "the key is not an approver's key for this environment")
	rank := 0
	keep := func(n int, e *Error) {
		if n > rank {
			rank, failure = n, e
		}
	}
	for _, ap := range r.byEnv[environment] {
		if !bytes.Equal(ap.PublicKey.Marshal(), blob) {
			continue
		}
		switch {
		case len(ap.Namespaces) != 0 && !slices.Contains(ap.Namespaces, namespace):
			keep(1, refuse(CodeSignerNamespaceNotAllowed, "the approver's key is not listed for this kind of signature"))
		case !ap.ValidAfter.IsZero() && at.Before(ap.ValidAfter):
			keep(2, refuse(CodeSignerNotYetValid, "the approver's key is not valid yet"))
		case !ap.ValidBefore.IsZero() && at.After(ap.ValidBefore):
			keep(3, refuse(CodeSignerExpired, "the approver's key is no longer valid"))
		default:
			return ap, nil
		}
	}
	return Approver{}, failure
}

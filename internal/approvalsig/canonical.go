package approvalsig

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// FormatVersion is the only format version this package signs and accepts.
const FormatVersion = 1

// The namespaces of the two purposes this package signs. Each is at once the
// SSH signature namespace, the first line of the signed content and the
// first part of the output string, and each carries the format version. The
// table in purpose.go is what the code consults; these constants name its
// entries for callers.
const (
	NamespaceApproval   = "pilot-approval-v1"
	NamespaceRevocation = "pilot-revocation-v1"
)

// Type says how often an approval may be used.
type Type string

// Approval types.
const (
	// TypeOneTime is used up by the first run that claims it.
	TypeOneTime Type = "one-time"
	// TypePeriod stays valid until it expires or its uses run out.
	TypePeriod Type = "period"
)

// Binding says what an approval covers.
type Binding string

// Approval bindings.
const (
	// BindingPlan covers exactly one plan, named by id and digest.
	BindingPlan Binding = "plan"
	// BindingScope covers every plan inside a scope. Only a period approval
	// may be bound to a scope.
	BindingScope Binding = "scope"
)

// Wildcard is the explicit marker for "all" in a scope field. An empty or
// absent list is never read as "all"; it is invalid.
const Wildcard = "*"

// none is the explicit marker for an optional value that is not set.
const none = "-"

// Limits of the signed content.
const (
	// MaxUsesLimit is the largest use count an approval can state.
	MaxUsesLimit = 1000000
	// NonceLen is the length of a nonce in characters (16 random bytes in
	// lowercase hexadecimal).
	NonceLen = 32
	// MaxAttachments is the largest number of attachment digests an
	// approval can carry.
	MaxAttachments = 8
)

// attachmentHash is the one digest algorithm of an attachment.
const attachmentHash = "sha256"

// timeLayout is the one way a time is written: UTC, whole seconds.
const timeLayout = "2006-01-02T15:04:05Z"

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	hostRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,252}$`)
	opaqueRe = regexp.MustCompile(`^[A-Za-z0-9._:+/=@-]{1,256}$`)
	nonceRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	idRe     = regexp.MustCompile(`^apr-[0-9a-f]{40}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Set is a scope field: either all values, or a list of names. The zero Set
// is invalid, so a field left unset cannot be mistaken for "all".
type Set struct {
	// All is the wildcard. Names must be empty when it is set.
	All bool
	// Names lists the covered values. It must not be empty unless All is
	// set, and must not repeat a name.
	Names []string
}

// AllOf is the wildcard Set.
func AllOf() Set { return Set{All: true} }

// Only is the Set of exactly the given names.
func Only(names ...string) Set { return Set{Names: slices.Clone(names)} }

// Covers reports whether the set includes name.
func (s Set) Covers(name string) bool {
	return s.All || slices.Contains(s.Names, name)
}

func (s Set) encode(field string, re *regexp.Regexp) (string, error) {
	if s.All {
		if len(s.Names) != 0 {
			return "", refuse(CodeFieldInvalid, "%s: the wildcard cannot be combined with names", field)
		}
		return Wildcard, nil
	}
	if len(s.Names) == 0 {
		return "", refuse(CodeFieldInvalid, "%s: an empty list is invalid; write the wildcard marker to cover all", field)
	}
	names := slices.Clone(s.Names)
	slices.Sort(names)
	for i, n := range names {
		if !re.MatchString(n) {
			return "", refuse(CodeFieldInvalid, "%s: entry %d is not a valid name", field, i+1)
		}
		if i > 0 && names[i-1] == n {
			return "", refuse(CodeFieldInvalid, "%s: a name is listed twice", field)
		}
	}
	return strings.Join(names, ","), nil
}

func decodeSet(field, v string) (Set, error) {
	if v == Wildcard {
		return AllOf(), nil
	}
	if v == "" {
		return Set{}, refuse(CodeFieldInvalid, "%s: an empty list is invalid; the wildcard marker is the only way to cover all", field)
	}
	return Set{Names: strings.Split(v, ",")}, nil
}

// Attachment is the digest of one encrypted secret that travels with an
// approval. The signature covers the digest, so the ciphertext cannot be
// swapped; the ciphertext itself is not part of the signed content or of the
// signed string. This package gives the kind no meaning and knows nothing
// of the ciphertext's format.
type Attachment struct {
	// Kind says what the attachment is, in the caller's own terms. It
	// follows the rule for names, and an approval carries at most one
	// attachment of a kind.
	Kind string
	// SHA256 is the SHA-256 of the ciphertext: 64 lowercase hexadecimal
	// characters.
	SHA256 string
}

// AttachmentOf returns the Attachment of kind for ciphertext.
func AttachmentOf(kind string, ciphertext []byte) Attachment {
	sum := sha256.Sum256(ciphertext)
	return Attachment{Kind: kind, SHA256: hex.EncodeToString(sum[:])}
}

// Matches reports whether ciphertext is what the attachment's digest was
// computed from. The comparison takes the same time whatever the bytes are.
func (at Attachment) Matches(ciphertext []byte) bool {
	want, err := hex.DecodeString(at.SHA256)
	if err != nil || len(want) != sha256.Size || !sha256Re.MatchString(at.SHA256) {
		return false
	}
	sum := sha256.Sum256(ciphertext)
	return subtle.ConstantTimeCompare(sum[:], want) == 1
}

func (at Attachment) encode() string {
	return at.Kind + ":" + attachmentHash + ":" + at.SHA256
}

func encodeAttachments(list []Attachment) (string, error) {
	if len(list) == 0 {
		return none, nil
	}
	if len(list) > MaxAttachments {
		return "", refuse(CodeFieldInvalid, "attachments: at most %d are allowed", MaxAttachments)
	}
	kinds := map[string]bool{}
	items := make([]string, len(list))
	for i, at := range list {
		if !nameRe.MatchString(at.Kind) {
			return "", refuse(CodeFieldInvalid, "attachments: entry %d does not have a valid kind", i+1)
		}
		if !sha256Re.MatchString(at.SHA256) {
			return "", refuse(CodeFieldInvalid, "attachments: entry %d does not have a %s digest of 64 lowercase hexadecimal characters", i+1, attachmentHash)
		}
		if kinds[at.Kind] {
			return "", refuse(CodeFieldInvalid, "attachments: a kind is listed twice")
		}
		kinds[at.Kind] = true
		items[i] = at.encode()
	}
	slices.Sort(items)
	return strings.Join(items, ","), nil
}

func decodeAttachments(v string) ([]Attachment, error) {
	if v == none {
		return nil, nil
	}
	if v == "" {
		return nil, refuse(CodeFieldInvalid, "attachments: an empty value is invalid; write the marker for none")
	}
	var out []Attachment
	for i, item := range strings.Split(v, ",") {
		part := strings.Split(item, ":")
		if len(part) != 3 {
			return nil, refuse(CodeFieldInvalid, "attachments: entry %d is not kind:%s:digest", i+1, attachmentHash)
		}
		if part[1] != attachmentHash {
			return nil, refuse(CodeFieldInvalid, "attachments: entry %d does not use %s", i+1, attachmentHash)
		}
		out = append(out, Attachment{Kind: part[0], SHA256: part[2]})
	}
	return out, nil
}

// Approval is the signed content of an approval.
type Approval struct {
	// Type is one-time or period.
	Type Type
	// Binding is plan or scope. A one-time approval is always bound to a
	// plan.
	Binding Binding
	// Environment is the one environment the approval is for. It has no
	// wildcard.
	Environment string

	// PlanID and PlanDigest name the plan (Binding plan only). Both are
	// opaque here.
	PlanID     string
	PlanDigest string

	// Operations, Components and Hosts are the scope (Binding scope only).
	// Each is a list or the explicit wildcard.
	Operations Set
	Components Set
	Hosts      Set

	// NotBefore is optional; the zero time means the approval is valid from
	// the moment it is accepted.
	NotBefore time.Time
	// Expires is required.
	Expires time.Time
	// MaxUses is optional and only allowed on a period approval; 0 means no
	// limit is stated.
	MaxUses int
	// Attachments lists the digests of the encrypted secrets that travel
	// with the approval; empty means none. A program that cannot take
	// delivery of the ciphertexts must refuse an approval that has any
	// (VerifiedApproval.RequireNoAttachments).
	Attachments []Attachment
	// Nonce makes two otherwise equal approvals distinct. See NewNonce.
	Nonce string
}

// NewNonce returns a fresh random nonce for an Approval.
func NewNonce() (string, error) {
	var b [NonceLen / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func encodeTime(field string, t time.Time) (string, error) {
	if t.IsZero() {
		return "", refuse(CodeFieldInvalid, "%s: a time is required", field)
	}
	if t.Nanosecond() != 0 {
		return "", refuse(CodeFieldInvalid, "%s: times are signed in whole seconds", field)
	}
	u := t.UTC()
	if u.Year() < 1970 || u.Year() > 9999 {
		return "", refuse(CodeFieldInvalid, "%s: the year is out of range", field)
	}
	return u.Format(timeLayout), nil
}

func decodeTime(field, v string) (time.Time, error) {
	t, err := time.Parse(timeLayout, v)
	if err != nil {
		return time.Time{}, refuse(CodeFieldInvalid, "%s: not a UTC time written as YYYY-MM-DDTHH:MM:SSZ", field)
	}
	return t, nil
}

// MarshalCanonical returns the exact bytes that are signed for a. It refuses
// an approval the format does not allow, so nothing invalid can be signed.
func (a Approval) MarshalCanonical() ([]byte, error) {
	var b strings.Builder
	line := func(k, v string) { b.WriteString(k + "=" + v + "\n") }

	b.WriteString(NamespaceApproval + "\n")

	switch {
	case a.Type == TypeOneTime && a.Binding == BindingPlan:
	case a.Type == TypePeriod && (a.Binding == BindingPlan || a.Binding == BindingScope):
	case a.Type != TypeOneTime && a.Type != TypePeriod:
		return nil, refuse(CodeFieldInvalid, "type: must be %s or %s", TypeOneTime, TypePeriod)
	case a.Binding != BindingPlan && a.Binding != BindingScope:
		return nil, refuse(CodeFieldInvalid, "binding: must be %s or %s", BindingPlan, BindingScope)
	default:
		return nil, refuse(CodeFieldInvalid, "binding: a %s approval must be bound to a plan", TypeOneTime)
	}
	line("type", string(a.Type))
	line("binding", string(a.Binding))

	if !nameRe.MatchString(a.Environment) {
		return nil, refuse(CodeFieldInvalid, "environment: one environment name is required")
	}
	line("environment", a.Environment)

	scopeSet := a.Operations.All || a.Components.All || a.Hosts.All ||
		len(a.Operations.Names)+len(a.Components.Names)+len(a.Hosts.Names) > 0
	if a.Binding == BindingPlan {
		if scopeSet {
			return nil, refuse(CodeFieldInvalid, "operations, components and hosts are not allowed on an approval bound to a plan")
		}
		if !opaqueRe.MatchString(a.PlanID) {
			return nil, refuse(CodeFieldInvalid, "plan-id: required")
		}
		if !opaqueRe.MatchString(a.PlanDigest) {
			return nil, refuse(CodeFieldInvalid, "plan-digest: required")
		}
		line("plan-id", a.PlanID)
		line("plan-digest", a.PlanDigest)
	} else {
		if a.PlanID != "" || a.PlanDigest != "" {
			return nil, refuse(CodeFieldInvalid, "plan-id and plan-digest are not allowed on an approval bound to a scope")
		}
		for _, f := range []struct {
			name string
			set  Set
			re   *regexp.Regexp
		}{
			{"operations", a.Operations, nameRe},
			{"components", a.Components, nameRe},
			{"hosts", a.Hosts, hostRe},
		} {
			v, err := f.set.encode(f.name, f.re)
			if err != nil {
				return nil, err
			}
			line(f.name, v)
		}
	}

	notBefore := none
	if !a.NotBefore.IsZero() {
		v, err := encodeTime("not-before", a.NotBefore)
		if err != nil {
			return nil, err
		}
		notBefore = v
	}
	if a.Expires.IsZero() {
		return nil, refuse(CodeFieldInvalid, "expires: every approval must have an expiry time")
	}
	expires, err := encodeTime("expires", a.Expires)
	if err != nil {
		return nil, err
	}
	if !a.NotBefore.IsZero() && !a.Expires.After(a.NotBefore) {
		return nil, refuse(CodeFieldInvalid, "expires: must be later than not-before")
	}
	line("not-before", notBefore)
	line("expires", expires)

	maxUses := none
	switch {
	case a.MaxUses == 0:
	case a.Type == TypeOneTime:
		return nil, refuse(CodeFieldInvalid, "max-uses: not allowed on a %s approval", TypeOneTime)
	case a.MaxUses < 0 || a.MaxUses > MaxUsesLimit:
		return nil, refuse(CodeFieldInvalid, "max-uses: must be between 1 and %d", MaxUsesLimit)
	default:
		maxUses = strconv.Itoa(a.MaxUses)
	}
	line("max-uses", maxUses)

	attachments, err := encodeAttachments(a.Attachments)
	if err != nil {
		return nil, err
	}
	line("attachments", attachments)

	if !nonceRe.MatchString(a.Nonce) {
		return nil, refuse(CodeFieldInvalid, "nonce: %d lowercase hexadecimal characters are required", NonceLen)
	}
	line("nonce", a.Nonce)

	return []byte(b.String()), nil
}

// fields reads signed content: a header line, then "key=value" lines, every
// line ended by one LF, printable ASCII only. It checks that the header is
// the wanted namespace and returns the lines after it.
func fields(b []byte, want string) ([][2]string, error) {
	for _, c := range b {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return nil, refuse(CodeMalformed, "signed content has a byte outside printable ASCII and LF")
		}
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, refuse(CodeMalformed, "signed content does not end with a line feed")
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if err := checkNamespace("signed content", lines[0], want); err != nil {
		return nil, err
	}
	out := make([][2]string, 0, len(lines)-1)
	for i, l := range lines[1:] {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, refuse(CodeMalformed, "line %d of the signed content is not key=value", i+2)
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

// reader hands out the fields in the one order the format allows.
type reader struct {
	kv  [][2]string
	pos int
}

func (r *reader) next(key string) (string, error) {
	if r.pos >= len(r.kv) {
		return "", refuse(CodeMalformed, "field %s is missing", key)
	}
	got := r.kv[r.pos]
	if got[0] != key {
		return "", refuse(CodeMalformed, "field %s is missing or out of order", key)
	}
	r.pos++
	return got[1], nil
}

func (r *reader) end() error {
	if r.pos != len(r.kv) {
		return refuse(CodeMalformed, "signed content has a field the format does not define")
	}
	return nil
}

// ParseApproval reads the signed content of an approval. It accepts exactly
// what MarshalCanonical produces: any other spelling of the same values is
// refused.
func ParseApproval(b []byte) (Approval, error) {
	kv, err := fields(b, NamespaceApproval)
	if err != nil {
		return Approval{}, err
	}
	r := &reader{kv: kv}
	var a Approval
	var v string
	get := func(key string) bool {
		if err != nil {
			return false
		}
		v, err = r.next(key)
		return err == nil
	}

	if get("type") {
		a.Type = Type(v)
	}
	if get("binding") {
		a.Binding = Binding(v)
	}
	if get("environment") {
		a.Environment = v
	}
	if err != nil {
		return Approval{}, err
	}
	switch a.Binding {
	case BindingPlan:
		if get("plan-id") {
			a.PlanID = v
		}
		if get("plan-digest") {
			a.PlanDigest = v
		}
	case BindingScope:
		for _, f := range []struct {
			name string
			set  *Set
		}{{"operations", &a.Operations}, {"components", &a.Components}, {"hosts", &a.Hosts}} {
			if get(f.name) {
				*f.set, err = decodeSet(f.name, v)
			}
		}
	default:
		return Approval{}, refuse(CodeFieldInvalid, "binding: must be %s or %s", BindingPlan, BindingScope)
	}
	if get("not-before") && v != none {
		a.NotBefore, err = decodeTime("not-before", v)
	}
	if get("expires") {
		if v == none || v == "" {
			err = refuse(CodeFieldInvalid, "expires: every approval must have an expiry time")
		} else {
			a.Expires, err = decodeTime("expires", v)
		}
	}
	if get("max-uses") && v != none {
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 1 {
			err = refuse(CodeFieldInvalid, "max-uses: must be a count from 1 to %d, or the marker for none", MaxUsesLimit)
		}
		a.MaxUses = n
	}
	if get("attachments") {
		a.Attachments, err = decodeAttachments(v)
	}
	if get("nonce") {
		a.Nonce = v
	}
	if err == nil {
		err = r.end()
	}
	if err != nil {
		return Approval{}, err
	}
	again, err := a.MarshalCanonical()
	if err != nil {
		return Approval{}, err
	}
	if !bytes.Equal(again, b) {
		return Approval{}, refuse(CodeMalformed, "signed content is not in canonical form")
	}
	return a, nil
}

// CheckTime reports whether the approval can be used at now: not before its
// not-before time, and not at or after its expiry.
func (a Approval) CheckTime(now time.Time) error {
	if !a.NotBefore.IsZero() && now.Before(a.NotBefore) {
		return refuse(CodeApprovalNotYetValid, "the approval is not valid before %s", a.NotBefore.UTC().Format(timeLayout))
	}
	if !now.Before(a.Expires) {
		return refuse(CodeApprovalExpired, "the approval expired at %s", a.Expires.UTC().Format(timeLayout))
	}
	return nil
}

// ID returns the approval id: "apr-" and the first 40 hexadecimal characters
// of the SHA-256 of the signed content. It is not a field of the signed
// content; the signing side and every verifying side compute it from the
// same bytes, so they all see one value, and sending an approval again
// yields the same id.
func (a Approval) ID() (string, error) {
	b, err := a.MarshalCanonical()
	if err != nil {
		return "", err
	}
	return idOf(b), nil
}

func idOf(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "apr-" + hex.EncodeToString(sum[:20])
}

// Revocation is the signed content of a revocation.
type Revocation struct {
	// ApprovalID is the full id of the approval being revoked. A prefix is
	// not accepted.
	ApprovalID string
	// Environment is the environment of that approval.
	Environment string
	// Time is when the revocation was signed.
	Time time.Time
}

// MarshalCanonical returns the exact bytes that are signed for r.
func (r Revocation) MarshalCanonical() ([]byte, error) {
	if !idRe.MatchString(r.ApprovalID) {
		return nil, refuse(CodeFieldInvalid, "approval-id: the full approval id is required")
	}
	if !nameRe.MatchString(r.Environment) {
		return nil, refuse(CodeFieldInvalid, "environment: one environment name is required")
	}
	t, err := encodeTime("time", r.Time)
	if err != nil {
		return nil, err
	}
	return []byte(NamespaceRevocation + "\n" +
		"approval-id=" + r.ApprovalID + "\n" +
		"environment=" + r.Environment + "\n" +
		"time=" + t + "\n"), nil
}

// ParseRevocation reads the signed content of a revocation, accepting
// exactly what MarshalCanonical produces.
func ParseRevocation(b []byte) (Revocation, error) {
	kv, err := fields(b, NamespaceRevocation)
	if err != nil {
		return Revocation{}, err
	}
	rd := &reader{kv: kv}
	var r Revocation
	if r.ApprovalID, err = rd.next("approval-id"); err != nil {
		return Revocation{}, err
	}
	if r.Environment, err = rd.next("environment"); err != nil {
		return Revocation{}, err
	}
	v, err := rd.next("time")
	if err != nil {
		return Revocation{}, err
	}
	if r.Time, err = decodeTime("time", v); err != nil {
		return Revocation{}, err
	}
	if err := rd.end(); err != nil {
		return Revocation{}, err
	}
	again, err := r.MarshalCanonical()
	if err != nil {
		return Revocation{}, err
	}
	if !bytes.Equal(again, b) {
		return Revocation{}, refuse(CodeMalformed, "signed content is not in canonical form")
	}
	return r, nil
}

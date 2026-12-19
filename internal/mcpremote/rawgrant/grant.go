package rawgrant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/kjelly/pilot/internal/networkcheck"
)

// Grant schema and limits.
const (
	// Schema is the grant's schema field.
	Schema = "pilot-mcp-raw-grant/v1"
	// Namespace is the SSHSIG namespace a grant is signed in
	// (`ssh-keygen -Y sign -n pilot-mcp-raw-grant`). A signature made for
	// another purpose, whatever key made it, does not verify here.
	Namespace = "pilot-mcp-raw-grant"
	// MaxGrantBytes bounds a grant file.
	MaxGrantBytes = 16 << 10
	// MaxWindow is the longest a grant may be valid (not_after - not_before).
	MaxWindow = 12 * time.Hour
	// MaxHosts bounds the hosts one grant names.
	MaxHosts = 32
	// MaxReasonRunes bounds the approver's stated reason.
	MaxReasonRunes = 200
	maxHostBytes   = 255 // NAME_MAX: no inventory host name is longer
	timeLayout     = "2006-01-02T15:04:05Z"
)

// Grant is the approver's signed statement: this environment, this
// configuration snapshot, these inventory hosts, this window. It is the
// whole of the authorization; nothing in it is a client-supplied value.
type Grant struct {
	Schema        string
	ID            string
	Env           string
	Principal     string
	Hosts         []string
	ContentDigest string
	CommitSHA     string
	NotBefore     time.Time
	NotAfter      time.Time
	Reason        string
}

var (
	principalPattern = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)
	digestPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitPattern    = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	grantKeys        = []string{"schema", "id", "env", "principal", "hosts", "content_digest", "commit_sha", "not_before", "not_after", "reason"}
)

// ParseGrant reads a grant strictly: exactly one JSON object whose keys are
// the schema's, each once and spelled exactly (encoding/json would accept
// "ID" for "id" and the last of two "id" keys), strings where strings are
// specified, UTC times, and every value in its documented range. It does
// not look at the clock or the environment (see Check) and it does not
// verify the signature: the caller verifies the same bytes.
//
// A grant whose window is longer than MaxWindow is refused with
// ReasonWindowTooLong, any other malformation with ReasonGrantInvalid.
func ParseGrant(data []byte) (Grant, error) {
	switch {
	case len(data) == 0:
		return Grant{}, deny(ReasonGrantInvalid, "the grant file is empty")
	case len(data) > MaxGrantBytes:
		return Grant{}, deny(ReasonGrantInvalid, "the grant is larger than %d bytes", MaxGrantBytes)
	case !utf8.Valid(data):
		return Grant{}, deny(ReasonGrantInvalid, "the grant is not valid UTF-8")
	}
	fields, hosts, err := scanGrant(data)
	if err != nil {
		return Grant{}, deny(ReasonGrantInvalid, "%v", err)
	}
	g := Grant{
		Schema: fields["schema"], ID: fields["id"], Env: fields["env"], Principal: fields["principal"],
		Hosts: hosts, ContentDigest: fields["content_digest"], CommitSHA: fields["commit_sha"], Reason: fields["reason"],
	}
	for _, key := range grantKeys {
		if _, ok := fields[key]; !ok && key != "hosts" && key != "commit_sha" {
			return Grant{}, deny(ReasonGrantInvalid, "%s is missing", key)
		}
	}
	switch {
	case g.Schema != Schema:
		return Grant{}, deny(ReasonGrantInvalid, "schema must be %q", Schema)
	case !mcpwire.ValidGrantID(g.ID):
		return Grant{}, deny(ReasonGrantInvalid, "id must be 32 lowercase hexadecimal characters")
	case !mcpwire.ValidEnv(g.Env):
		return Grant{}, deny(ReasonGrantInvalid, "env must be one of %s", strings.Join(mcpwire.Envs, ", "))
	case !principalPattern.MatchString(g.Principal) || strings.HasPrefix(g.Principal, "-"):
		return Grant{}, deny(ReasonGrantInvalid, "principal must match %s and not start with '-'", principalPattern)
	case !digestPattern.MatchString(g.ContentDigest):
		return Grant{}, deny(ReasonGrantInvalid, "content_digest must be 64 lowercase hexadecimal characters")
	case g.CommitSHA != "" && !commitPattern.MatchString(g.CommitSHA):
		return Grant{}, deny(ReasonGrantInvalid, "commit_sha must be a full 40 or 64 character lowercase hexadecimal SHA")
	}
	if err := checkHosts(g.Hosts); err != nil {
		return Grant{}, err
	}
	if err := checkReason(g.Reason); err != nil {
		return Grant{}, err
	}
	if g.NotBefore, err = parseTime("not_before", fields["not_before"]); err != nil {
		return Grant{}, err
	}
	if g.NotAfter, err = parseTime("not_after", fields["not_after"]); err != nil {
		return Grant{}, err
	}
	switch {
	case !g.NotBefore.Before(g.NotAfter):
		return Grant{}, deny(ReasonGrantInvalid, "not_before must be earlier than not_after")
	case g.NotAfter.Sub(g.NotBefore) > MaxWindow:
		return Grant{}, deny(ReasonWindowTooLong, "the window is %s; a grant may be valid for at most %s", g.NotAfter.Sub(g.NotBefore), MaxWindow)
	}
	return g, nil
}

// scanGrant walks the JSON tokens of data. It returns the string fields and
// the hosts array, and an error for anything the schema does not allow.
func scanGrant(data []byte) (map[string]string, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, errors.New("the grant must be one JSON object")
	}
	fields := map[string]string{}
	var hosts []string
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
		}
		key, _ := kt.(string)
		switch {
		case !slices.Contains(grantKeys, key):
			return nil, nil, fmt.Errorf("unknown field %s", quoteShort(key))
		case seen[key]:
			return nil, nil, fmt.Errorf("duplicate field %s", key)
		}
		seen[key] = true
		vt, err := dec.Token()
		if err != nil {
			return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
		}
		if key == "hosts" {
			if d, ok := vt.(json.Delim); !ok || d != '[' {
				return nil, nil, errors.New("hosts must be an array of strings")
			}
			for dec.More() {
				ht, err := dec.Token()
				if err != nil {
					return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
				}
				h, ok := ht.(string)
				if !ok {
					return nil, nil, errors.New("hosts must be an array of strings")
				}
				hosts = append(hosts, h)
				if len(hosts) > MaxHosts {
					return nil, nil, fmt.Errorf("a grant names at most %d hosts", MaxHosts)
				}
			}
			if _, err := dec.Token(); err != nil { // the closing ]
				return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
			}
			continue
		}
		s, ok := vt.(string)
		if !ok {
			return nil, nil, fmt.Errorf("%s must be a string", key)
		}
		fields[key] = s
	}
	if _, err := dec.Token(); err != nil { // the closing }
		return nil, nil, fmt.Errorf("the grant is not JSON: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("the grant has data after its JSON object")
	}
	if !seen["hosts"] {
		return nil, nil, errors.New("hosts is missing")
	}
	return fields, hosts, nil
}

// quoteShort quotes s for an error message, cut to a length that cannot
// flood a log line.
func quoteShort(s string) string {
	if len(s) > 40 {
		s = s[:40] + "…"
	}
	return fmt.Sprintf("%q", s)
}

func checkHosts(hosts []string) error {
	if len(hosts) < 1 || len(hosts) > MaxHosts {
		return deny(ReasonGrantInvalid, "hosts must name between 1 and %d hosts", MaxHosts)
	}
	for i, h := range hosts {
		if len(h) > maxHostBytes {
			return deny(ReasonGrantInvalid, "hosts[%d] is longer than %d bytes", i, maxHostBytes)
		}
		// The same rule pilot_diagnose_run applies to a caller's host: an exact
		// name, never a pattern, a group or a list. ValidateHost also wants
		// the host to exist, so give it an inventory that holds only this one.
		one := networkcheck.ResolvedInventory{HostVars: map[string]map[string]any{h: {}}}
		if err := diagnose.ValidateHost(one, h); err != nil {
			return deny(ReasonGrantInvalid, "hosts[%d] %s is not an exact host name", i, quoteShort(h))
		}
		if slices.Contains(hosts[:i], h) {
			return deny(ReasonGrantInvalid, "hosts[%d] %s is listed twice", i, quoteShort(h))
		}
	}
	return nil
}

func checkReason(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return deny(ReasonGrantInvalid, "reason is required: say why this access is needed")
	}
	if utf8.RuneCountInString(reason) > MaxReasonRunes {
		return deny(ReasonGrantInvalid, "reason is longer than %d characters", MaxReasonRunes)
	}
	for _, r := range reason {
		if !unicode.IsPrint(r) {
			return deny(ReasonGrantInvalid, "reason contains a character that does not print")
		}
	}
	return nil
}

func parseTime(field, s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	// Parse accepts a fraction of a second the layout does not have; the
	// grant's times are exactly whole seconds.
	if err != nil || t.Format(timeLayout) != s {
		return time.Time{}, deny(ReasonGrantInvalid, "%s must be a UTC time like 2006-01-02T15:04:05Z", field)
	}
	return t, nil
}

// Check applies what only the session can know: the grant is for this file,
// this environment and this configuration snapshot, and now is inside its
// window. It is called at startup and again on every call.
func (g Grant) Check(id, env, contentDigest string, now time.Time) error {
	switch {
	case g.ID != id:
		return deny(ReasonGrantInvalid, "the grant's id does not match the file name it was installed under")
	case g.Env != env:
		return deny(ReasonEnvMismatch, "the grant is for %s, this session is %s", g.Env, env)
	case g.ContentDigest != contentDigest:
		return deny(ReasonDigestMismatch, "the grant was approved for another configuration snapshot (content_digest differs)")
	case now.Before(g.NotBefore):
		return deny(ReasonNotYetValid, "the grant is valid from %s", g.NotBefore.Format(timeLayout))
	case !now.Before(g.NotAfter):
		return deny(ReasonExpired, "the grant ended at %s", g.NotAfter.Format(timeLayout))
	}
	return nil
}

// Has reports whether host is one of the grant's hosts. The comparison is
// exact, including case: an inventory name is case-sensitive.
func (g Grant) Has(host string) bool { return slices.Contains(g.Hosts, host) }

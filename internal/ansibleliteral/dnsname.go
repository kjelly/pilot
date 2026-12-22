package ansibleliteral

import (
	"errors"
	"net"
	"regexp"
	"strings"
)

// The one definition of "a DNS name pilot is willing to build an identity from":
// a host's FQDN in a decommission (providers.CanonicalFreeIPAFQDN), the
// freeipa_domain a roster host or an nfs service principal is derived from
// (inventory.FreeIPADomain, RosterHostFQDN). A name that passes is lowercase
// letters, digits and '-' in dot separated labels of at most 63 characters, so
// it can never carry a template, a quote, a space or a path.

var canonicalHostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ErrNotCanonicalDNSName is the refusal of text that is not a canonical DNS name
// (CanonicalFQDN, CanonicalDomain). It never carries the text.
var ErrNotCanonicalDNSName = errors.New("not a canonical DNS name")

func canonicalName(value string, needDot bool) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if name == "" || len(name) > 253 || (needDot && !strings.Contains(name, ".")) || net.ParseIP(name) != nil {
		return "", ErrNotCanonicalDNSName
	}
	for _, label := range strings.Split(name, ".") {
		if !canonicalHostLabel.MatchString(label) {
			return "", ErrNotCanonicalDNSName
		}
	}
	return name, nil
}

// CanonicalFQDN returns value lowercased, without a trailing dot, when it is a
// fully qualified DNS name (at least two labels, not an IP address); an error
// that does not repeat the text otherwise.
func CanonicalFQDN(value string) (string, error) { return canonicalName(value, true) }

// CanonicalDomain is CanonicalFQDN for a domain, which may be a single label.
func CanonicalDomain(value string) (string, error) { return canonicalName(value, false) }

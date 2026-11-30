package cmd

import (
	"errors"
	"fmt"
	"slices"

	"github.com/kjelly/pilot/internal/ansible"
)

// What the commands that read `ansible-inventory --list` do with ansible-core 2.22's secret
// masking (issue #456). From 2.22 on, Ansible prints ansible.MaskPlaceholder in place of every
// vault-decrypted value, in whole or in part, in the keys as well as the values, and a masked number
// is printed unquoted, so the listing may not even be JSON. Nothing in such a listing is a
// credential, an address or a host name to act on where the placeholder is: a reader that takes a
// value out of it either refuses by name with the cause, or never reads that value.
//
// The generic loader (loadDeployInventorySnapshotWithArgs) is where the listing becomes a
// snapshot, so the two things that make a read of a masked listing wrong are settled here once:
// a document that does not parse and holds the placeholder says why (listingParseError), and the
// variables of one host are read through hostVarsOf, which refuses a host whose entry is not all
// there because its name, or the name of one of its variables, was masked. The guard
// TestRegression_ListingReadersAreClassifiedAgainstMasking keeps a new reader of either from
// landing unclassified.

// errAnsibleMasked is what a read of masked Ansible output wraps: errors.Is finds it, so a caller
// that can still say something useful about the run (the Go engine's password source) tells a
// listing it cannot trust because of the masking from one that is simply not there.
var errAnsibleMasked = errors.New("ansible-inventory printed a masked listing")

// listingParseError is the error of a listing (raw) that did not parse (cause): a document that
// holds the placeholder says so, since a masked number or a masked name is the usual reason it is
// not JSON and "invalid character" does not say that. The text of the document is never in the
// error: a JSON syntax error quotes one character of it at most, and cause is wrapped as it came.
func listingParseError(what, raw string, cause error) error {
	if !ansible.Masked(raw) {
		return fmt.Errorf("%s: %w", what, cause)
	}
	return fmt.Errorf("%s: %w (%s): %w", what, errAnsibleMasked, ansible.MaskedCause, cause)
}

// maskedVariableName reports whether any variable name of vars holds the placeholder. It is the
// one predicate for "a variable that is read by name may be the one that is missing": the host
// entry of a listing (hostVarsOf) and the extra vars of the target-group listing
// (targetGroupFromExtraVars) both ask it, so the two cannot drift
// (TestRegression_ListingReadersAreClassifiedAgainstMasking keeps both calling it).
func maskedVariableName(vars map[string]any) bool {
	for name := range vars {
		if ansible.Masked(name) {
			return true
		}
	}
	return false
}

// namesHost reports whether the listing names host in a group (the hosts of a group are listed
// even when the host has no variables of its own).
func (s deployInventorySnapshot) namesHost(host string) bool {
	for _, hosts := range s.Groups {
		if slices.Contains(hosts, host) {
			return true
		}
	}
	return false
}

// hostVarsOf is the variables the listing holds for host: the one way a command that decides a
// credential, a connection or a lock target reads them. ok is false for a host the listing has no
// variables for (as before: a host with none is not an entry of `_meta.hostvars`), and the
// variables are then nil.
//
// It is an error (errors.Is errAnsibleMasked) when what the listing holds cannot be taken to be all
// of host's variables because Ansible masked part of the listing:
//   - the host name asked for holds the placeholder (a name that came out of a masked group list);
//   - one of host's variable names holds it, so a variable the caller reads by name (ansible_host,
//     a password's variable) may be the one that is missing;
//   - the host has no entry, is named in no group, and the listing holds the placeholder: its name
//     is the masked key, such as `ipa-1.<placeholder>` where a vault value is the domain. A host the
//     groups do name and that has no entry has no variables, masked or not, and is no refusal.
//
// A listing with no placeholder is read exactly as it always was.
func (s deployInventorySnapshot) hostVarsOf(host string) (vars map[string]any, ok bool, err error) {
	if ansible.Masked(host) {
		return nil, false, fmt.Errorf("%w (%s): the name of the host holds the placeholder, so it is not the name of anything", errAnsibleMasked, ansible.MaskedCause)
	}
	vars, ok = s.HostVars[host]
	if ok {
		if maskedVariableName(vars) {
			return nil, false, fmt.Errorf("%w (%s): a variable name of %s holds the placeholder, so a variable that is read by name may be the one that is missing", errAnsibleMasked, ansible.MaskedCause, host)
		}
		return vars, true, nil
	}
	if ansible.Masked(s.Raw) && !s.namesHost(host) {
		return nil, false, fmt.Errorf("%w (%s): %s has no variables in the listing and no group lists it, so its name is the masked one", errAnsibleMasked, ansible.MaskedCause, host)
	}
	return nil, false, nil
}

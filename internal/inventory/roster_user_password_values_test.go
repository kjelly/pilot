package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// printed is the placeholder as ansible-core 2.22.0 prints it (the real captures are in
// cmd/pilot/cmd/testdata/ansible-inventory-masked). The tests spell it themselves on purpose and
// TestThePlaceholderTheseRowsUseIsTheOneThePackageReads keeps the two equal.
const printed = "$REDACTED$"

// A user's password.initial that is exactly one bare {{ name }} is resolved from
// the run's variables by one resolver (RosterRunVars.UserInitialPassword). Every
// gate below has a row that passes and a row that triggers (AGENTS.md section
// 5.12), and the rows that trigger name the reason, so a different gate cannot
// pass for the one under test. Ansible's own behaviour for the same rows is the
// oracle test's (TestRosterUserPasswordValuesMatchAnsible); this table is its
// twin, without ansible-playbook.

func TestUserInitialPasswordResolvesOnlyWhatTheRunDecides(t *testing.T) {
	const ok = PasswordValueOK
	for _, tc := range []struct {
		name     string
		template string
		vars     string
		extra    []string
		want     string
		reason   PasswordValueReason
	}{
		// ---- G1: the template must be exactly one bare reference ----
		{"a bare reference", `{{ v }}`, `{"v": "pw-1"}`, nil, "pw-1", ok},
		{"a bare reference without spaces", `{{v}}`, `{"v": "pw-1"}`, nil, "pw-1", ok},
		{"whitespace control", `{{- v -}}`, `{"v": "pw-1"}`, nil, "pw-1", ok},
		{"a filter", `{{ v | default('') }}`, `{"v": "pw-1"}`, nil, "", PasswordReasonNotBare},
		{"a concatenation", `{{ a ~ b }}`, `{"a": "x", "b": "y"}`, nil, "", PasswordReasonNotBare},
		{"text before it", `x{{ v }}`, `{"v": "pw-1"}`, nil, "", PasswordReasonNotBare},
		{"text after it", `{{ v }}x`, `{"v": "pw-1"}`, nil, "", PasswordReasonNotBare},
		{"an attribute", `{{ v.sub }}`, `{"v": {"sub": "pw-1"}}`, nil, "", PasswordReasonNotBare},
		{"a raw block", `{% raw %}{{ v }}{% endraw %}`, `{"v": "pw-1"}`, nil, "", PasswordReasonNotBare},
		{"two references", `{{ a }}{{ b }}`, `{"a": "x", "b": "y"}`, nil, "", PasswordReasonNotBare},
		{"a lookup", `{{ lookup('env', 'HOME') }}`, `{}`, nil, "", PasswordReasonNotBare},
		{"a Jinja word", `{{ not }}`, `{}`, nil, "", PasswordReasonNotBare},
		{"a plain string", `pw-1`, `{"pw-1": "other"}`, nil, "", PasswordReasonNotBare},

		// ---- G5: what the lookup follows ----
		{"a vault string", `{{ v }}`, `{"v": "Pa ss"}`, nil, "Pa ss", ok},
		{"leading and trailing spaces are kept", `{{ v }}`, `{"v": "  pw  "}`, nil, "  pw  ", ok},
		{"a whitespace-only string is a password too", `{{ v }}`, `{"v": "   "}`, nil, "   ", ok},
		{"a chain of two", `{{ a }}`, `{"a": "{{ b }}", "b": "pw-1"}`, nil, "pw-1", ok},
		{"a chain with whitespace control", `{{ a }}`, `{"a": "{{- b -}}", "b": "pw-1"}`, nil, "pw-1", ok},
		// {"__ansible_unsafe": x} is what a genuine !unsafe string and a literal YAML mapping both list as
		// (ansible-core 2.19.2), and Ansible sends the first as text and the second as the JSON of a dict:
		// refused, with or without {{ in the text, at the end of a chain too.
		{"a value that is the __ansible_unsafe marker holding {{", `{{ v }}`, `{"v": {"__ansible_unsafe": "a{{ b }}c"}}`, nil, "", PasswordReasonUnsafeMarker},
		{"a value that is the __ansible_unsafe marker holding plain text", `{{ v }}`, `{"v": {"__ansible_unsafe": "pw-1"}}`, nil, "", PasswordReasonUnsafeMarker},
		{"the __ansible_unsafe marker at the end of a chain", `{{ a }}`, `{"a": "{{ b }}", "b": {"__ansible_unsafe": "pw-1"}}`, nil, "", PasswordReasonUnsafeMarker},
		{"the __ansible_unsafe marker holding a number is not a string", `{{ v }}`, `{"v": {"__ansible_unsafe": 5}}`, nil, "", PasswordReasonNotString},
		{"a mapping with two keys, one of them __ansible_unsafe, is not a string", `{{ v }}`, `{"v": {"__ansible_unsafe": "x", "other": "y"}}`, nil, "", PasswordReasonNotString},
		{"an undefined variable", `{{ v }}`, `{}`, nil, "", PasswordReasonUndefined},
		{"undefined at the end of a chain", `{{ a }}`, `{"a": "{{ b }}"}`, nil, "", PasswordReasonUndefined},
		{"a play var of the identity playbook", `{{ ipa_domain }}`, `{"ipa_domain": "ipa.test"}`, nil, "", PasswordReasonShadowed},
		{"a name the settings task sets: identity_admin_password", `{{ identity_admin_password }}`, `{"identity_admin_password": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a name the settings task sets: identity_admin_principal", `{{ identity_admin_principal }}`, `{"identity_admin_principal": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a name the settings task sets: ipa_hbac_services", `{{ ipa_hbac_services }}`, `{"ipa_hbac_services": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a name the settings task sets: ipa_sudo_command_groups", `{{ ipa_sudo_command_groups }}`, `{"ipa_sudo_command_groups": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"the loop variable of the normalize task", `{{ item }}`, `{"item": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a task variable of the normalize task", `{{ pilot_identity_roster_user }}`, `{"pilot_identity_roster_user": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"pilot's own -e name: freeipa_roster_file", `{{ freeipa_roster_file }}`, `{"freeipa_roster_file": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"pilot's own -e name: target_group", `{{ target_group }}`, `{"target_group": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"pilot's own -e name: pilot_deferred_hosts", `{{ pilot_deferred_hosts }}`, `{"pilot_deferred_hosts": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"pilot's own -e name: pilot_identity_users_groups_engine", `{{ pilot_identity_users_groups_engine }}`, `{"pilot_identity_users_groups_engine": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"pilot's own -e name: pilot_identity_auth_cache_output", `{{ pilot_identity_auth_cache_output }}`, `{"pilot_identity_auth_cache_output": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a shadowed name at the end of a chain", `{{ a }}`, `{"a": "{{ identity_admin_password }}", "identity_admin_password": "inventory-value"}`, nil, "", PasswordReasonShadowed},
		{"a magic variable: inventory_hostname", `{{ inventory_hostname }}`, `{}`, nil, "", PasswordReasonReserved},
		{"an ansible_ variable", `{{ ansible_host }}`, `{"ansible_host": "192.0.2.1"}`, nil, "", PasswordReasonReserved},
		{"a role_ variable", `{{ role_default_password }}`, `{"role_default_password": "inventory-value"}`, nil, "", PasswordReasonReserved},
		{"a Jinja global", `{{ range }}`, `{}`, nil, "", PasswordReasonReserved},
		{"a reserved name at the end of a chain", `{{ a }}`, `{"a": "{{ role_x }}", "role_x": "inventory-value"}`, nil, "", PasswordReasonReserved},
		{"a name passed with -e that the listing does not hold", `{{ v }}`, `{}`, []string{"v"}, "", PasswordReasonShadowed},
		{"an inline !vault value", `{{ v }}`, `{"v": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256"}}`, nil, "", PasswordReasonInlineVault},
		{"an inline !vault value at the end of a chain", `{{ a }}`, `{"a": "{{ v }}", "v": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256"}}`, nil, "", PasswordReasonInlineVault},
		{"a value that is a template that is not bare", `{{ v }}`, `{"v": "a{{ b }}"}`, nil, "", PasswordReasonNestedTemplate},
		{"a value with a filter", `{{ v }}`, `{"v": "{{ b | default('x') }}", "b": "y"}`, nil, "", PasswordReasonNestedTemplate},
		{"a cycle", `{{ a }}`, `{"a": "{{ b }}", "b": "{{ a }}"}`, nil, "", PasswordReasonChain},
		{"a reference to itself", `{{ a }}`, `{"a": "{{ a }}"}`, nil, "", PasswordReasonChain},
		// The first name and eight more are followed (the spec and the runbook say eight):
		// nine names resolve, ten do not. The counts are literal on purpose: the oracle's
		// rows are relative to maxRunVarHops, so this is what pins the number itself.
		{"a chain of nine names, the bound", `{{ v1 }}`, chainVars(9), nil, "end", ok},
		{"a chain of ten names, past the bound", `{{ v1 }}`, chainVars(10), nil, "", PasswordReasonChain},

		// ---- G6: what the value must be ----
		{"an empty string", `{{ v }}`, `{"v": ""}`, nil, "", PasswordReasonEmpty},
		{"a literal mapping {__ansible_unsafe: \"\"} is the marker, not an empty string", `{{ v }}`, `{"v": {"__ansible_unsafe": ""}}`, nil, "", PasswordReasonUnsafeMarker},
		{"null", `{{ v }}`, `{"v": null}`, nil, "", PasswordReasonNotString},
		{"a number", `{{ v }}`, `{"v": 12345678}`, nil, "", PasswordReasonNotString},
		{"a boolean", `{{ v }}`, `{"v": true}`, nil, "", PasswordReasonNotString},
		{"a list", `{{ v }}`, `{"v": ["a"]}`, nil, "", PasswordReasonNotString},
		{"a mapping", `{{ v }}`, `{"v": {"a": "b"}}`, nil, "", PasswordReasonNotString},
		{"a string that looks like a number", `{{ v }}`, `{"v": "0123"}`, nil, "0123", ok},
		{"a string that looks like a boolean", `{{ v }}`, `{"v": "True"}`, nil, "True", ok},

		// ---- G8: what ansible-core 2.22 and later print in place of a secret ----
		// Each row has a twin above or below that passes: the same shape with a value Ansible
		// did not mask. Partial masking still holds real fragments of the value, so it is refused.
		{"a masked value", `{{ v }}`, `{"v": "` + printed + `"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a partly masked value", `{{ v }}`, `{"v": "Welcome-` + printed + `-1"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a value that ends in the placeholder", `{{ v }}`, `{"v": "head-` + printed + `"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a masked value at the end of a chain", `{{ a }}`, `{"a": "{{ b }}", "b": "` + printed + `"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a partly masked value at the end of a chain", `{{ a }}`, `{"a": "{{ b }}", "b": "x-` + printed + `-y"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a masked template, checked before the template parsing", `{{ v }}`, `{"v": "{{ ` + printed + ` }}"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a masked template that is not a bare reference", `{{ v }}`, `{"v": "a{{ b }}` + printed + `"}`, nil, "", PasswordReasonAnsibleMasked},
		{"a masked text inside the __ansible_unsafe marker", `{{ v }}`, `{"v": {"__ansible_unsafe": "` + printed + `"}}`, nil, "", PasswordReasonAnsibleMasked},
		{"a masked value that is a name the playbook defines is still the playbook's name", `{{ identity_admin_password }}`, `{"identity_admin_password": "` + printed + `"}`, nil, "", PasswordReasonShadowed},
		{"the placeholder without its closing dollar is a value", `{{ v }}`, `{"v": "$REDACTED"}`, nil, "$REDACTED", ok},
		{"a value that only holds the word", `{{ v }}`, `{"v": "REDACTED-1"}`, nil, "REDACTED-1", ok},

		// ---- G7: text that did not decode ----
		{"a value with U+FFFD", `{{ v }}`, "{\"v\": \"ab\\ufffdcd\"}", nil, "", PasswordReasonInvalidText},
		{"CJK, emoji and punctuation pass", `{{ v }}`, `{"v": "密碼-🔑-$HOME-%s-` + "`x`" + `"}`, nil, "密碼-🔑-$HOME-%s-`x`", ok},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := run(t, RosterConsumerFreeIPAIdentity, tc.vars, tc.extra...).UserInitialPassword(tc.template)
			if got != tc.want || reason != tc.reason {
				t.Fatalf("UserInitialPassword(%q) = (value kept: %v, %s), want (value kept: %v, %s)", tc.template, got != "", reason, tc.want != "", tc.reason)
			}
			if tc.reason != ok && got != "" {
				t.Fatal("a refusal carries a value")
			}
		})
	}
}

// chainVars is v1 -> v2 -> ... -> v<n> = "end": n names.
func chainVars(n int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, `"v%d": "{{ v%d }}", `, i, i+1)
	}
	fmt.Fprintf(&b, `"v%d": "end"}`, n)
	return b.String()
}

// Only the identity playbook renders a user's password: a run vars set for any
// other consumer decides nothing here.
func TestUserInitialPasswordIsOnlyForTheIdentityConsumer(t *testing.T) {
	r := run(t, RosterConsumerFreeIPANFSServer, `{"v": "pw-1"}`)
	if got, reason := r.UserInitialPassword(`{{ v }}`); got != "" || reason != PasswordReasonNoRunVars {
		t.Fatalf("an NFS run resolved a user's password: value kept %v, %s", got != "", reason)
	}
	if got, reason := (RosterRunVars{HostVars: map[string]any{"v": "pw-1"}}).UserInitialPassword(`{{ v }}`); got != "" || reason != PasswordReasonNoRunVars {
		t.Fatalf("a run of no consumer resolved a user's password: value kept %v, %s", got != "", reason)
	}
}

// The reason a name is not the inventory's is the set the playbook has defined
// when it CAPTURES the password, which is a superset of the first-render set the
// admin-password and server facts use: the facts keep deciding with the smaller
// set, and the password with the larger one.
func TestThePasswordNameSetIsALargerSetThanTheFactsUse(t *testing.T) {
	facts, capture := playbookDefinedNames(RosterConsumerFreeIPAIdentity), PasswordCaptureNames(RosterConsumerFreeIPAIdentity)
	for name := range facts {
		if !capture[name] {
			t.Errorf("%s shadows the inventory at the first render but not at the capture", name)
		}
	}
	for _, name := range []string{"identity_admin_password", "identity_admin_principal", "ipa_hbac_services", "ipa_sudo_command_groups", "item", "freeipa_roster_file", "pilot_identity_users_groups_engine"} {
		if !capture[name] || facts[name] {
			t.Errorf("%s: shadows at the capture = %v, at the first render = %v; want true and false", name, capture[name], facts[name])
		}
	}
	// The facts' own behaviour is unchanged: a run that defines identity_admin_password in the
	// inventory still lets ipa_admin_password's chain resolve through it.
	r := run(t, RosterConsumerFreeIPAIdentity, `{"ipa_admin_password": "{{ identity_admin_password }}", "identity_admin_password": "x"}`)
	if r.AdminPasswordProvided() != RosterFactYes {
		t.Fatal("the admin-password fact changed with the password name set")
	}
	if got, reason := r.UserInitialPassword(`{{ ipa_admin_password }}`); got != "" || reason != PasswordReasonShadowed {
		t.Fatalf("a password referring through identity_admin_password was resolved: value kept %v, %s", got != "", reason)
	}
}

// userRun is the run of a roster the tests below read.
func userRun(t *testing.T, vars string) *RosterRunVars {
	t.Helper()
	r := run(t, RosterConsumerFreeIPAIdentity, vars)
	return &r
}

func initialsOf(t *testing.T, roster string, r *RosterRunVars) map[string]RosterUserPassword {
	t.Helper()
	got, err := RosterUserPasswords([]byte(roster), r)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// RosterUserPasswords sends a bare reference only through the resolver, and every
// other form stays what it was.
func TestRosterUserPasswordsResolvesABareReferenceThroughTheRun(t *testing.T) {
	secret := sentinelSecret(t)
	roster := "schema_version: 3\nusers:\n" +
		"  - {name: bare, password: {initial: \"{{ v }}\"}}\n" +
		"  - {name: missing, password: {initial: \"{{ nope }}\"}}\n" +
		"  - {name: filtered, password: {initial: \"{{ v | default('') }}\"}}\n" +
		"  - {name: literal, password: {initial: \"plain\"}}\n" +
		"  - {name: none}\n"
	vars := `{"v": "` + secret + `"}`

	t.Run("with the run's variables", func(t *testing.T) {
		got := initialsOf(t, roster, userRun(t, vars))
		if bare := got["bare"]; bare.Form != PasswordTemplate || bare.Reason != PasswordValueOK || bare.Value != secret || bare.Var != "v" || !bare.Sendable() {
			t.Fatalf("bare = %v (value matches %v)", bare, bare.Value == secret)
		}
		if m := got["missing"]; m.Reason != PasswordReasonUndefined || m.Value != "" || m.Sendable() || m.Var != "nope" {
			t.Fatalf("missing = %v", m)
		}
		if f := got["filtered"]; f.Reason != PasswordReasonNotBare || f.Value != "" || f.Sendable() || f.Var != "" {
			t.Fatalf("filtered = %v", f)
		}
		if l := got["literal"]; l.Form != PasswordLiteral || l.Value != "plain" || !l.Sendable() {
			t.Fatalf("literal = %v", l)
		}
		if n := got["none"]; n.Form != PasswordAbsent || n.Sendable() {
			t.Fatalf("none = %v", n)
		}
	})
	t.Run("a run whose variables were not read", func(t *testing.T) {
		got := initialsOf(t, roster, nil)
		if bare := got["bare"]; bare.Reason != PasswordReasonNoRunVars || bare.Value != "" || bare.Sendable() || bare.Var != "v" {
			t.Fatalf("bare with no run variables = %v", bare)
		}
		// A literal needs no variables.
		if !got["literal"].Sendable() {
			t.Fatal("a literal depends on the run's variables")
		}
		// A reference that is not bare is not bare, with or without them.
		if f := got["filtered"]; f.Reason != PasswordReasonNotBare {
			t.Fatalf("filtered with no run variables = %v", f)
		}
	})
}

// G2: !unsafe above the value makes it a literal, as it does for Ansible, and a
// value shared between !unsafe and normal YAML is ambiguous. A trigger row for each
// of the two, and the plain template that passes.
func TestRosterUserPasswordsJudgesATemplateWithItsTrust(t *testing.T) {
	secret := sentinelSecret(t)
	r := userRun(t, `{"x": "`+secret+`"}`)
	for _, tc := range []struct {
		name   string
		roster string
		users  []string // the users the row is about
		form   PasswordForm
		value  string
		reason PasswordValueReason
	}{
		{"a plain template resolves", "users:\n  - {name: u, password: {initial: \"{{ x }}\"}}\n", []string{"u"}, PasswordTemplate, secret, PasswordValueOK},
		{"users: !unsafe makes it the literal text", "users: !unsafe\n  - {name: u, password: {initial: \"{{ x }}\"}}\n", []string{"u"}, PasswordLiteral, "{{ x }}", PasswordValueOK},
		{"password: !unsafe makes it the literal text", "users:\n  - name: u\n    password: !unsafe {initial: \"{{ x }}\"}\n", []string{"u"}, PasswordLiteral, "{{ x }}", PasswordValueOK},
		{"the initial value tagged !unsafe is a literal", "users:\n  - {name: u, password: {initial: !unsafe \"{{ x }}\"}}\n", []string{"u"}, PasswordLiteral, "{{ x }}", PasswordValueOK},
		{"a whole document that is !unsafe", "--- !unsafe\nusers:\n  - {name: u, password: {initial: \"{{ x }}\"}}\n", []string{"u"}, PasswordLiteral, "{{ x }}", PasswordValueOK},
		{"a plain sibling of an !unsafe one is still a template", "users:\n  - {name: u, password: {initial: \"{{ x }}\"}}\n  - {name: lit, password: {initial: !unsafe \"{{ x }}\"}}\n", []string{"u"}, PasswordTemplate, secret, PasswordValueOK},
		{"a merge from an !unsafe mapping is ambiguous", "users:\n  - {name: a, password: &p !unsafe {initial: \"{{ x }}\"}}\n  - {name: b, password: {<<: *p}}\n", []string{"a", "b"}, PasswordAmbiguous, "", PasswordValueOK},
		{"an !unsafe mapping merging a plain one is ambiguous", "users:\n  - {name: a, password: &p {initial: \"{{ x }}\"}}\n  - {name: b, password: !unsafe {<<: *p}}\n", []string{"a", "b"}, PasswordAmbiguous, "", PasswordValueOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := initialsOf(t, tc.roster, r)
			for _, name := range tc.users {
				p := got[name]
				if p.Form != tc.form || p.Value != tc.value || p.Reason != tc.reason {
					t.Fatalf("%s: form %s, reason %s, value matches %v; want %s, %s, true", name, p.Form, p.Reason, p.Value == tc.value, tc.form, tc.reason)
				}
				if tc.form == PasswordAmbiguous && p.Sendable() {
					t.Fatalf("%s: an ambiguous password is sendable", name)
				}
			}
		})
	}
}

// A literal is never turned into something else by the run, and an inline !vault
// roster value stays refused (G3): the run's variables do not decrypt it.
func TestRosterUserPasswordsLeavesOtherFormsToTheirRules(t *testing.T) {
	r := userRun(t, `{"v": "pw"}`)
	roster := "users:\n" +
		"  - name: vault\n    password:\n      initial: !vault |\n        $ANSIBLE_VAULT;1.1;AES256\n        6162636465\n" +
		"  - {name: number, password: {initial: 12345678}}\n" +
		"  - {name: empty, password: {initial: \"\"}}\n"
	got := initialsOf(t, roster, r)
	if got["vault"].Form != PasswordEncrypted || got["vault"].Sendable() {
		t.Fatalf("an inline !vault value: %v", got["vault"])
	}
	if got["number"].Form != PasswordNotString || got["number"].Sendable() {
		t.Fatalf("an unquoted number: %v", got["number"])
	}
	if got["empty"].Form != PasswordAbsent || got["empty"].Sendable() {
		t.Fatalf("an empty string: %v", got["empty"])
	}
}

// For every spelling, with and without the run's variables: the password is
// sendable exactly when it has a value, and a value exists only where the rule
// says (so the plan, which asks the rule, and the source, which asks for the
// value, cannot differ).
func TestPasswordSendableIsExactlyHavingAValue(t *testing.T) {
	r := userRun(t, `{"ipa_admin_password": "from-the-run"}`)
	for _, tt := range passwordSpellings {
		for name, run := range map[string]*RosterRunVars{"no run": nil, "a run": r} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				p := initialsOf(t, string(rosterWithInitial(tt.scalar)), run)["alice"]
				if p.Sendable() != (p.Value != "") {
					t.Fatalf("%v: Sendable = %v, has a value = %v", p, p.Sendable(), p.Value != "")
				}
				if got := DescribePasswordValue(p.Form, p.Reason, p.Var); (got == "") != p.Sendable() {
					t.Fatalf("%v: DescribePasswordValue = %q, Sendable = %v", p, got, p.Sendable())
				}
			})
		}
	}
}

// What a refusal says names the variable of a bare reference and never a value or
// the text of a template that is not bare; every reason has a text of its own.
func TestDescribePasswordValueNamesTheReasonAndNeverAValue(t *testing.T) {
	secret := sentinelSecret(t)
	seen := map[string]PasswordValueReason{}
	for reason := PasswordReasonNotBare; reason <= passwordReasonLast; reason++ {
		text := DescribePasswordValue(PasswordTemplate, reason, "the_var")
		if text == "" {
			t.Fatalf("%s has no text", reason)
		}
		if strings.Contains(text, secret) || !strings.Contains(text, "password.initial") {
			t.Fatalf("%s: %q", reason, text)
		}
		if other, dup := seen[text]; dup {
			t.Fatalf("%s and %s say the same thing", reason, other)
		}
		seen[text] = reason
		if reason != PasswordReasonNotBare && !strings.Contains(text, "the_var") {
			t.Errorf("%s does not name the variable: %q", reason, text)
		}
		if reason == PasswordReasonNotBare && strings.Contains(text, "the_var") {
			t.Errorf("a template that is not bare names a variable: %q", text)
		}
	}
	// A reason added past passwordReasonLast stringifies to the fallback: the loop above is the
	// only place that would catch one added without a String case, a text and a row.
	if got := (passwordReasonLast + 1).String(); !strings.HasPrefix(got, "PasswordValueReason(") {
		t.Errorf("a reason past passwordReasonLast stringifies as %q: add it to the loop's range", got)
	}
	if text := DescribePasswordValue(PasswordTemplate, PasswordReasonUnsafeMarker, "the_var"); !strings.Contains(text, "__ansible_unsafe") || !strings.Contains(text, "the_var") {
		t.Errorf("the text for the marker names neither the variable nor __ansible_unsafe: %q", text)
	}
	// A name refused for its prefix (ansible_, role_) or for being a magic variable is not one that
	// anything "defines" before the password is read: the text must not say it is.
	reserved := DescribePasswordValue(PasswordTemplate, PasswordReasonReserved, "role_default_password")
	if !strings.Contains(reserved, "reserves") || strings.Contains(reserved, "defines") {
		t.Errorf("the text for a reserved name is not true of a prefix match: %q", reserved)
	}
	if shadowed := DescribePasswordValue(PasswordTemplate, PasswordReasonShadowed, "ipa_domain"); !strings.Contains(shadowed, "defines before the playbook reads the password") {
		t.Errorf("the text for a name the playbook defines changed: %q", shadowed)
	}
	if DescribePasswordValue(PasswordTemplate, PasswordValueOK, "v") != "" || DescribePasswordValue(PasswordLiteral, PasswordValueOK, "") != "" {
		t.Fatal("a sendable password has a refusal text")
	}
	for form, want := range map[PasswordForm]string{
		PasswordEncrypted: "inline !vault", PasswordNotString: "other than a string", PasswordAmbiguous: "alias or merge key", PasswordAbsent: "is empty",
	} {
		if text := DescribePasswordValue(form, PasswordValueOK, ""); !strings.Contains(text, want) {
			t.Errorf("%s: %q does not say %q", form, text, want)
		}
	}
}

// G10 for the inventory package: the run's variables hold decrypted values, and no
// formatting of them, of a pointer to them, of a struct that holds them or of the
// passwords read with them shows one.
func TestRunVarsAndPasswordsNeverFormatAValue(t *testing.T) {
	secret := sentinelSecret(t)
	r := run(t, RosterConsumerFreeIPAIdentity, `{"v": "`+secret+`", "other": {"nested": "`+secret+`"}}`)
	holder := struct {
		Vars  RosterRunVars
		Ptr   *RosterRunVars
		Extra string
	}{r, &r, "x"}
	got := initialsOf(t, "users:\n  - {name: u, password: {initial: \"{{ v }}\"}}\n", &r)
	if got["u"].Value != secret {
		t.Fatal("the reference did not resolve")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		for what, text := range map[string]string{
			"run vars":          fmt.Sprintf(verb, r),
			"pointer":           fmt.Sprintf(verb, &r),
			"holder (exported)": fmt.Sprintf(verb, holder),
			"passwords":         fmt.Sprintf(verb, got),
			"one password":      fmt.Sprintf(verb, got["u"]),
		} {
			if strings.Contains(text, secret) {
				t.Errorf("%s of %s shows the value: %s", verb, what, text)
			}
		}
	}
	// JSON never carries it either: a struct of this type is never put in a plan
	// or a journal, and the tag makes sure it could not be by accident.
	if data, err := json.Marshal(got); err != nil || strings.Contains(string(data), secret) {
		t.Fatalf("JSON of the passwords shows the value (err %v): %s", err, data)
	}
}

// The listing-level signal (RosterRunVars.Masked): the caller could not read the run's variables,
// or the host in them, because Ansible masked a name in the listing or made it unparseable. What
// the run does not hold is then not "undefined" and not "not read": the cause is the masking. The
// signal never changes the answer for a variable the listing does hold.
func TestUserInitialPasswordOfAMaskedListing(t *testing.T) {
	const ok = PasswordValueOK
	id := RosterConsumerFreeIPAIdentity
	for _, tc := range []struct {
		name   string
		run    RosterRunVars
		want   string
		reason PasswordValueReason
	}{
		{"a name that is not in a masked listing", RosterRunVars{Masked: true, Consumer: id}, "", PasswordReasonAnsibleMasked},
		{"a name that is not in the host's variables of a masked listing",
			RosterRunVars{HostVars: map[string]any{"other": "x"}, Masked: true, Consumer: id}, "", PasswordReasonAnsibleMasked},
		{"the same listing, not masked: the name is undefined", RosterRunVars{HostVars: map[string]any{"other": "x"}, Consumer: id}, "", PasswordReasonUndefined},
		{"a variable the masked listing does hold, with a real value", RosterRunVars{HostVars: map[string]any{"v": "pw-1"}, Masked: true, Consumer: id}, "pw-1", ok},
		{"a variable the masked listing holds as the placeholder", RosterRunVars{HostVars: map[string]any{"v": printed}, Masked: true, Consumer: id}, "", PasswordReasonAnsibleMasked},
		{"a name the playbook defines is the playbook's, not a masked one", RosterRunVars{Masked: true, Consumer: id, ExtraNames: map[string]bool{"v": true}}, "", PasswordReasonShadowed},
		{"a run of another consumer renders no user's password, masked or not", RosterRunVars{Masked: true, Consumer: RosterConsumerFreeIPANFSServer}, "", PasswordReasonNoRunVars},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := tc.run.UserInitialPassword(`{{ v }}`)
			if got != tc.want || reason != tc.reason {
				t.Fatalf("UserInitialPassword = (value kept: %v, %s), want (value kept: %v, %s)", got != "", reason, tc.want != "", tc.reason)
			}
			if reason != ok && got != "" {
				t.Fatal("a refusal carries a value")
			}
		})
	}
	// The two facts that read through the same lookup keep saying "unknown" for a masked listing
	// that does not hold the name, as they do for a run whose variables were not read.
	masked := RosterRunVars{Masked: true, Consumer: id}
	if got := masked.AdminPasswordProvided(); got != RosterFactUnknown {
		t.Errorf("AdminPasswordProvided of a masked listing = %v, want unknown", got)
	}
	if got := masked.ServerDeclared("some_server"); got != RosterFactUnknown {
		t.Errorf("ServerDeclared of a masked listing = %v, want unknown", got)
	}
	// Per-value reading is unchanged (pre-existing, #358): a value that holds the placeholder is a
	// value to these two facts, which only ask whether one is defined and truthy.
	withValue := RosterRunVars{HostVars: map[string]any{"ipa_admin_password": printed}, Consumer: id}
	if got := withValue.AdminPasswordProvided(); got != RosterFactYes {
		t.Errorf("AdminPasswordProvided of a defined, masked value = %v, want yes (unchanged)", got)
	}
	notMasked := RosterRunVars{Consumer: id}
	if got := notMasked.AdminPasswordProvided(); got != RosterFactNo {
		t.Errorf("AdminPasswordProvided of an unmasked listing without the name = %v, want no (unchanged)", got)
	}
}

// What a refusal for masked output says: the field, the variable, the cause and the way out, and
// never a value; the text is the same for the whole value and for a partly masked one because the
// message has no value to show.
func TestDescribePasswordValueForMaskedOutput(t *testing.T) {
	text := DescribePasswordValue(PasswordTemplate, PasswordReasonAnsibleMasked, "the_var")
	for _, want := range []string{"password.initial", "the_var", printed, "2.22", "Ansible engine", "2.19", "roster itself"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text does not say %q: %s", want, text)
		}
	}
	if PasswordSendable(PasswordTemplate, PasswordReasonAnsibleMasked) {
		t.Fatal("a masked reference is sendable")
	}
	if got := PasswordReasonAnsibleMasked.String(); got != "ansible-masked" {
		t.Fatalf("String() = %q", got)
	}
	if PasswordReasonAnsibleMasked != passwordReasonLast {
		t.Fatalf("the masked reason is not the last one: passwordReasonLast = %s", passwordReasonLast)
	}
}

// The tests spell the placeholder themselves: that copy must stay the one the package reads.
func TestThePlaceholderTheseRowsUseIsTheOneThePackageReads(t *testing.T) {
	if printed != ansible.MaskPlaceholder {
		t.Fatalf("the test rows use %q but ansible.MaskPlaceholder is %q", printed, ansible.MaskPlaceholder)
	}
}

// RosterUserPasswords reaches the resolver for a masked value and hands out no password and no
// part of one: the user's form is a template, the reason is the masking, and the value is empty.
func TestRosterUserPasswordsRefusesAMaskedReference(t *testing.T) {
	roster := "schema_version: 3\nusers:\n" +
		"  - {name: whole, password: {initial: \"{{ a }}\"}}\n" +
		"  - {name: part, password: {initial: \"{{ b }}\"}}\n" +
		"  - {name: real, password: {initial: \"{{ c }}\"}}\n" +
		"  - {name: gone, password: {initial: \"{{ d }}\"}}\n"
	r := userRun(t, `{"a": "`+printed+`", "b": "Welcome-`+printed+`-1", "c": "pw-real"}`)
	got := initialsOf(t, roster, r)
	for _, name := range []string{"whole", "part"} {
		p := got[name]
		if p.Form != PasswordTemplate || p.Reason != PasswordReasonAnsibleMasked || p.Value != "" || p.Sendable() {
			t.Errorf("%s = %v: want a refused template whose reason is the masking and that holds no value", name, p)
		}
	}
	if p := got["real"]; !p.Sendable() || p.Value != "pw-real" {
		t.Errorf("real = %v: a value Ansible did not mask is unchanged", p)
	}
	// A masked listing: the name that is not in it is the masked reason, for the user whose variable is not held.
	r.Masked = true
	if p := initialsOf(t, roster, r)["gone"]; p.Reason != PasswordReasonAnsibleMasked || p.Value != "" {
		t.Errorf("gone, in a masked listing = %v: want the masked reason", p)
	}
	r.Masked = false
	if p := initialsOf(t, roster, r)["gone"]; p.Reason != PasswordReasonUndefined {
		t.Errorf("gone, in a listing that is not masked = %v: want undefined (unchanged)", p)
	}
}

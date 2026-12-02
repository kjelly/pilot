package cmd

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/identityreconcile"
)

// Issue #456: ansible-core 2.22 and later print a placeholder in place of every vault-decrypted
// value in what `ansible-inventory --list` prints, whole or in part, in keys as well as values, and
// a masked number is printed unquoted, so the listing may not be JSON. The Go identity engine read
// a bare `{{ name }}` password from that listing and sent the placeholder to FreeIPA as the new
// user's initial password. These tests run the real cobra entry against a fake FreeIPA and a fake
// `ansible-inventory` that replays a REAL capture of ansible-core 2.22.0 (AGENTS.md section 5.6)
// for the one call that carries the run's `-e @vault`, and execs the real tool for every other
// call, so they do not depend on the controller's Ansible version. The oracles are exit codes, the
// fake server's writes, the reason code and message substrings only: they name no symbol of the fix.
//
// The captures in testdata/ansible-inventory-masked were made with ansible-core 2.22.0 in a scratch
// virtualenv, with throw-away vault passwords and sentinel values; the output is masked, so no
// value is in them. Every one holds the placeholder (TestTheMaskedCapturesAreMaskedOutput), and
// they are what the commands below printed, with `-i inventory.yml` and the vault vars file
// `-e @vault.yml --vault-password-file pw` (the file is a whole-file ansible-vault encrypt):
//
//	run-vars-list.stdout                 --list    ipa_default_initial_password masked; plain_initial_pw partly ("Welcome-<mask>-1")
//	number-masked-list.stdout            --list    a masked number, printed unquoted: not JSON
//	name-masked-list.stdout              --list    the variable NAME ipa_default_initial_password is masked (a vault value "initial")
//	host-masked-list.stdout              --list    ansible_host comes from the vault file: masked
//	host-key-masked-list.stdout          --list    the host name ipa-1.<domain> holds a vault value (the domain): masked key and host list
//	varless-host-list.stdout             --list    no -e: a host with no variables beside a host whose group_vars are encrypted
//	target-group-list.stdout             -i localhost, --list   target_group comes from the vault file: masked
//	extra-vars-list.stdout               -i localhost, --list   extra vars only, no target_group
//	extra-vars-number-masked-list.stdout -i localhost, --list   extra vars only, a masked number
//	extra-vars-name-masked-list.stdout   -i localhost, --list   `-e target_group=web -e @vault.yml` where the vault holds a value "group":
//	                                                            the NAME target_group prints as target_<mask> (and the group "ungrouped" as un<mask>ed)
//
// The last three are made with ANSIBLE_VARS_ENABLED= and ANSIBLE_INVENTORY_ENABLED=host_list, as
// loadEffectiveTargetGroup runs it.
//
// The structure captures (issue #456, the class "a masked structure read as absent") are made the
// same way, with a one-line vault `structural_word: <word>` whose value is a word the document is
// built of, which ansible-core 2.22.0 masks wherever it occurs (no minimum length, no word
// boundary): the printed `_meta`, `hostvars`, `hosts` and `children` keys, and the variable names that
// hold an underscore. The vault values are those structural words, not secrets, and the vault
// password was a throw-away one; the captures are what `ansible-inventory -i inventory.yml --list
// -e @vault.yml --vault-password-file pw` printed (stdout only), with ipa-1 as in run-vars-list.stdout:
//
//	struct-meta-masked-list.stdout            --list    value "meta":      `_meta` prints as `_<mask>`
//	struct-underscore-meta-masked-list.stdout --list    value "_meta":     `_meta` prints as `<mask>`
//	struct-underscore-masked-list.stdout      --list    value "_":         `_meta` prints as `<mask>meta`, and every name with an underscore is masked
//	struct-hostvars-masked-list.stdout        --list    value "hostvars":  `hostvars` prints as `<mask>`
//	struct-vars-masked-list.stdout            --list    value "vars":      `hostvars` prints as `host<mask>`
//	struct-host-masked-list.stdout            --list    value "host":      `hostvars` as `<mask>vars`, a group's `hosts` as `<mask>s`, `ansible_host` as `ansible_<mask>`
//	struct-hosts-masked-list.stdout           --list    value "hosts":     the `hosts` of a group prints as `<mask>`
//	struct-children-masked-list.stdout        --list    value "children":  the `children` of `all` prints as `<mask>`
//	groupname-masked-list.stdout              --list    values "all" and "server": the group names print as `<mask>` and `freeipa-<mask>`; the structure is whole
//	extra-vars-struct-meta-masked-list.stdout     -i localhost, --list   `-e target_group=other -e @vault.yml`, value "meta"
//	extra-vars-struct-hostvars-masked-list.stdout -i localhost, --list   the same, value "hostvars"
//	extra-vars-struct-hosts-masked-list.stdout    -i localhost, --list   the same, value "hosts"
//	extra-vars-groupname-masked-list.stdout       -i localhost, --list   `-e @vault.yml` only, value "ungrouped": the group names print as `<mask>`; no target_group

const maskedFixtureDir = "testdata/ansible-inventory-masked"

// maskedFixtureRoot is the absolute directory of the captures, taken when the test binary starts:
// the tests below change the working directory to their workspace.
var maskedFixtureRoot = func() string {
	abs, err := filepath.Abs(maskedFixtureDir)
	if err != nil {
		panic(err)
	}
	return abs
}()

// maskedFixturePath is the absolute path of a capture, which must hold the placeholder: a fixture
// that does not is not a capture of masked output, and a row built on it would prove nothing.
func maskedFixturePath(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(maskedFixtureRoot, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "$REDACTED$") {
		t.Fatalf("%s holds no placeholder: it is not a capture of masked output", name)
	}
	return path
}

// maskedReplay says which listing a call is answered with. Zero fields mean the real tool.
type maskedReplay struct {
	// runVars answers a listing that carries the run's `-e @vault`.
	runVars string
	// extraVars answers the extra-vars-only listing (`-i localhost,`) of loadEffectiveTargetGroup.
	extraVars string
	// everyListing answers a listing without `-e` too (the first, plain one of a preflight).
	everyListing bool
}

// maskedInventoryReplay puts an ansible-inventory first on PATH that prints captures for the calls
// replay names and runs the real one for every other call, like pwRefInventoryTap. It returns the
// arguments of every call it saw.
func maskedInventoryReplay(t *testing.T, replay maskedReplay) (calls func() []string) {
	t.Helper()
	real, err := exec.LookPath("ansible-inventory")
	if err != nil {
		t.Skipf("ansible-inventory is not installed: %v", err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	var body strings.Builder
	body.WriteString("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + log + "'\ncase \"$*\" in\n")
	// The extra-vars-only listing is its own call: it also carries `-e @`, and the run's listing
	// must not answer it.
	if replay.extraVars != "" {
		body.WriteString("*'-i localhost,'*) cat '" + maskedFixturePath(t, replay.extraVars) + "'; exit 0;;\n")
	} else {
		body.WriteString("*'-i localhost,'*) exec '" + real + "' \"$@\";;\n")
	}
	if replay.runVars != "" {
		body.WriteString("*'-e @'*) cat '" + maskedFixturePath(t, replay.runVars) + "'; exit 0;;\n")
		if replay.everyListing {
			body.WriteString("*'--list'*) cat '" + maskedFixturePath(t, replay.runVars) + "'; exit 0;;\n")
		}
	}
	body.WriteString("esac\nexec '" + real + "' \"$@\"\n")
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte(body.String()), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() []string {
		data, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
}

// pwRefRenameHost renames the one host of the workspace's inventory, for the capture whose host
// name holds a vault value.
func pwRefRenameHost(t *testing.T, dir, name string) {
	t.Helper()
	path := filepath.Join(dir, "inventory.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "        ipa-1:\n") {
		t.Fatal("the workspace inventory no longer names ipa-1")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "        ipa-1:\n", "        "+name+":\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// AC1, AC2, AC3: a templated new user whose bare reference is resolved from a listing Ansible
// masked is refused (exit 3, zero writes, no playbook run) and the refusal names the user, the
// field, the variable and the cause; nothing is sent, not the placeholder and not a part of a
// password, and no value is in any output. On the base the whole-value row exits 4 with a
// user_add and a passwd carrying the placeholder, the partial row sends the partly masked text,
// and the rows whose listing could not be read say "the run's variables were not read" or
// "nothing in the run defines": a different cause than the one that happened.
func TestRosterPasswordReferenceOfMaskedOutputIsRefusedNotSent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		capture string
		varName string
		host    string   // the inventory name when it is not ipa-1
		want    []string // in the blocked detail
		notWant []string // in no output
	}{
		{name: "the whole value is masked", capture: "run-vars-list.stdout", varName: "ipa_default_initial_password"},
		{name: "the value is partly masked and holds real fragments of the password", capture: "run-vars-list.stdout", varName: "plain_initial_pw", notWant: []string{"Welcome-"}},
		{name: "the listing does not parse: a masked number is printed unquoted", capture: "number-masked-list.stdout", varName: "ipa_default_initial_password"},
		{name: "the variable's name is masked: it is not undefined", capture: "name-masked-list.stdout", varName: "ipa_default_initial_password", notWant: []string{"nothing in the run defines"}},
		{name: "the host's name is masked: its entry is not there", capture: "host-key-masked-list.stdout", varName: "ipa_default_initial_password", host: "ipa-1.lab.example.test"},
		// A masked structure (issue #456, the second of the class): the run's listing has no `_meta`
		// where Ansible masked the word, which is not "the run has no variables". On the base the
		// refusal said the run's variables were not read, or nothing defines the variable.
		{name: "_meta is masked: the run's variables are not absent", capture: "struct-meta-masked-list.stdout", varName: "ipa_default_initial_password", notWant: []string{"nothing in the run defines"}},
		{name: "hostvars is masked: the run's variables are not absent", capture: "struct-hostvars-masked-list.stdout", varName: "ipa_default_initial_password", notWant: []string{"nothing in the run defines"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := pwRefApplyEnv(t, pwRefRoster(`"{{ `+tc.varName+` }}"`), "some_other_variable: a-value-nobody-reads\n", false)
			if tc.host != "" {
				pwRefRenameHost(t, e.dir, tc.host)
			}
			calls := maskedInventoryReplay(t, maskedReplay{runVars: tc.capture})
			result := filepath.Join(e.dir, "result.json")
			out, err := runReconcileCLI(t, applyArgs("--result-out", result)...)
			if got := processExitCode(err); got != 3 {
				t.Fatalf("exit %d (err %v), want 3 (blocked)\n%s", got, err, out)
			}
			if got := e.a.writeMethods(); len(got) != 0 {
				t.Fatalf("the server received writes %v, want none", got)
			}
			if sent, ok := e.a.passwordSent("p26-new"); ok {
				t.Fatalf("the server received a password for p26-new (the placeholder: %v)", strings.Contains(sent, "$REDACTED$"))
			}
			if calls := e.playbookCalls(); len(calls) != 0 {
				t.Fatalf("the entry ran: %v", calls)
			}
			if !slices.ContainsFunc(calls(), func(c string) bool { return strings.Contains(c, "-e @") }) {
				t.Fatalf("ansible-inventory was never asked for the run's variables: the row does not exercise the capture: %v", calls())
			}
			doc := readApplyDoc(t, result)
			if len(doc.Plan1.Blocked) != 1 || doc.Plan1.Blocked[0].Object != "p26-new" || doc.Plan1.Blocked[0].Reason != identityreconcile.BlockedPasswordValue {
				t.Fatalf("blocked = %+v", doc.Plan1.Blocked)
			}
			detail := doc.Plan1.Blocked[0].Detail
			// The cause is the masking: ansible-core 2.22 and its placeholder are named, so the operator
			// is not told that the variable is undefined or that the run's variables were not read.
			for _, want := range append([]string{"p26-new", "password.initial", tc.varName, "2.22", "$REDACTED$"}, tc.want...) {
				if !strings.Contains(detail+out, want) {
					t.Errorf("neither the blocked detail nor the output say %q: %s", want, detail)
				}
			}
			raw, _ := json.Marshal(doc)
			everything := detail + out + string(raw)
			for _, not := range append([]string{"the run's variables were not read"}, tc.notWant...) {
				if strings.Contains(everything, not) {
					t.Errorf("the output says %q, which is not what happened", not)
				}
			}
			assertNoValueAnywhere(t, append([]string{golangTestPassword, "fake-session-cookie-value"}, tc.notWant...), err, out+string(raw), result)
		})
	}
}

// AC4 (G8): a masked listing does not block a user whose password needs no change: the engine
// reads what it needs and nothing more. p1-self has a password already (preserve_existing is the
// default), so its reference is never resolved and the preview passes.
func TestRosterPasswordReferenceOfMaskedOutputDoesNotBlockAUserWithNoPasswordOperation(t *testing.T) {
	roster := strings.Replace(strings.Replace(captureRoster, "%s", "/bin/sh", 1),
		"{name: p1-self, first: P1, last: Self, display_name: P1 Self, login_shell: /bin/sh}",
		"{name: p1-self, first: P1, last: Self, display_name: P1 Self, login_shell: /bin/sh, password: {initial: \"{{ ipa_default_initial_password }}\"}}", 1)
	if !strings.Contains(roster, "ipa_default_initial_password") {
		t.Fatal("the fixture's user line moved")
	}
	e := pwRefApplyEnv(t, roster, "", false)
	calls := maskedInventoryReplay(t, maskedReplay{runVars: "run-vars-list.stdout"})
	plan := filepath.Join(e.dir, "plan.json")
	out, err := runGolangPreview(t, "--plan-out", plan)
	if err != nil {
		t.Fatalf("a run with no password work was blocked: %v\n%s", err, out)
	}
	if !slices.ContainsFunc(calls(), func(c string) bool { return strings.Contains(c, "-e @") }) {
		t.Fatalf("the masked listing was never asked for: the row does not exercise the capture: %v", calls())
	}
	if got := e.a.writeMethods(); len(got) != 0 {
		t.Fatalf("a preview wrote %v", got)
	}
}

// The gate of golangPreflightFor that reads the host's variables through the checked accessor: a
// host whose entry Ansible masked is not read as "no variables" and then as an unset roster file or
// an ssh target with no settings (issue #456). A roster with only a literal password proves it is
// the host entry that refuses and not a password reference; the capture answers every listing, the
// plain one of the preflight included (the case of encrypted group_vars, which need no -e).
func TestRosterPasswordReferenceHostEntryOfMaskedOutputIsRefusedByThePreflight(t *testing.T) {
	for _, tc := range []struct {
		name    string
		capture string
		host    string
		gate    string
	}{
		{name: "a variable name of the host is masked", capture: "name-masked-list.stdout", gate: "masked-host-vars"},
		{name: "the name of the host is masked, and no group names it", capture: "host-key-masked-list.stdout", host: "ipa-1.lab.example.test", gate: "masked-host-vars"},
		// The structure of the listing is masked: the loader refuses it before the host is asked
		// for. On the base this was "freeipa_roster_file not set" (no hostvars, so no variables).
		{name: "_meta is masked", capture: "struct-meta-masked-list.stdout", gate: "ansible-inventory"},
		{name: "hostvars is masked", capture: "struct-hostvars-masked-list.stdout", gate: "ansible-inventory"},
		{name: "the hosts of a group are masked", capture: "struct-hosts-masked-list.stdout", gate: "ansible-inventory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Logf("gate: %s", tc.gate)
			e := pwRefApplyEnv(t, pwRefRoster(`"a-literal-password"`), "some_other_variable: a-value-nobody-reads\n", false)
			if tc.host != "" {
				pwRefRenameHost(t, e.dir, tc.host)
			}
			maskedInventoryReplay(t, maskedReplay{runVars: tc.capture, everyListing: true})
			result := filepath.Join(e.dir, "result.json")
			out, err := runReconcileCLI(t, applyArgs("--result-out", result)...)
			if err == nil {
				t.Fatalf("a host whose entry Ansible masked was used\n%s", out)
			}
			if got := e.a.writeMethods(); len(got) != 0 {
				t.Fatalf("the server received writes %v, want none", got)
			}
			if calls := e.playbookCalls(); len(calls) != 0 {
				t.Fatalf("the entry ran: %v", calls)
			}
			if text := err.Error() + out; !strings.Contains(text, "2.22") || !strings.Contains(text, "$REDACTED$") {
				t.Fatalf("the refusal does not name the masking (ansible-core 2.22 and its placeholder): %v\n%s", err, out)
			}
		})
	}
}

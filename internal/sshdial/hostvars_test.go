package sshdial

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/gateledger"
)

// printed is the placeholder as ansible-core 2.22.0 prints it in ansible-inventory --list (the
// real captures are in cmd/pilot/cmd/testdata/ansible-inventory-masked). The tests spell it
// themselves, and TestThePlaceholderTheseRowsUseIsTheOneTheCodeReads keeps the copies equal.
const printed = "$REDACTED$"

// TargetFromHostVars is the one rule for "which inventories can pilot's own
// ssh reach": the Go engine's tunnel and the identity lock both derive their
// Target from it. Each refusal below carries the message of its own gate: a
// refusal that came from another check would prove nothing about this one.

func TestTargetFromHostVars(t *testing.T) {
	// The shape pilot vm-target show-inventory prints.
	vmTarget := map[string]any{
		"ansible_connection":           "ssh",
		"ansible_host":                 "192.168.122.3",
		"ansible_user":                 "root",
		"ansible_port":                 22,
		"ansible_ssh_private_key_file": "/var/lib/libvirt/images/pilot/x/id_ed25519",
		"ansible_ssh_args":             `-o ControlMaster=auto -o ControlPath="/tmp/pilot-vmt-1000-171a9ac4/%C" -o ControlPersist=60s`,
		"ansible_ssh_common_args":      "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
		"ansible_ssh_pipelining":       true,
	}
	got, err := TargetFromHostVars("ipa-1", vmTarget)
	if err != nil {
		t.Fatal(err)
	}
	want := Target{Host: "192.168.122.3", User: "root", Port: 22, IdentityFile: "/var/lib/libvirt/images/pilot/x/id_ed25519",
		Options: map[string]string{"StrictHostKeyChecking": "no", "UserKnownHostsFile": "/dev/null"}}
	if got.Host != want.Host || got.User != want.User || got.Port != want.Port || got.IdentityFile != want.IdentityFile || !mapsEqual(got.Options, want.Options) {
		t.Fatalf("target = %+v\nwant   %+v", got, want)
	}
	if got, err := TargetFromHostVars("ipa-1.example.test", map[string]any{}); err != nil || got.Host != "ipa-1.example.test" {
		t.Fatalf("no ansible_host: %+v, %v", got, err)
	}
	// Each refusal, with the message of its own gate: a refusal that came
	// from another check would prove nothing about this one.
	for _, tc := range []struct {
		name string
		host string // the inventory name; "ipa-1" when empty
		vars map[string]any
		gate string // the gates the case makes fire, comma separated
		want string // in the error
	}{
		{name: "docker connection", vars: map[string]any{"ansible_connection": "docker"}, gate: "ssh-connection", want: "ansible_connection 是 docker"},
		// ansible.builtin.ssh is the ssh plugin (accepted below); no other
		// plugin is, whichever way it is spelled.
		{name: "the local connection spelled with its full name", vars: map[string]any{"ansible_connection": "ansible.builtin.local"}, gate: "ssh-connection", want: "ansible_connection 是 ansible.builtin.local"},
		{name: "a docker connection spelled with its collection", vars: map[string]any{"ansible_connection": "community.docker.docker"}, gate: "ssh-connection", want: "ansible_connection 是 community.docker.docker"},
		{name: "paramiko", vars: map[string]any{"ansible_connection": "paramiko_ssh"}, gate: "ssh-connection", want: "ansible_connection 是 paramiko_ssh"},
		{name: "an ssh-looking name that is not the plugin", vars: map[string]any{"ansible_connection": "ansible.builtin.ssh2"}, gate: "ssh-connection", want: "ansible_connection 是 ansible.builtin.ssh2"},
		{name: "a connection that is not a string", vars: map[string]any{"ansible_connection": 5}, gate: "ssh-connection", want: "ansible_connection 是 5"},
		{name: "password", vars: map[string]any{"ansible_ssh_pass": "x"}, gate: "ssh-unsupported-var", want: "設定了 ansible_ssh_pass"},
		{name: "legacy host alias", vars: map[string]any{"ansible_ssh_host": "10.0.0.1"}, gate: "ssh-unsupported-var", want: "設定了 ansible_ssh_host"},
		{name: "an option sshdial does not allow", vars: map[string]any{"ansible_ssh_common_args": "-o ProxyCommand=nc"}, gate: "ssh-validate", want: "ProxyCommand"},
		{name: "option value with a space", vars: map[string]any{"ansible_ssh_common_args": `-o "ProxyJump=a b"`}, gate: "ssh-validate", want: "ipa-1："},
		// A remote vm-target inventory sets HostKeyAlias and IdentitiesOnly;
		// each takes only its own shape of value, and the options beside them
		// stay refused.
		{name: "an IdentitiesOnly that is not yes or no", vars: map[string]any{"ansible_ssh_common_args": "-o IdentitiesOnly=maybe"}, gate: "ssh-validate", want: "invalid value for ssh option IdentitiesOnly"},
		{name: "a HostKeyAlias list", vars: map[string]any{"ansible_ssh_common_args": "-o HostKeyAlias=a,b"}, gate: "ssh-validate", want: "invalid value for ssh option HostKeyAlias"},
		{name: "a HostKeyAlias path", vars: map[string]any{"ansible_ssh_common_args": "-o HostKeyAlias=/etc/x"}, gate: "ssh-validate", want: "invalid value for ssh option HostKeyAlias"},
		{name: "a local forward", vars: map[string]any{"ansible_ssh_common_args": "-o LocalForward=8080:127.0.0.1:80"}, gate: "ssh-validate", want: `"LocalForward" is not supported`},
		{name: "short jump flag", vars: map[string]any{"ansible_ssh_common_args": "-J bastion"}, gate: "ssh-extra-args,opts-not-dash-o", want: "只接受 -o Key=Value"},
		{name: "an option without a value", vars: map[string]any{"ansible_ssh_extra_args": "-o StrictHostKeyChecking"}, gate: "ssh-extra-args,opts-not-key-value", want: "不是 Key=Value"},
		{name: "unbalanced quote", vars: map[string]any{"ansible_ssh_common_args": `-o "UserKnownHostsFile=/x`}, gate: "ssh-extra-args,opts-split,split-quote", want: "引號沒有成對"},
		{name: "a backslash", vars: map[string]any{"ansible_ssh_extra_args": `-o UserKnownHostsFile=C:\x`}, gate: "ssh-extra-args,opts-split,split-backslash", want: "不支援反斜線跳脫"},
		{name: "extra args that are not a string", vars: map[string]any{"ansible_ssh_common_args": 5}, gate: "ssh-extra-args,opts-not-string", want: "不是字串"},
		{name: "ssh_args that do not split", vars: map[string]any{"ansible_ssh_args": `-o "ControlPath=/x`}, gate: "ssh-args-parse,opts-split,split-quote", want: "ansible_ssh_args："},
		{name: "ssh_args beyond mux", vars: map[string]any{"ansible_ssh_args": "-o ControlMaster=auto -o ForwardAgent=yes"}, gate: "ssh-args-mux", want: "ansible_ssh_args 含 ForwardAgent"},
		{name: "non-integer port", vars: map[string]any{"ansible_port": "ssh"}, gate: "ssh-port", want: "ansible_port ssh 不是整數"},
		// A value of another type is refused, not ignored: ignoring
		// ansible_user 1000 connects as the local user (spec §4).
		{name: "a numeric ansible_user", vars: map[string]any{"ansible_user": 1000}, gate: "ssh-var-type", want: "ansible_user 是 int，不是字串"},
		{name: "a list ansible_user", vars: map[string]any{"ansible_user": []any{"root"}}, gate: "ssh-var-type", want: "ansible_user 是 []interface {}，不是字串"},
		{name: "a boolean ansible_host", vars: map[string]any{"ansible_host": true}, gate: "ssh-var-type", want: "ansible_host 是 bool，不是字串"},
		{name: "a numeric key file", vars: map[string]any{"ansible_ssh_private_key_file": 7}, gate: "ssh-var-type", want: "ansible_ssh_private_key_file 是 int，不是字串"},
		// What ansible-core 2.22 and later print in place of a vault value (issue #456): the
		// refusal names the variable and the cause, not "invalid host" or "another connection".
		{name: "a masked ansible_host", vars: map[string]any{"ansible_host": printed, "ansible_user": "root"}, gate: "ssh-masked-var", want: "ansible_host 含 " + printed},
		{name: "a partly masked ansible_host", vars: map[string]any{"ansible_host": "198.51.100." + printed}, gate: "ssh-masked-var", want: "ansible_host 含 " + printed},
		{name: "a masked ansible_user", vars: map[string]any{"ansible_host": "192.0.2.10", "ansible_user": printed}, gate: "ssh-masked-var", want: "ansible_user 含 " + printed},
		{name: "a masked connection name is masked, not another connection", vars: map[string]any{"ansible_connection": printed}, gate: "ssh-masked-var", want: "ansible_connection 含 " + printed},
		{name: "a masked port", vars: map[string]any{"ansible_port": printed}, gate: "ssh-masked-var", want: "ansible_port 含 " + printed},
		{name: "a masked key file", vars: map[string]any{"ansible_ssh_private_key_file": printed}, gate: "ssh-masked-var", want: "ansible_ssh_private_key_file 含 " + printed},
		{name: "masked common args", vars: map[string]any{"ansible_ssh_common_args": "-o ProxyJump=" + printed}, gate: "ssh-masked-var", want: "ansible_ssh_common_args 含 " + printed},
		{name: "masked extra args", vars: map[string]any{"ansible_ssh_extra_args": printed}, gate: "ssh-masked-var", want: "ansible_ssh_extra_args 含 " + printed},
		{name: "masked ssh args", vars: map[string]any{"ansible_ssh_args": "-o ControlPath=" + printed}, gate: "ssh-masked-var", want: "ansible_ssh_args 含 " + printed},
		{name: "an inventory name that holds the placeholder", host: "ipa-1." + printed, vars: map[string]any{"ansible_host": "192.0.2.10"}, gate: "ssh-masked-host", want: "inventory 名稱含 " + printed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Logf("gate: %s", tc.gate)
			host := tc.host
			if host == "" {
				host = "ipa-1"
			}
			_, err := TargetFromHostVars(host, tc.vars)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// ansible-core resolves `ssh` and `ansible.builtin.ssh` to the same plugin:
	// an inventory that spells it the long way connects as the short one does
	// and is accepted the same way (the refusals above are for the other
	// plugins, not for the spelling).
	for _, conn := range []string{"ssh", "ansible.builtin.ssh"} {
		got, err := TargetFromHostVars("ipa-1", map[string]any{"ansible_connection": conn, "ansible_host": "192.0.2.10", "ansible_user": "root"})
		if err != nil || got.Host != "192.0.2.10" || got.User != "root" {
			t.Fatalf("ansible_connection %q: %+v, %v", conn, got, err)
		}
	}
	// The options sshdial.Target allows pass through, a jump host among them: a
	// bastion in front of the FreeIPA server is a supported inventory.
	got, err = TargetFromHostVars("ipa-1", map[string]any{"ansible_ssh_common_args": "-o ProxyJump=bastion.example.test -o ConnectTimeout=7 -o ServerAliveInterval=5"})
	if err != nil || got.Options["ProxyJump"] != "bastion.example.test" || got.Options["ConnectTimeout"] != "7" || got.Options["ServerAliveInterval"] != "5" {
		t.Fatalf("allowlisted options: %+v, %v", got, err)
	}
	// What the placeholder rows above are not: the twins that pass. A value that only looks like the
	// placeholder (the word without the dollars), or a masked variable the connection does not read (every host of a run with
	// `-e @.vault/main.yaml` on ansible-core 2.22 has masked variables of this kind), is no refusal.
	for name, vars := range map[string]map[string]any{
		"only looks like the placeholder": {"ansible_host": "redacted.example.test", "ansible_user": "REDACTED"},
		"a masked variable not read here": {"ansible_host": "192.0.2.10", "ansible_user": "root", "ipa_admin_password": printed, "vault_nested": map[string]any{"k": printed}},
	} {
		if got, err := TargetFromHostVars("ipa-1", vars); err != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	// The host entry a remote vm-target renders (remote vm-target spec §5.4):
	// a jump host, a pinned host key under an IP-independent alias and the
	// controller's own key only.
	got, err = TargetFromHostVars("dev-dns", remoteVMTargetHostVars)
	if err != nil {
		t.Fatalf("remote vm-target host entry: %v", err)
	}
	if want := (map[string]string{
		"ProxyJump": "kvm-lab", "IdentitiesOnly": "yes", "StrictHostKeyChecking": "yes",
		"UserKnownHostsFile": "/home/dev/.local/share/pilot/vm-target-remote/lab/dev-dns/known_hosts",
		"HostKeyAlias":       "pilot-lab-alice-dev-dns",
	}); !mapsEqual(got.Options, want) {
		t.Fatalf("remote vm-target options = %v\nwant %v", got.Options, want)
	}
	// What is not a refusal: an unset or null value keeps the default.
	for name, vars := range map[string]map[string]any{
		"null ansible_user":      {"ansible_user": nil},
		"null ansible_host":      {"ansible_host": nil},
		"empty ansible_host":     {"ansible_host": ""},
		"null key file":          {"ansible_ssh_private_key_file": nil},
		"numeric string port":    {"ansible_port": "2222"},
		"float port from a JSON": {"ansible_port": float64(2222)},
	} {
		if got, err := TargetFromHostVars("ipa-1", vars); err != nil || got.Host != "ipa-1" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// remoteVMTargetHostVars is the host entry of remote vm-target spec §5.4.
var remoteVMTargetHostVars = map[string]any{
	"ansible_connection":           "ssh",
	"ansible_host":                 "192.168.122.101",
	"ansible_user":                 "root",
	"ansible_port":                 22,
	"ansible_ssh_private_key_file": "/home/dev/.local/share/pilot/vm-target-remote/lab/dev-dns/id_ed25519",
	"ansible_ssh_args":             "-o ControlMaster=auto -o ControlPath=/tmp/pilot-vmt-1000-0a1b2c3d/%C -o ControlPersist=60s",
	"ansible_ssh_common_args": "-o ProxyJump=kvm-lab -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes" +
		" -o UserKnownHostsFile=/home/dev/.local/share/pilot/vm-target-remote/lab/dev-dns/known_hosts" +
		" -o HostKeyAlias=pilot-lab-alice-dev-dns",
}

// TestRemoteVMTargetOptionsReachOpenSSH gives the Target derived from the
// remote vm-target host entry to the real OpenSSH (`ssh -G`, which resolves
// the configuration without connecting): each option arrives as the option
// OpenSSH applies, so the Go engine's tunnel connects through the same jump
// host, with the same pinned key, as Ansible does.
func TestRemoteVMTargetOptionsReachOpenSSH(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh on PATH")
	}
	// OpenSSH drops an -i file that does not exist (with a warning), so the
	// key the entry names has to be a real file for -G to report it.
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("not a key; ssh -G only checks it exists\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := maps.Clone(remoteVMTargetHostVars)
	vars["ansible_ssh_private_key_file"] = key
	tgt, err := TargetFromHostVars("dev-dns", vars)
	if err != nil {
		t.Fatal(err)
	}
	// -F /dev/null: the user's own ssh_config must not decide the result.
	argv := append([]string{"-F", "/dev/null", "-G"}, tgt.args()...)
	cmd := exec.Command(sshBin, argv...)
	cmd.Stdin = nil
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh -G %q: %v\n%s", argv, err, out)
	}
	effective := map[string][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok {
			effective[k] = append(effective[k], v)
		}
	}
	for k, want := range map[string]string{
		"hostname":              "192.168.122.101",
		"user":                  "root",
		"port":                  "22",
		"proxyjump":             "kvm-lab",
		"identitiesonly":        "yes",
		"hostkeyalias":          "pilot-lab-alice-dev-dns",
		"stricthostkeychecking": "true",
		"userknownhostsfile":    "/home/dev/.local/share/pilot/vm-target-remote/lab/dev-dns/known_hosts",
	} {
		if got := effective[k]; len(got) != 1 || got[0] != want {
			t.Errorf("ssh -G %s = %q, want exactly %q", k, got, want)
		}
	}
	// ssh -G lists its default identities too; IdentitiesOnly=yes keeps the
	// agent's keys out, and the entry's own key must be among the files.
	if !slices.Contains(effective["identityfile"], key) {
		t.Errorf("ssh -G identityfile = %q, want it to include %q", effective["identityfile"], key)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The gates of hostvars.go (AGENTS.md §5.10, §5.12): every refusal of the
// functions that hold them is named with a `// gate: <id>` comment, ids are
// unique, and each id has a row above that makes it fire or an exemption with
// its reason, so deleting a gate, or adding one nobody tested, fails here.
// The rows are the gate fields of this file's tables. They used to be tested
// in cmd/pilot/cmd (the Go preview's ledger) and moved with the function.
func TestTargetFromHostVarsEveryGateHasARow(t *testing.T) {
	res, err := gateledger.Scan("hostvars.go", nil, "TargetFromHostVars", "sshOptionArgs", "splitShellWords")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Returns) != 16 {
		t.Fatalf("found %d gates, want the 14 the function had when it moved and the two for masked output (issue #456): a holder lost a return", len(res.Returns))
	}
	rows, err := gateledger.RowGates("hostvars_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range gateledger.Check(res, rows, nil) {
		t.Error(p)
	}
}

// The ledger above would be vacuous if it could not fail; this proves it can
// on the real source: a copy of hostvars.go with a gate comment removed, or
// with an un-annotated refusal added, is reported.
func TestTargetFromHostVarsGateLedgerFiresOnTheRealSource(t *testing.T) {
	src, err := os.ReadFile("hostvars.go")
	if err != nil {
		t.Fatal(err)
	}
	scan := func(source string) []string {
		res, err := gateledger.Scan("hostvars.go", []byte(source), "TargetFromHostVars", "sshOptionArgs", "splitShellWords")
		if err != nil {
			t.Fatal(err)
		}
		rows := map[string]int{}
		for _, r := range res.Returns {
			rows[r.Gate] = 1
		}
		delete(rows, "")
		return gateledger.Check(res, rows, nil)
	}
	if p := scan(string(src)); len(p) != 0 {
		t.Fatalf("the unmodified source is not clean under its own rows: %v", p)
	}
	t.Run("a removed gate comment", func(t *testing.T) {
		mutated := strings.Replace(string(src), " // gate: ssh-connection\n", "\n", 1)
		if mutated == string(src) {
			t.Fatal("the ssh-connection gate comment is gone from the source")
		}
		if p := scan(mutated); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "without a `// gate: <id>` comment") }) {
			t.Fatalf("problems = %v, want the un-annotated return", p)
		}
	})
	t.Run("an added refusal nobody named", func(t *testing.T) {
		const anchor = "\tt.Host = host\n"
		if !strings.Contains(string(src), anchor) {
			t.Fatal("the anchor line moved")
		}
		mutated := strings.Replace(string(src), anchor, "\tif host == \"\" {\n\t\treturn t, fmt.Errorf(\"new refusal\")\n\t}\n"+anchor, 1)
		if p := scan(mutated); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "new refusal") }) {
			t.Fatalf("problems = %v, want the added return named", p)
		}
	})
}

// The refusal names the cause for the masked values, and nothing of a value: the rows above check
// the words; this checks the connection settings no other row covers, through the list the
// function reads (maskableSSHHostVars) so a variable added to the read set is added to the check.
func TestTargetFromHostVarsRefusesEveryMaskableVariableItReads(t *testing.T) {
	for _, key := range maskableSSHHostVars {
		for _, value := range []string{printed, "x-" + printed + "-y"} {
			_, err := TargetFromHostVars("ipa-1", map[string]any{key: value})
			if err == nil || !strings.Contains(err.Error(), key+" 含 "+printed) || !strings.Contains(err.Error(), ansible.MaskedCause) {
				t.Errorf("%s = %q: err = %v, want the variable and the cause", key, value, err)
			}
			if err != nil && strings.Contains(err.Error(), "x-") {
				t.Errorf("%s: the refusal echoes the partly masked value: %v", key, err)
			}
		}
		// The twin: the same variable with a value Ansible did not mask is read as before.
		if _, err := TargetFromHostVars("ipa-1", map[string]any{key: "ssh"}); err != nil && strings.Contains(err.Error(), printed) {
			t.Errorf("%s: an unmasked value was refused as masked: %v", key, err)
		}
	}
}

// Every connection variable TargetFromHostVars reads is in maskableSSHHostVars (AGENTS.md section
// 5.7: the keys the function reads and the keys it checks for the placeholder are one list, kept
// equal by this test): a key read in the function and missing from the list would take a masked
// value as a setting. The keys are the "ansible_..." string literals of the function body; the
// unsupported variables it refuses outright are the global list's, not the body's.
func TestMaskableSSHHostVarsListsEveryVariableTheFunctionReads(t *testing.T) {
	read := ansibleVarsReadBy(t, "hostvars.go", "TargetFromHostVars")
	if len(read) < 8 {
		t.Fatalf("found %v: the scan is not finding the variables the function reads", read)
	}
	for _, key := range read {
		if !slices.Contains(maskableSSHHostVars, key) {
			t.Errorf("%s is read by TargetFromHostVars and is not in maskableSSHHostVars: a masked value of it would be taken as a setting", key)
		}
	}
	for _, key := range maskableSSHHostVars {
		if !slices.Contains(read, key) {
			t.Errorf("%s is in maskableSSHHostVars and TargetFromHostVars no longer reads it: remove it from the list", key)
		}
	}
	// The scan itself fires: a body that reads one more variable is reported.
	more := ansibleVarsReadBySource(t, "package p\nfunc F(vars map[string]any) { _ = vars[\"ansible_host\"]; _ = vars[\"ansible_ssh_pipelining\"] }\n", "F")
	if !slices.Equal(more, []string{"ansible_host", "ansible_ssh_pipelining"}) {
		t.Fatalf("the scan found %v in a function that reads two variables", more)
	}
}

// ansibleVarsReadBy returns the sorted "ansible_..." string literals of the named function's body
// in file.
func ansibleVarsReadBy(t *testing.T, file, fn string) []string {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return ansibleVarsReadBySource(t, string(src), fn)
}

func ansibleVarsReadBySource(t *testing.T, src, fn string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), "src.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, decl := range parsed.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Name.Name != fn || f.Body == nil {
			continue
		}
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if value, err := strconv.Unquote(lit.Value); err == nil && ansibleVarName.MatchString(value) {
					seen[value] = true
				}
			}
			return true
		})
	}
	var out []string
	for key := range seen {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

var ansibleVarName = regexp.MustCompile(`^ansible_[a-z_]+$`)

// The tests spell the placeholder themselves: that copy must stay the one the code reads.
func TestThePlaceholderTheseRowsUseIsTheOneTheCodeReads(t *testing.T) {
	if printed != ansible.MaskPlaceholder {
		t.Fatalf("the test rows use %q but ansible.MaskPlaceholder is %q", printed, ansible.MaskPlaceholder)
	}
}

// An ansible_user stored as an `!unsafe` literal is printed as {"__ansible_unsafe": ...};
// the dial reads the user, address and key it names, as it did before the tag.
func TestTargetFromHostVarsReadsUnsafeLiterals(t *testing.T) {
	lit := func(s string) map[string]any { return map[string]any{"__ansible_unsafe": s} }
	got, err := TargetFromHostVars("h", map[string]any{
		"ansible_connection": "ssh", "ansible_host": lit("192.0.2.9"), "ansible_user": lit("ops"), "ansible_port": 22,
		"ansible_ssh_private_key_file": lit("/keys/id"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "192.0.2.9" || got.User != "ops" || got.IdentityFile != "/keys/id" {
		t.Fatalf("target = %+v", got)
	}
}

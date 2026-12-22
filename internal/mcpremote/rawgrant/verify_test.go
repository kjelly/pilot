package rawgrant

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const principalAlice = "alice@example.invalid"

// verifyFixture is a signed grant and the allowed_signers that match it.
type verifyFixture struct {
	signers, grant, sig []byte
	key                 signer
}

func newVerifyFixture(t *testing.T) verifyFixture {
	t.Helper()
	sshKeygen(t)
	key := newSigner(t, "approver")
	grant := grantJSON(t, nil)
	return verifyFixture{key: key, grant: grant, signers: []byte(key.signersLine(principalAlice)), sig: key.sign(t, Namespace, grant)}
}

func TestVerifyAcceptsAGoodSignature(t *testing.T) {
	f := newVerifyFixture(t)
	got, err := (&Verifier{}).Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyType != "ED25519" || !strings.HasPrefix(got.Fingerprint, "SHA256:") {
		t.Fatalf("signer = %+v", got)
	}
	// ssh-keygen reports the fingerprint of the key that allowed_signers lists.
	want := strings.TrimSpace(string(runKeygen(t, nil, "-l", "-f", f.key.path+".pub")))
	if !strings.Contains(want, got.Fingerprint) {
		t.Fatalf("fingerprint %s is not the key's (%s)", got.Fingerprint, want)
	}
}

func TestVerifyRefusals(t *testing.T) {
	f := newVerifyFixture(t)
	other := newSigner(t, "other")
	line := func(principal string, k signer, opts string) []byte {
		return []byte(principal + " " + opts + k.pub + "\n")
	}
	cases := []struct {
		name      string
		signers   []byte
		grant     []byte
		sig       []byte
		principal string
		reason    string
	}{
		{"the control", f.signers, f.grant, f.sig, principalAlice, ""},
		{"a signature by a key that is not listed", f.signers, f.grant, other.sign(t, Namespace, f.grant), principalAlice, ReasonSignatureInvalid},
		{"a signature in another namespace", f.signers, f.grant, f.key.sign(t, "file", f.grant), principalAlice, ReasonSignatureInvalid},
		{"a signature over other bytes", f.signers, append(append([]byte{}, f.grant...), ' '), f.sig, principalAlice, ReasonSignatureInvalid},
		{"a signature over a grant with another host", f.signers, []byte(strings.Replace(string(f.grant), "web-2", "db-1", 1)), f.sig, principalAlice, ReasonSignatureInvalid},
		{"a signature that is not one", f.signers, f.grant, []byte("not a signature\n"), principalAlice, ReasonSignatureInvalid},
		{"no signature", f.signers, f.grant, nil, principalAlice, ReasonSignatureInvalid},
		{"empty allowed_signers", nil, f.grant, f.sig, principalAlice, ReasonSignatureInvalid},
		{"allowed_signers with other keys only", line(principalAlice, other, ""), f.grant, f.sig, principalAlice, ReasonSignatureInvalid},
		{"a signer restricted to another namespace", line(principalAlice, f.key, `namespaces="other-ns" `), f.grant, f.sig, principalAlice, ReasonSignatureInvalid},
		{"the key is listed for another principal", line("bob@example.invalid", f.key, ""), f.grant, f.sig, principalAlice, ReasonPrincipalNotListed},
		{"a wildcard principal line", line("*", f.key, ""), f.grant, f.sig, principalAlice, ReasonPrincipalNotListed},
		{"a pattern principal line", line("*@example.invalid", f.key, ""), f.grant, f.sig, principalAlice, ReasonPrincipalNotListed},
		{"a principal in another case", f.signers, f.grant, f.sig, "Alice@example.invalid", ReasonPrincipalNotListed},
		{"a principal that is a prefix of the listed one", f.signers, f.grant, f.sig, "alice", ReasonPrincipalNotListed},
		{"one of several principals on the line", line(principalAlice+",bob@example.invalid", f.key, ""), f.grant, f.sig, "bob@example.invalid", ""},
		{"a principal that is not a plain name", f.signers, f.grant, f.sig, "-Ofoo", ReasonGrantInvalid},
		{"an empty principal", f.signers, f.grant, f.sig, "", ReasonGrantInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&Verifier{}).Verify(context.Background(), tc.signers, tc.grant, tc.sig, tc.principal)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("Verify = %v", err)
				}
				return
			}
			wantDeny(t, err, tc.reason)
		})
	}
}

// ssh-keygen's `-Y verify -I <name>` succeeds for any name when the matching
// allowed_signers line is a wildcard. This is the premise of the
// find-principals comparison in Verify: it shows the premise holds for the
// ssh-keygen on this machine, so the refusal above is not an accident of one.
func TestVerifyWildcardLineWouldAcceptAnyNameWithoutTheFindPrincipalsCheck(t *testing.T) {
	f := newVerifyFixture(t)
	dir := t.TempDir()
	signers := filepath.Join(dir, "signers")
	sigf := filepath.Join(dir, "g.sig")
	if err := os.WriteFile(signers, []byte("* "+f.key.pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigf, f.sig, 0o600); err != nil {
		t.Fatal(err)
	}
	out := runKeygen(t, f.grant, "-Y", "verify", "-f", signers, "-I", "anyone-at-all", "-n", Namespace, "-s", sigf)
	if !strings.Contains(string(out), "Good ") {
		t.Fatalf("ssh-keygen did not accept a wildcard line for an arbitrary name: %q", out)
	}
}

// fakeKeygen writes a script that stands in for ssh-keygen and returns its
// path. body is the sh program.
func fakeKeygen(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh-keygen")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyReportsTheVerifierAsUnavailable(t *testing.T) {
	f := newVerifyFixture(t)
	missing := filepath.Join(t.TempDir(), "nope", "ssh-keygen")
	notExec := filepath.Join(t.TempDir(), "ssh-keygen")
	if err := os.WriteFile(notExec, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]*Verifier{
		"a binary that does not exist":    {Binary: missing},
		"a binary that is not executable": {Binary: notExec},
		"a relative binary":               {Binary: "ssh-keygen"},
		"a binary killed by a signal":     {Binary: fakeKeygen(t, `kill -KILL $$`)},
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
			wantDeny(t, err, ReasonVerifierUnavailable)
		})
	}
	t.Run("no ssh-keygen in the system directories", func(t *testing.T) {
		// The process PATH is never consulted.
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin)
		if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
			if _, err := os.Stat("/bin/ssh-keygen"); err != nil {
				t.Skip("this machine has no ssh-keygen in /usr/bin or /bin to fall back to")
			}
		}
		// The fake on PATH would say "yes" to everything: the real one must run, and refuse.
		_, err := (&Verifier{}).Verify(context.Background(), f.signers, f.grant, []byte("not a signature"), principalAlice)
		wantDeny(t, err, ReasonSignatureInvalid)
	})
}

func TestVerifyAnyNonzeroExitIsNoAndTheStatusIsNotTrusted(t *testing.T) {
	f := newVerifyFixture(t)
	for _, status := range []int{1, 2, 255} {
		v := &Verifier{Binary: fakeKeygen(t, "exit "+strconv.Itoa(status))}
		_, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
		wantDeny(t, err, ReasonSignatureInvalid)
	}
	// A verifier that exits 0 and prints nothing does not make a principal appear.
	v := &Verifier{Binary: fakeKeygen(t, "exit 0")}
	_, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
	wantDeny(t, err, ReasonPrincipalNotListed)
}

func TestVerifyKillsAVerifierThatHangsAndItsChildren(t *testing.T) {
	f := newVerifyFixture(t)
	pidfile := filepath.Join(t.TempDir(), "child.pid")
	v := &Verifier{Timeout: 400 * time.Millisecond, Binary: fakeKeygen(t, `sleep 300 &
echo $! > `+pidfile+`
wait`)}
	start := time.Now()
	_, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
	wantDeny(t, err, ReasonVerifierUnavailable)
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("Verify took %s", took)
	}
	data, rerr := os.ReadFile(pidfile)
	if rerr != nil {
		t.Fatalf("the fake verifier did not start its child: %v", rerr)
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(string(data)))
	if perr != nil {
		t.Fatal(perr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatal("a child of the verifier is still running after the timeout")
}

func TestVerifyStopsWhenTheRequestEnds(t *testing.T) {
	f := newVerifyFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	v := &Verifier{Binary: fakeKeygen(t, "sleep 60")}
	start := time.Now()
	_, err := v.Verify(ctx, f.signers, f.grant, f.sig, principalAlice)
	wantDeny(t, err, ReasonVerifierUnavailable)
	if time.Since(start) > 10*time.Second {
		t.Fatal("Verify did not stop with its request")
	}
}

// The verifier runs with a private working directory, its own environment and
// the grant on stdin, whatever the process around it has.
func TestVerifyRunsSshKeygenInAPrivateMinimalEnvironment(t *testing.T) {
	f := newVerifyFixture(t)
	record := filepath.Join(t.TempDir(), "record")
	script := `case "$*" in *find-principals*) n=1;; *) n=2;; esac
{
  echo "ARGS $*"
  echo "PWD $(pwd)"
  env | sort | sed 's/^/ENV /'
  stat -c 'MODE %a %n' . allowed_signers grant.sig 2>&1
  if [ "$1 $2" = "-Y verify" ]; then echo "STDIN $(cat)"; fi
} > ` + record + `.$n
case "$*" in
  *find-principals*) echo ` + principalAlice + `;;
  *) echo 'Good "pilot-mcp-raw-grant" signature for ` + principalAlice + ` with ED25519 key SHA256:abc/+=';;
esac`
	tmp := t.TempDir()
	v := &Verifier{Binary: fakeKeygen(t, script), TempDir: tmp}
	t.Setenv("SENTINEL_ENV_LEAK", "leaked")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/should-not-be-seen")
	t.Setenv("HOME", "/home/should-not-be-seen")
	got, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyType != "ED25519" || got.Fingerprint != "SHA256:abc/+=" {
		t.Fatalf("signer = %+v", got)
	}
	read := func(n string) string {
		b, err := os.ReadFile(record + "." + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	fp, vf := read("1"), read("2")
	for name, out := range map[string]string{"find-principals": fp, "verify": vf} {
		for _, leak := range []string{"SENTINEL_ENV_LEAK", "SSH_AUTH_SOCK", "should-not-be-seen"} {
			if strings.Contains(out, leak) {
				t.Errorf("%s: the verifier inherited %s", name, leak)
			}
		}
		var env []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "ENV ") {
				env = append(env, strings.TrimPrefix(l, "ENV "))
			}
		}
		// A shell adds PWD (and may add _ or SHLVL); everything else is ours.
		for _, e := range env {
			k := strings.SplitN(e, "=", 2)[0]
			switch k {
			case "PATH", "LC_ALL", "HOME", "PWD", "_", "SHLVL", "OLDPWD":
			default:
				t.Errorf("%s: unexpected variable %s", name, e)
			}
		}
		if !strings.Contains(out, "ENV PATH=/usr/bin:/bin\n") {
			t.Errorf("%s: PATH is not the system one:\n%s", name, out)
		}
		var pwd string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "PWD ") {
				pwd = strings.TrimPrefix(l, "PWD ")
			}
		}
		if !strings.HasPrefix(pwd, tmp+"/pilot-rawgrant-") {
			t.Errorf("%s: working directory %q is not a private directory under %s", name, pwd, tmp)
		}
		if !strings.Contains(out, "MODE 700 .\n") || !strings.Contains(out, "MODE 600 allowed_signers\n") || !strings.Contains(out, "MODE 600 grant.sig\n") {
			t.Errorf("%s: the working copies are not private:\n%s", name, out)
		}
	}
	if !strings.Contains(fp, "ARGS -Y find-principals -f allowed_signers -s grant.sig\n") {
		t.Errorf("find-principals args:\n%s", fp)
	}
	if !strings.Contains(vf, "ARGS -Y verify -f allowed_signers -I "+principalAlice+" -n pilot-mcp-raw-grant -s grant.sig\n") {
		t.Errorf("verify args:\n%s", vf)
	}
	if !strings.Contains(vf, "STDIN "+string(f.grant)+"\n") {
		t.Errorf("verify did not get the grant on stdin:\n%s", vf)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("the working directory was not removed: %d entries left", len(entries))
	}
}

func TestVerifyOutputIsBounded(t *testing.T) {
	f := newVerifyFixture(t)
	// The principal first, then a flood: the answer is read, the rest dropped.
	v := &Verifier{Binary: fakeKeygen(t, `echo `+principalAlice+`
head -c 3000000 /dev/zero | tr '\0' 'x'`)}
	start := time.Now()
	got, err := v.Verify(context.Background(), f.signers, f.grant, f.sig, principalAlice)
	// Both runs answered (exit 0) and neither printed a "Good" line: the
	// decision stands and the signer is recorded as unknown.
	if err != nil || got.KeyType != "unknown" || got.Fingerprint != "unknown" {
		t.Fatalf("Verify = %+v, %v", got, err)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatal("a flood of output slowed the verifier down")
	}
}

// --- real captures (§5.6) ---------------------------------------------------

type captured struct {
	SSHVersion string `json:"ssh_version"`
	Cases      map[string]struct {
		RC     int    `json:"rc"`
		Stdout string `json:"stdout"`
		Stderr string `json:"stderr"`
	} `json:"cases"`
}

func captureDirs(t *testing.T) []string {
	t.Helper()
	dirs, err := filepath.Glob("testdata/sshsig/openssh-*")
	if err != nil || len(dirs) < 2 {
		t.Fatalf("expected captures of two OpenSSH versions, found %v (%v)", dirs, err)
	}
	return dirs
}

func loadCapture(t *testing.T, dir string) captured {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c captured
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// The parsers read what OpenSSH 9.2p1 and 10.2p1 really printed (captured by
// testdata/sshsig/README.md), and the exit statuses the decision rests on:
// success is 0 and every kind of failure is the same 255, so the code must
// not tell failures apart by status.
func TestCapturedSshKeygenOutputIsReadAsDocumented(t *testing.T) {
	for _, dir := range captureDirs(t) {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			c := loadCapture(t, dir)
			if !strings.HasPrefix(c.SSHVersion, "OpenSSH_") {
				t.Fatalf("version %q", c.SSHVersion)
			}
			get := func(name string) (rc int, out string) {
				cs, ok := c.Cases[name]
				if !ok {
					t.Fatalf("capture has no %s", name)
				}
				return cs.RC, cs.Stdout
			}
			for _, name := range []string{"fp-good", "fp-multi", "fp-wild", "fp-nsrestricted", "verify-good", "verify-wild"} {
				if rc, _ := get(name); rc != 0 {
					t.Errorf("%s: rc %d", name, rc)
				}
			}
			for _, name := range []string{"fp-empty", "fp-garbage", "fp-otherkey", "verify-tampered", "verify-wrongns", "verify-nsrestricted"} {
				if rc, out := get(name); rc != 255 || strings.Contains(out, "Good ") {
					t.Errorf("%s: rc %d, stdout %q", name, rc, out)
				}
			}
			if _, out := get("fp-good"); strings.Join(parsePrincipals([]byte(out)), "|") != principalAlice {
				t.Errorf("fp-good principals = %v", parsePrincipals([]byte(out)))
			}
			if _, out := get("fp-multi"); strings.Join(parsePrincipals([]byte(out)), "|") != principalAlice+"|bob@example.invalid" {
				t.Errorf("fp-multi principals = %v", parsePrincipals([]byte(out)))
			}
			// A wildcard line is reported literally, never as the name asked about.
			if _, out := get("fp-wild"); strings.Join(parsePrincipals([]byte(out)), "|") != "*" {
				t.Errorf("fp-wild principals = %v", parsePrincipals([]byte(out)))
			}
			_, out := get("verify-good")
			typ, fp := parseSigner([]byte(out))
			if typ != "ED25519" || !strings.HasPrefix(fp, "SHA256:") || len(fp) < 20 {
				t.Errorf("verify-good signer = %s %s", typ, fp)
			}
			// ssh-keygen says "Good" for an arbitrary name when the line is a wildcard.
			if _, out := get("verify-wild"); !strings.Contains(out, "signature for anything-at-all") {
				t.Errorf("verify-wild: %q", out)
			}
			// Nothing in the signer parser may take a failure for a success.
			for _, name := range []string{"verify-tampered", "verify-wrongns", "verify-nsrestricted"} {
				if _, out := get(name); func() bool { t, _ := parseSigner([]byte(out)); return t != "unknown" }() {
					t.Errorf("%s was read as a good signature", name)
				}
			}
		})
	}
}

// The committed captures are run through this machine's ssh-keygen too, so a
// future OpenSSH that changes what the decision relies on fails here.
func TestVerifyDecidesTheCapturedCasesTheSameOnEveryVersion(t *testing.T) {
	sshKeygen(t)
	for _, dir := range captureDirs(t) {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			read := func(name string) []byte {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			grant, sig := read("grant.json"), read("grant.json.sig")
			cases := []struct {
				name           string
				signers        string
				grant, sig     []byte
				principal, bad string
			}{
				{"good", "allowed_signers", grant, sig, principalAlice, ""},
				{"two principals on a line", "multi_signers", grant, sig, "bob@example.invalid", ""},
				{"a wildcard line", "wild_signers", grant, sig, principalAlice, ReasonPrincipalNotListed},
				{"a signer restricted to another namespace", "nsr_signers", grant, sig, principalAlice, ReasonSignatureInvalid},
				{"no signers", "empty_signers", grant, sig, principalAlice, ReasonSignatureInvalid},
				{"another key's signature", "allowed_signers", grant, read("other.sig"), principalAlice, ReasonSignatureInvalid},
				{"another namespace's signature", "allowed_signers", grant, read("otherns.sig"), principalAlice, ReasonSignatureInvalid},
				{"a tampered grant", "allowed_signers", read("tampered.json"), sig, principalAlice, ReasonSignatureInvalid},
				{"garbage as a signature", "allowed_signers", grant, read("garbage.sig"), principalAlice, ReasonSignatureInvalid},
			}
			for _, tc := range cases {
				_, err := (&Verifier{}).Verify(context.Background(), read(tc.signers), tc.grant, tc.sig, tc.principal)
				if tc.bad == "" {
					if err != nil {
						t.Errorf("%s: %v", tc.name, err)
					}
					continue
				}
				if got := ReasonOf(err); got != tc.bad {
					t.Errorf("%s: %v (reason %q), want %q", tc.name, err, got, tc.bad)
				}
			}
		})
	}
}

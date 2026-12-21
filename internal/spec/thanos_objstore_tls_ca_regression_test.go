package spec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#611 review (SA, AGENTS.md 4.5 point 13 and 4.0): the CA bundle is read by Thanos
// only when it starts, a directory mount is not covered by tasks/container-file-mount-drift.yml,
// and the same input has to be judged the way Thanos itself judges it. These tests run the real
// gate, install and render tasks of prometheus-apply.yml and thanos-query-apply.yml through
// ansible-playbook. The certificates are made here, in a temp dir, at run time: nothing that looks
// like key material is committed (AGENTS.md 5.6 point 4).

// thanosTestCert returns a self-signed CA certificate as PEM and DER.
func thanosTestCert(t *testing.T, cn string) (pemBytes, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
}

func thanosWrite(t *testing.T, path string, body []byte) string {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func thanosSHA(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// thanosShow is what the gate tests read back from the play.
var thanosShow = []string{"thanos_s3_insecure", "thanos_s3_ca_file", "thanos_s3_ca_present", "thanos_s3_ca_preview_pending", "thanos_s3_ca_sha256"}

// runThanosGates runs the TLS gates of one playbook against group_vars gv (and extra ansible-playbook
// arguments such as --check) and returns what the show task printed, or the failed task and message.
func runThanosGates(t *testing.T, pb struct{ id, playbook string }, gv map[string]any, args ...string) (map[string]any, string) {
	t.Helper()
	play := loadFirstPlay(t, pb.playbook)
	tasks := append(pickTasks(play, isThanosTLSTask), showTask(thanosShow))
	inv := map[string]any{"all": map[string]any{"children": map[string]any{
		pb.id: map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
	}}}
	return tryInventoryPlayIn(t, inv, map[string]map[string]any{pb.id: gv}, pb.id, play["vars"], tasks, args...)
}

const (
	gateRegular = "Gate: the S3 CA bundle is a readable regular file"
	gatePEM     = "Gate: the S3 CA bundle holds a PEM certificate"
)

// A CA path is judged as a real run and a --check preview judge it, with one difference: in a
// preview a path that does not exist yet is expected from an earlier playbook (freeipa-client
// writes /etc/ipa/ca.crt only when it really runs, and site.yml runs it before prometheus and
// thanos-query). Everything that exists is judged the same in both; a real run never skips.
func TestRegression_ThanosObjstoreTLSCABundleGates(t *testing.T) {
	requireAnsible(t)
	dir := t.TempDir()
	good, der := thanosTestCert(t, "pilot test CA one")
	other, _ := thanosTestCert(t, "pilot test CA two")
	third, _ := thanosTestCert(t, "pilot test CA three")
	pemFile := thanosWrite(t, filepath.Join(dir, "ca.pem"), good)
	bundle := thanosWrite(t, filepath.Join(dir, "bundle.pem"), append(append(append([]byte("# issuing chain\n"), good...), other...), third...))
	derFile := thanosWrite(t, filepath.Join(dir, "ca.der"), der)
	garbage := thanosWrite(t, filepath.Join(dir, "garbage.txt"), []byte("this is not a certificate\n"))
	empty := thanosWrite(t, filepath.Join(dir, "empty.pem"), nil)
	subdir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := func(name, target string) string {
		p := filepath.Join(dir, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	linkToPEM := link("link-to-pem", pemFile)
	linkToDER := link("link-to-der", derFile)
	linkToDir := link("link-to-dir", subdir)
	dangling := link("dangling", filepath.Join(dir, "no-such-file"))
	missing := filepath.Join(dir, "not-there-yet.pem")

	type outcome struct{ real, check string } // "" = accepted
	for _, tc := range []struct {
		name string
		path string
		want outcome
	}{
		// Accepted by both.
		{"a PEM certificate", pemFile, outcome{}},
		{"a bundle of three certificates after a comment", bundle, outcome{}},
		{"a symlink to a PEM certificate (EL9's system bundle is one)", linkToPEM, outcome{}},
		// Not there: refused for real, expected from an earlier playbook in a preview.
		{"a file that does not exist", missing, outcome{real: gateRegular}},
		{"a dangling symlink", dangling, outcome{real: gateRegular}},
		// Present but wrong: refused in both.
		{"a directory", subdir, outcome{gateRegular, gateRegular}},
		{"a symlink to a directory", linkToDir, outcome{gateRegular, gateRegular}},
		{"an empty file", empty, outcome{gateRegular, gateRegular}},
		{"a DER certificate", derFile, outcome{gatePEM, gatePEM}},
		{"a symlink to a DER certificate", linkToDER, outcome{gatePEM, gatePEM}},
		{"text that is not a certificate", garbage, outcome{gatePEM, gatePEM}},
	} {
		for _, pb := range thanosObjstorePlaybooks {
			for _, mode := range []string{"real", "check"} {
				t.Run(tc.name+"/"+pb.id+"/"+mode, func(t *testing.T) {
					t.Parallel()
					var args []string
					want := tc.want.real
					if mode == "check" {
						args = []string{"--check"}
						want = tc.want.check
					}
					got, failed := runThanosGates(t, pb, map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": tc.path}, args...)
					if want != "" {
						if !strings.HasPrefix(failed, want) {
							t.Fatalf("want a failure at %q, got %q (resolved %v)", want, failed, got)
						}
						// The operator has to be told which host and which path.
						if !strings.Contains(failed, "localhost") || !strings.Contains(failed, tc.path) {
							t.Fatalf("the failure does not name the host and the path: %s", failed)
						}
						return
					}
					if failed != "" {
						t.Fatalf("unexpected failure: %s", failed)
					}
					expectPending := mode == "check" && tc.path == missing || mode == "check" && tc.path == dangling
					if got["thanos_s3_ca_preview_pending"] != expectPending {
						t.Fatalf("preview_pending = %v, want %v", got["thanos_s3_ca_preview_pending"], expectPending)
					}
					if got["thanos_s3_ca_present"] == expectPending {
						t.Fatalf("present = %v with preview_pending = %v", got["thanos_s3_ca_present"], expectPending)
					}
					if !expectPending {
						raw, err := os.ReadFile(tc.path) // follows a symlink, as stat(follow) did
						if err != nil || got["thanos_s3_ca_sha256"] != thanosSHA(raw) {
							t.Fatalf("sha256 = %v, want that of the bundle (%v)", got["thanos_s3_ca_sha256"], err)
						}
					}
				})
			}
		}
	}
}

// A real run never skips the CA gates: the preview exemption must not leak into a real apply.
// (Covered per case above; this one states the invariant for the whole matrix of ways a CA can
// be absent.)
func TestRegression_ThanosObjstoreTLSCAAbsentIsOnlyAPreviewMatter(t *testing.T) {
	requireAnsible(t)
	for _, pb := range thanosObjstorePlaybooks {
		t.Run(pb.id, func(t *testing.T) {
			t.Parallel()
			gv := map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": filepath.Join(t.TempDir(), "later.pem")}
			if _, failed := runThanosGates(t, pb, gv); !strings.HasPrefix(failed, gateRegular) {
				t.Fatalf("a real run accepted a CA that is not there: %q", failed)
			}
			got, failed := runThanosGates(t, pb, gv, "--check")
			if failed != "" || got["thanos_s3_ca_preview_pending"] != true {
				t.Fatalf("a preview must wait for the CA, got %v / %q", got, failed)
			}
			// No CA configured: nothing is pending, in either mode.
			for _, args := range [][]string{nil, {"--check"}} {
				got, failed := runThanosGates(t, pb, map[string]any{}, args...)
				if failed != "" || got["thanos_s3_ca_preview_pending"] != false || got["thanos_s3_ca_present"] != false {
					t.Fatalf("no CA configured, args %v: %v / %q", args, got, failed)
				}
			}
		})
	}
}

// thanos_s3_insecure is a boolean or it is unset. `| bool` alone turns "", null and a misspelling
// into false, which would quietly move a plain-HTTP site to TLS (restic_backup_timer_enabled has
// the same gate).
func TestRegression_ThanosObjstoreTLSInsecureIsStrict(t *testing.T) {
	requireAnsible(t)
	accepted := []struct {
		value any
		want  bool
	}{
		{true, true}, {false, false}, {"true", true}, {"false", false}, {"True", true}, {"FALSE", false},
		{"yes", true}, {"no", false}, {"on", true}, {"off", false}, {"1", true}, {"0", false}, {1, true}, {0, false},
	}
	rejected := []any{"", nil, "flase", "maybe", "enabled", 2, "tru", " true", "none"}
	for _, pb := range thanosObjstorePlaybooks {
		t.Run(pb.id+"/unset keeps plain HTTP", func(t *testing.T) {
			t.Parallel()
			got, failed := runThanosGates(t, pb, map[string]any{})
			if failed != "" || got["thanos_s3_insecure"] != true {
				t.Fatalf("unset: %v / %q", got, failed)
			}
		})
		for _, tc := range accepted {
			t.Run(fmt.Sprintf("%s/accepts %#v", pb.id, tc.value), func(t *testing.T) {
				t.Parallel()
				got, failed := runThanosGates(t, pb, map[string]any{"thanos_s3_insecure": tc.value})
				if failed != "" || got["thanos_s3_insecure"] != tc.want {
					t.Fatalf("resolved %v / %q, want %v", got, failed, tc.want)
				}
			})
		}
		for _, value := range rejected {
			t.Run(fmt.Sprintf("%s/refuses %#v", pb.id, value), func(t *testing.T) {
				t.Parallel()
				_, failed := runThanosGates(t, pb, map[string]any{"thanos_s3_insecure": value})
				if !strings.HasPrefix(failed, "Gate: thanos_s3_insecure must be a boolean") || !strings.Contains(failed, "localhost") {
					t.Fatalf("a non-boolean thanos_s3_insecure was not refused by name: %q", failed)
				}
			})
		}
	}
}

// renderThanosObjstore runs the real install and render tasks of one playbook into configDir and
// returns objstore.yml, or the failed task. It does not run the container tasks.
func renderThanosObjstore(t *testing.T, pb struct{ id, playbook string }, configDir string, gv map[string]any, args ...string) (objstore []byte, failed string) {
	t.Helper()
	play := loadFirstPlay(t, pb.playbook)
	vars := map[string]any{}
	for k, v := range play["vars"].(map[string]any) {
		vars[k] = v
	}
	vars["thanos_config_dir"] = configDir
	all := map[string]any{
		"thanos_aws_access_key_id": "AKIATEST", "thanos_aws_secret_access_key": "secret-test",
		"thanos_s3_endpoint": "s3.example.test:8333",
	}
	for k, v := range gv {
		all[k] = v
	}
	tasks := append(pickTasks(play, isThanosObjstoreRenderTask), showTask([]string{"thanos_s3_insecure"}))
	inv := map[string]any{"all": map[string]any{"children": map[string]any{
		pb.id: map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
	}}}
	_, failed = tryInventoryPlayIn(t, inv, map[string]map[string]any{pb.id: all}, pb.id, vars, tasks, args...)
	if failed != "" {
		return nil, failed
	}
	raw, err := os.ReadFile(filepath.Join(configDir, "objstore.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return raw, ""
}

// A symlinked CA is installed as the file it points at, not as a link into a path the container
// cannot see, and the fingerprint in objstore.yml is that file's.
func TestRegression_ThanosObjstoreTLSSymlinkedCAIsInstalledAsAFile(t *testing.T) {
	requireAnsible(t)
	body, _ := thanosTestCert(t, "pilot test CA symlinked")
	for _, pb := range thanosObjstorePlaybooks {
		t.Run(pb.id, func(t *testing.T) {
			t.Parallel()
			src := t.TempDir()
			real := thanosWrite(t, filepath.Join(src, "real.pem"), body)
			link := filepath.Join(src, "system-bundle.crt")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			cfg := t.TempDir()
			objstore, failed := renderThanosObjstore(t, pb, cfg, map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": link})
			if failed != "" {
				t.Fatalf("a symlinked CA was refused: %s", failed)
			}
			installed := filepath.Join(cfg, "s3-ca", "ca.crt")
			st, err := os.Lstat(installed)
			if err != nil || !st.Mode().IsRegular() {
				t.Fatalf("installed CA is not a regular file (%v, %v)", st, err)
			}
			got, _ := os.ReadFile(installed)
			if string(got) != string(body) {
				t.Fatalf("installed CA differs from the one the link points at")
			}
			if !strings.HasPrefix(string(objstore), "# pilot: thanos S3 CA sha256 "+thanosSHA(body)+"\n") {
				t.Fatalf("objstore.yml does not start with the CA fingerprint:\n%s", objstore)
			}
		})
	}
}

// No CA configured renders exactly the bytes every release before #575 rendered (the playbook
// used to write a literal `insecure: true`): no fingerprint line, nothing else new. The expected
// text was taken from the pre-#575 playbook (git show 1153f7dc) run through the same tasks.
func TestRegression_ThanosObjstoreNoCARendersWhatItAlwaysDid(t *testing.T) {
	requireAnsible(t)
	const want = "type: S3\n" +
		"config:\n" +
		"  bucket: \"pilot-thanos-metrics\"\n" +
		"  endpoint: \"s3.example.test:8333\"\n" +
		"  access_key: \"AKIATEST\"\n" +
		"  secret_key: \"secret-test\"\n" +
		"  insecure: true\n"
	for _, pb := range thanosObjstorePlaybooks {
		t.Run(pb.id, func(t *testing.T) {
			t.Parallel()
			got, failed := renderThanosObjstore(t, pb, t.TempDir(), nil)
			if failed != "" {
				t.Fatal(failed)
			}
			if string(got) != want {
				t.Fatalf("objstore.yml changed for a site without a CA:\n%q\nwant\n%q", got, want)
			}
		})
	}
}

// The CA's sha256 is the only thing that tells a container mounting objstore.yml (a single-file
// mount that tasks/container-file-mount-drift.yml covers) that the CA changed. Two CAs render
// objstore.yml files that differ in that one line and nowhere else; the same inputs render the
// same bytes in prometheus-apply.yml and thanos-query-apply.yml.
func TestRegression_ThanosObjstoreFingerprintFollowsTheCA(t *testing.T) {
	requireAnsible(t)
	caX, _ := thanosTestCert(t, "pilot test CA X")
	caY, _ := thanosTestCert(t, "pilot test CA Y")
	render := func(pb struct{ id, playbook string }, ca []byte, insecure bool) string {
		src := thanosWrite(t, filepath.Join(t.TempDir(), "ca.pem"), ca)
		out, failed := renderThanosObjstore(t, pb, t.TempDir(), map[string]any{"thanos_s3_insecure": insecure, "thanos_s3_ca_file": src})
		if failed != "" {
			t.Fatal(failed)
		}
		return string(out)
	}
	byPlaybook := map[string][2]string{}
	for _, pb := range thanosObjstorePlaybooks {
		x, y := render(pb, caX, false), render(pb, caY, false)
		xl, yl := strings.Split(x, "\n"), strings.Split(y, "\n")
		if len(xl) != len(yl) || xl[0] == yl[0] || strings.Join(xl[1:], "\n") != strings.Join(yl[1:], "\n") {
			t.Fatalf("%s: two CAs must differ in the fingerprint line only:\n%s\n----\n%s", pb.id, x, y)
		}
		if xl[0] != "# pilot: thanos S3 CA sha256 "+thanosSHA(caX) || yl[0] != "# pilot: thanos S3 CA sha256 "+thanosSHA(caY) {
			t.Fatalf("%s: the first line is not the fingerprint of the CA: %q / %q", pb.id, xl[0], yl[0])
		}
		if !strings.Contains(x, "ca_file: /etc/thanos/s3-ca/ca.crt\n") || !strings.Contains(x, "insecure: false\n") {
			t.Fatalf("%s: TLS settings missing:\n%s", pb.id, x)
		}
		byPlaybook[pb.id] = [2]string{x, y}
	}
	// The same input, the same bytes, whichever playbook wrote it. Otherwise a host running both
	// roles would rewrite the file (and restart containers) on every run of the other one.
	if byPlaybook["prometheus"] != byPlaybook["thanos-query"] {
		t.Fatalf("prometheus-apply.yml and thanos-query-apply.yml render different objstore.yml for the same input:\n%v\n%v",
			byPlaybook["prometheus"], byPlaybook["thanos-query"])
	}
}

// A host that runs both roles shares one thanos_config_dir. The first playbook of a site run
// copies the rotated CA; the second finds the CA already in place and its own `copy` reports
// "ok". If objstore.yml did not change with the CA, nothing would restart pilot-thanos-store and
// pilot-thanos-compact (Thanos reads ca_file once, at start): C8/C14 run `thanos tools bucket ls`
// in a new process and would pass anyway.
func TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles(t *testing.T) {
	requireAnsible(t)
	caOne, _ := thanosTestCert(t, "pilot test CA rotation one")
	caTwo, _ := thanosTestCert(t, "pilot test CA rotation two")
	cfg := t.TempDir()
	src := filepath.Join(t.TempDir(), "ca.pem")
	gv := map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": src}
	both := func() (afterFirst, afterSecond []byte) {
		var failed string
		afterFirst, failed = renderThanosObjstore(t, thanosObjstorePlaybooks[0], cfg, gv)
		if failed != "" {
			t.Fatal(failed)
		}
		afterSecond, failed = renderThanosObjstore(t, thanosObjstorePlaybooks[1], cfg, gv)
		if failed != "" {
			t.Fatal(failed)
		}
		return afterFirst, afterSecond
	}
	thanosWrite(t, src, caOne)
	first, second := both()
	if string(first) != string(second) {
		t.Fatalf("the two roles disagree about objstore.yml:\n%s\n%s", first, second)
	}
	// Same CA again: nothing changes.
	if again, _ := both(); string(again) != string(first) {
		t.Fatalf("objstore.yml changed although the CA did not")
	}
	// Rotate the CA in place, at the same path (what an operator does).
	thanosWrite(t, src, caTwo)
	rotated, rotatedSecond := both()
	if string(rotated) == string(first) {
		t.Fatalf("objstore.yml is byte-for-byte the same after the CA was rotated, so no container that mounts it restarts:\n%s", rotated)
	}
	if string(rotatedSecond) != string(rotated) {
		t.Fatalf("the second role rewrote the file the first role rendered after the rotation")
	}
	if got, _ := os.ReadFile(filepath.Join(cfg, "s3-ca", "ca.crt")); string(got) != string(caTwo) {
		t.Fatalf("the rotated CA was not installed")
	}
	// Dropping the CA (back to the system trust store) changes the file again.
	dropped, failed := renderThanosObjstore(t, thanosObjstorePlaybooks[1], cfg, map[string]any{"thanos_s3_insecure": false})
	if failed != "" {
		t.Fatal(failed)
	}
	if string(dropped) == string(rotated) || strings.Contains(string(dropped), "pilot: thanos S3 CA") || strings.Contains(string(dropped), "ca_file") {
		t.Fatalf("dropping the CA did not change objstore.yml:\n%s", dropped)
	}
}

// dockerModulesPython returns a Python interpreter that can run community.docker (needs the
// `requests` module): python3 when it has it, else the interpreter ansible-playbook itself runs on.
func dockerModulesPython(t *testing.T) string {
	t.Helper()
	candidates := []string{"python3", "/usr/bin/python3"}
	if path, err := exec.LookPath("ansible-playbook"); err == nil {
		if head, err := os.ReadFile(path); err == nil && strings.HasPrefix(string(head), "#!") {
			line, _, _ := strings.Cut(string(head), "\n")
			if fields := strings.Fields(strings.TrimPrefix(line, "#!")); len(fields) > 0 {
				candidates = append(candidates, fields[len(fields)-1])
			}
		}
	}
	for _, candidate := range candidates {
		absolute, err := exec.LookPath(candidate)
		if err == nil && exec.Command(absolute, "-c", "import requests").Run() == nil {
			return absolute
		}
	}
	if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
		t.Fatal("community.docker requires a Python interpreter with requests")
	}
	t.Skip("community.docker requires a Python interpreter with requests")
	return ""
}

// The restart that a CA rotation needs must not depend on the run that rotated the CA reaching the
// container task. This runs the real thanos-query tasks (CA install, objstore.yml render, the
// mount-drift check, the Compactor container) against a real Docker daemon and the pinned Thanos
// image: a run that renders and installs but skips the container (what --tags or a failure does)
// leaves the Compactor on the old CA, and the next full run has to restart it, although its own
// render and copy report "ok". The container only ever reads the CA at start, and the CA lives in
// a directory mount that the drift check does not look at, so the fingerprint in objstore.yml is
// what carries the change. A repeated run with the same CA must NOT restart it.
func TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun(t *testing.T) {
	requireAnsible(t)
	play := loadFirstPlay(t, "thanos-query-apply.yml")
	version, _ := play["vars"].(map[string]any)["thanos_version"].(string)
	if version == "" {
		t.Fatal("thanos-query-apply.yml has no thanos_version")
	}
	requireContainerImage(t, "thanosio/thanos:"+version)
	interpreter := dockerModulesPython(t)

	dir, err := os.MkdirTemp("", "pilot-thanos-ca-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANSIBLE_LOCAL_TEMP", filepath.Join(dir, "ansible-tmp"))
	t.Setenv("ANSIBLE_REMOTE_TEMP", filepath.Join(dir, "ansible-remote"))
	name := fmt.Sprintf("pilot-thanos-ca-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	dataDir := filepath.Join(dir, "compact-data")
	if err := os.Mkdir(dataDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o777); err != nil {
		t.Fatal(err)
	}

	drift, _ := filepath.Abs("../../playbooks/apply/tasks/container-file-mount-drift.yml")
	var render, full []any
	for _, item := range pickTasks(play, func(n string) bool {
		return isThanosObjstoreRenderTask(n) ||
			strings.HasPrefix(n, "Check whether pilot-thanos-compact") ||
			strings.HasPrefix(n, "Thanos Compactor — run pilot-thanos-compact container")
	}) {
		task := item.(map[string]any)
		n, _ := task["name"].(string)
		if args, ok := task["ansible.builtin.include_tasks"].(map[string]any); ok {
			args["file"] = drift
			args["apply"].(map[string]any)["become"] = true
			task["vars"].(map[string]any)["container_mount_drift_name"] = name
		}
		if args := dockerContainerArgs(task); args != nil {
			args["name"] = name
			delete(args, "networks")
			delete(args, "ports")
		}
		if !strings.HasPrefix(n, "Check whether") && !strings.HasPrefix(n, "Thanos Compactor") {
			render = append(render, task)
		}
		full = append(full, task)
	}
	vars := map[string]any{"ansible_python_interpreter": interpreter}
	for k, v := range play["vars"].(map[string]any) {
		vars[k] = v
	}
	vars["thanos_config_dir"] = filepath.Join(dir, "thanos")
	vars["thanos_compact_data_dir"] = dataDir
	vars["thanos_s3_etc_hosts"] = map[string]any{}
	vars["thanos_aws_access_key_id"] = "AKIATEST"
	vars["thanos_aws_secret_access_key"] = "secret-test"
	vars["thanos_s3_endpoint"] = "s3.example.test:8333"
	if err := os.MkdirAll(filepath.Join(dir, "thanos"), 0o755); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	vars["thanos_s3_insecure"] = false
	vars["thanos_s3_ca_file"] = caFile

	apply := func(label string, tasks []any) {
		t.Helper()
		raw, err := yaml.Marshal([]any{map[string]any{
			"hosts": "all", "connection": "local", "gather_facts": false, "vars": vars, "tasks": tasks,
		}})
		if err != nil {
			t.Fatal(err)
		}
		pb := filepath.Join(dir, "play-"+strings.ReplaceAll(label, " ", "-")+".yml")
		if err := os.WriteFile(pb, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("ansible-playbook", "-i", "localhost,", pb).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", label, err, out)
		}
	}
	startedAt := func() string {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			if docker("inspect", "--format", "{{.State.Running}}", name) == "true" {
				return docker("inspect", "--format", "{{.State.StartedAt}}", name)
			}
			if time.Now().After(deadline) {
				t.Fatalf("the Compactor is not running:\n%s", docker("logs", "--tail", "20", name))
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	caOne, _ := thanosTestCert(t, "pilot test CA restart one")
	caTwo, _ := thanosTestCert(t, "pilot test CA restart two")
	thanosWrite(t, caFile, caOne)
	apply("first full run", full)
	first := startedAt()
	time.Sleep(1100 * time.Millisecond) // StartedAt has one-second-or-better resolution; make a restart visible
	apply("same CA again", full)
	if got := startedAt(); got != first {
		t.Fatalf("a run with an unchanged CA restarted the Compactor (%s -> %s)", first, got)
	}
	thanosWrite(t, caFile, caTwo)
	apply("rotate, container skipped", render)
	if got := startedAt(); got != first {
		t.Fatalf("a run that skipped the container task restarted it (%s -> %s)", first, got)
	}
	apply("next full run", full)
	if got := startedAt(); got == first {
		t.Fatalf("the Compactor still runs with the CA it started with: the rotation was rendered and installed by a run that skipped the container, and the next run did not restart it")
	}
	if got := docker("exec", name, "cat", "/etc/thanos/s3-ca/ca.crt"); got != strings.TrimSpace(string(caTwo)) {
		t.Fatalf("the container does not see the rotated CA")
	}
}

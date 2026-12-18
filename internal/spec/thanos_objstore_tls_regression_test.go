package spec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#575: Thanos used to render `insecure: true` and had no way to trust a private CA, so
// thanos_s3_endpoint could not point at an S3 that only serves TLS. thanos_s3_insecure (default true,
// the old behavior) and thanos_s3_ca_file add that. prometheus-apply.yml (Sidecar) and
// thanos-query-apply.yml (Store, Compactor) must handle the two values the same way (AGENTS.md 5.7).

var thanosObjstorePlaybooks = []struct{ id, playbook string }{
	{"prometheus", "prometheus-apply.yml"},
	{"thanos-query", "thanos-query-apply.yml"},
}

// thanosTLSGatePrefixes are the tasks that judge thanos_s3_insecure and thanos_s3_ca_file, in the
// order both playbooks run them. They are identical in prometheus-apply.yml and thanos-query-apply.yml.
var thanosTLSGatePrefixes = []string{
	"Gate: thanos_s3_insecure must be a boolean",
	"Gate: thanos_s3_ca_file needs a TLS S3 endpoint",
	"Gate: the S3 CA bundle exists on this host",
	"Resolve the S3 CA bundle facts",
	"Preview: the S3 CA bundle is expected",
	"Gate: the S3 CA bundle is a readable regular file",
	"Gate: read the S3 CA bundle for PEM certificate blocks",
	"Gate: the S3 CA bundle holds a PEM certificate",
}

func isThanosTLSTask(name string) bool {
	if isDefaultsTask(name) {
		return true
	}
	for _, prefix := range thanosTLSGatePrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func writeCA(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The defaults keep the old behavior, and each gate refuses the setting it exists for.
func TestRegression_ThanosObjstoreTLSInputsAndGates(t *testing.T) {
	requireAnsible(t)
	ca := writeCA(t, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
	empty := writeCA(t, "")
	for _, tc := range []struct {
		name     string
		vars     map[string]any
		insecure any
		caFile   any
		fail     string
	}{
		{"defaults are plain HTTP and no CA", nil, true, "", ""},
		{"TLS with the system trust store", map[string]any{"thanos_s3_insecure": false}, false, "", ""},
		{"TLS with a private CA", map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": ca}, false, ca, ""},
		{"a CA with plain HTTP is refused", map[string]any{"thanos_s3_ca_file": ca}, nil, nil, "Gate: thanos_s3_ca_file needs a TLS S3 endpoint"},
		{"a missing CA file is refused", map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": "/nonexistent/pilot-ca.crt"}, nil, nil, "Gate: the S3 CA bundle is a readable regular file"},
		{"an empty CA file is refused", map[string]any{"thanos_s3_insecure": false, "thanos_s3_ca_file": empty}, nil, nil, "Gate: the S3 CA bundle is a readable regular file"},
	} {
		for _, pb := range thanosObjstorePlaybooks {
			t.Run(tc.name+"/"+pb.id, func(t *testing.T) {
				t.Parallel()
				play := loadFirstPlay(t, pb.playbook)
				tasks := append(pickTasks(play, isThanosTLSTask), showTask([]string{"thanos_s3_insecure", "thanos_s3_ca_file"}))
				got, failed := tryInventoryPlay(t, pb.id, play["vars"], tasks, tc.vars)
				if tc.fail != "" {
					if !strings.HasPrefix(failed, tc.fail) {
						t.Fatalf("want a failure at %q, got %q (resolved %v)", tc.fail, failed, got)
					}
					return
				}
				if failed != "" {
					t.Fatalf("unexpected failure: %s", failed)
				}
				if got["thanos_s3_insecure"] != tc.insecure || got["thanos_s3_ca_file"] != tc.caFile {
					t.Fatalf("resolved %v, want insecure=%v ca_file=%v", got, tc.insecure, tc.caFile)
				}
			})
		}
	}
}

func isThanosObjstoreRenderTask(name string) bool {
	if isThanosTLSTask(name) {
		return true
	}
	for _, prefix := range []string{
		"Ensure the Thanos S3 CA directory exists",
		"Install the S3 CA bundle for the Thanos containers",
		"Remove the S3 CA bundle when no CA is configured",
		"Render Thanos objstore config (S3 backend)",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// What lands in objstore.yml and the CA directory, through Ansible, for each combination, including
// dropping a CA that was installed before (AGENTS.md 5.14: the removal path is tested like the add path).
func TestRegression_ThanosObjstoreTLSRender(t *testing.T) {
	requireAnsible(t)
	const caBody = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	for _, tc := range []struct {
		name         string
		insecure     any // nil = leave unset
		withCA       bool
		staleCA      bool
		wantInsecure bool
		wantCA       bool
	}{
		{"plain HTTP as before", nil, false, false, true, false},
		{"TLS, system trust store", false, false, false, false, false},
		{"TLS, private CA", false, true, false, false, true},
		{"a CA installed earlier is removed when none is configured", nil, false, true, true, false},
	} {
		for _, pb := range thanosObjstorePlaybooks {
			t.Run(tc.name+"/"+pb.id, func(t *testing.T) {
				t.Parallel()
				play := loadFirstPlay(t, pb.playbook)
				dir := t.TempDir()
				if tc.staleCA {
					if err := os.MkdirAll(filepath.Join(dir, "s3-ca"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "s3-ca", "ca.crt"), []byte("stale"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				vars := map[string]any{}
				for k, v := range play["vars"].(map[string]any) {
					vars[k] = v
				}
				vars["thanos_config_dir"] = dir
				gv := map[string]any{
					"thanos_aws_access_key_id": "AKIATEST", "thanos_aws_secret_access_key": "secret-test",
					"thanos_s3_endpoint": "s3.example.test:8333",
				}
				if tc.insecure != nil {
					gv["thanos_s3_insecure"] = tc.insecure
				}
				if tc.withCA {
					gv["thanos_s3_ca_file"] = writeCA(t, caBody)
				}
				tasks := append(pickTasks(play, isThanosObjstoreRenderTask), showTask([]string{"thanos_s3_insecure"}))
				if _, failed := tryInventoryPlay(t, pb.id, vars, tasks, gv); failed != "" {
					t.Fatalf("ansible-playbook failed: %s", failed)
				}
				raw, err := os.ReadFile(filepath.Join(dir, "objstore.yml"))
				if err != nil {
					t.Fatal(err)
				}
				var doc struct {
					Type   string `yaml:"type"`
					Config struct {
						Bucket     string `yaml:"bucket"`
						Endpoint   string `yaml:"endpoint"`
						Insecure   bool   `yaml:"insecure"`
						HTTPConfig *struct {
							TLSConfig struct {
								CAFile string `yaml:"ca_file"`
							} `yaml:"tls_config"`
						} `yaml:"http_config"`
					} `yaml:"config"`
				}
				if err := yaml.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("objstore.yml is not valid YAML: %v\n%s", err, raw)
				}
				if doc.Type != "S3" || doc.Config.Endpoint != "s3.example.test:8333" || doc.Config.Bucket == "" {
					t.Fatalf("objstore.yml lost its S3 settings:\n%s", raw)
				}
				if doc.Config.Insecure != tc.wantInsecure {
					t.Fatalf("insecure = %v, want %v:\n%s", doc.Config.Insecure, tc.wantInsecure, raw)
				}
				installed, readErr := os.ReadFile(filepath.Join(dir, "s3-ca", "ca.crt"))
				if tc.wantCA {
					if doc.Config.HTTPConfig == nil || doc.Config.HTTPConfig.TLSConfig.CAFile != "/etc/thanos/s3-ca/ca.crt" {
						t.Fatalf("ca_file is not rendered:\n%s", raw)
					}
					if readErr != nil || string(installed) != caBody {
						t.Fatalf("the CA bundle was not installed unchanged (%v): %q", readErr, installed)
					}
					return
				}
				if doc.Config.HTTPConfig != nil {
					t.Fatalf("http_config must not be rendered without a CA:\n%s", raw)
				}
				if readErr == nil {
					t.Fatalf("a CA bundle is installed although none is configured: %q", installed)
				}
				if st, err := os.Stat(filepath.Join(dir, "s3-ca")); err != nil || !st.IsDir() {
					t.Fatalf("the s3-ca directory must always exist, so mounting it never changes: %v", err)
				}
			})
		}
	}
}

// Every Thanos container that reads objstore.yml also mounts the CA directory and restarts when the
// bundle changes; the two roles declare the two inputs the same way; and nothing renders a literal
// `insecure: true` any more.
func TestRegression_ThanosObjstoreTLSMountsAndContracts(t *testing.T) {
	// The gates, the CA install and the objstore.yml render are the same tasks in both playbooks:
	// a host with both roles shares one config directory, so a difference is rewritten by the
	// other playbook on every run (or hides a CA rotation from it).
	tlsTask := func(name string) bool {
		if isThanosObjstoreRenderTask(name) {
			return !isDefaultsTask(name)
		}
		return false
	}
	var rendered [2][]byte
	for i, pb := range thanosObjstorePlaybooks {
		tasks := pickTasks(loadFirstPlay(t, pb.playbook), tlsTask)
		if len(tasks) != len(thanosTLSGatePrefixes)+4 {
			t.Errorf("%s: %d TLS gate/install/render tasks, want %d", pb.playbook, len(tasks), len(thanosTLSGatePrefixes)+4)
		}
		raw, err := yaml.Marshal(tasks)
		if err != nil {
			t.Fatal(err)
		}
		rendered[i] = raw
	}
	if string(rendered[0]) != string(rendered[1]) {
		t.Errorf("prometheus-apply.yml and thanos-query-apply.yml handle thanos_s3_insecure/thanos_s3_ca_file differently:\n%s\n----\n%s", rendered[0], rendered[1])
	}
	for _, pb := range thanosObjstorePlaybooks {
		raw, err := os.ReadFile("../../playbooks/apply/" + pb.playbook)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		objstoreMounts := strings.Count(text, `objstore.yml:/etc/thanos/objstore.yml:ro"`)
		caMounts := strings.Count(text, `s3-ca:/etc/thanos/s3-ca:ro"`)
		restartOnCA := strings.Count(text, "(thanos_s3_ca_result | default({})) is changed")
		if objstoreMounts == 0 || caMounts != objstoreMounts || restartOnCA != objstoreMounts {
			t.Errorf("%s: %d containers mount objstore.yml, %d also mount the CA directory, %d restart when the CA changes",
				pb.playbook, objstoreMounts, caMounts, restartOnCA)
		}
		if strings.Contains(text, "\n                insecure: true\n") {
			t.Errorf("%s still renders a literal `insecure: true`", pb.playbook)
		}
	}
	for _, line := range []string{
		"  - {name: thanos_s3_ca_file, type: string, required: false}\n",
		"  - {name: thanos_s3_insecure, type: boolean, required: false}\n",
	} {
		for _, file := range []string{"prometheus", "thanos-query"} {
			raw, err := os.ReadFile("../../contracts/" + file + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), line) {
				t.Errorf("contracts/%s.yaml does not declare %s", file, strings.TrimSpace(line))
			}
		}
	}
}

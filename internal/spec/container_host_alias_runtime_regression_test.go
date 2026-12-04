package spec

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// Runtime harness for issue #506: an alias pinned only in the host's
// /etc/hosts is invisible to a container, because Docker's embedded DNS on a
// user-defined bridge never reads the host's /etc/hosts. The apply playbooks'
// own tasks are extracted from the real files (see labPlaybook), pointed at a
// disposable docker network, disposable container names and temp directories,
// and run by the real ansible-playbook against the real pinned images.
//
// The oracles are the effective state, not the playbook text:
//   - the S3 alias: a fake S3 server on the docker network's gateway address
//     records the Host header of each request together with the source
//     address, and `docker exec <container> thanos tools bucket ls` must
//     succeed from the container that mounts the rendered objstore.yml;
//   - the Alertmanager alias: a real Alertmanager container must receive the
//     Watchdog alert from the real pilot-prometheus container, and the spec
//     row C25 (run through a curl shim that only knows where the lab alias
//     lives) must pass;
//   - the Loki alias: a fake Loki records the Host header of Promtail's push.
//
// The negative control does not depend on the machine's resolver: every alias
// is a random name under .invalid, which no resolver can answer, the harness
// never writes the host's /etc/hosts (the pin tasks are not extracted), and
// the machine's resolv.conf may be a systemd-resolved stub or real
// nameservers. Only an explicit ExtraHosts entry can make the alias resolve
// inside a container, so the unmodified playbooks fail here on every host,
// including the stock Ubuntu image where the production bug is hidden.
// TestRegression_ContainerHostAliasOracleControl proves that part directly.

const aliasLabPlaybooks = "../../playbooks/apply"

// aliasLab is one disposable docker network plus the temp directory holding
// the generated playbooks and every rendered file.
type aliasLab struct {
	t       *testing.T
	dir     string
	prefix  string
	suffix  string
	network string
	gateway string
	python  string
}

func newAliasLab(t *testing.T, images ...string) *aliasLab {
	t.Helper()
	for _, image := range images {
		requireContainerImage(t, image)
	}
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	python := ""
	for _, candidate := range []string{"python3", "/usr/bin/python3"} {
		if abs, err := exec.LookPath(candidate); err == nil && exec.Command(abs, "-c", "import requests").Run() == nil {
			python = abs
			break
		}
	}
	if python == "" {
		t.Fatal("community.docker requires a Python interpreter with requests")
	}
	dir, err := os.MkdirTemp("", "pilot-alias-lab-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	suffix := strconv.FormatInt(time.Now().UnixNano()%1_000_000_000_000, 36)
	lab := &aliasLab{t: t, dir: dir, suffix: suffix, prefix: "lab506-" + suffix, network: "lab506net-" + suffix, python: python}
	t.Setenv("ANSIBLE_LOCAL_TEMP", filepath.Join(dir, "ansible-tmp"))
	t.Setenv("ANSIBLE_REMOTE_TEMP", filepath.Join(dir, "ansible-remote"))
	t.Cleanup(lab.cleanup)
	lab.docker("network", "create", "--label", "pilot506lab="+lab.prefix, lab.network)
	lab.gateway = strings.TrimSpace(lab.docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", lab.network))
	if net.ParseIP(lab.gateway) == nil {
		t.Fatalf("docker network %s has no usable gateway address: %q", lab.network, lab.gateway)
	}
	return lab
}

// step runs fn as a subtest whose failures stop only that step, so one run
// reports every independent symptom (the Sidecar's bucket and Prometheus's
// alerting fail separately). The lab's helpers report through lab.t, which is
// the subtest's T while fn runs.
func (lab *aliasLab) step(name string, fn func()) {
	lab.t.Helper()
	lab.t.Run(name, func(t *testing.T) {
		parent := lab.t
		lab.t = t
		defer func() { lab.t = parent }()
		fn()
	})
}

func (lab *aliasLab) cleanup() {
	if out, err := exec.Command("docker", "ps", "-aq", "--filter", "name="+lab.prefix).Output(); err == nil {
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_ = exec.Command("docker", append([]string{"rm", "-f"}, ids...)...).Run()
		}
	}
	_ = exec.Command("docker", "network", "rm", lab.network).Run()
	if err := os.RemoveAll(lab.dir); err != nil {
		// Containers write root- or uid-owned files into the bind mounts.
		_ = exec.Command("sudo", "-n", "rm", "-rf", lab.dir).Run()
	}
}

// alias returns a name no resolver can answer, unique to this lab.
func (lab *aliasLab) alias(role string) string {
	return role + "-" + lab.suffix + ".alias-lab.invalid"
}

// mkdir creates a world-writable directory under the lab (the containers run
// as arbitrary uids and the harness cannot chown without root).
func (lab *aliasLab) mkdir(parts ...string) string {
	lab.t.Helper()
	p := filepath.Join(append([]string{lab.dir}, parts...)...)
	if err := os.MkdirAll(p, 0o777); err != nil {
		lab.t.Fatal(err)
	}
	if err := os.Chmod(p, 0o777); err != nil {
		lab.t.Fatal(err)
	}
	return p
}

func (lab *aliasLab) dockerTry(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return string(out), err
}

func (lab *aliasLab) docker(args ...string) string {
	lab.t.Helper()
	out, err := lab.dockerTry(args...)
	if err != nil {
		lab.t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return out
}

func (lab *aliasLab) containerID(name string) string {
	lab.t.Helper()
	return strings.TrimSpace(lab.docker("inspect", "-f", "{{.Id}}", name))
}

func (lab *aliasLab) containerIP(name string) string {
	lab.t.Helper()
	ip := strings.TrimSpace(lab.docker("inspect", "-f", fmt.Sprintf(`{{(index .NetworkSettings.Networks %q).IPAddress}}`, lab.network), name))
	if net.ParseIP(ip) == nil {
		lab.t.Fatalf("container %s has no address on %s: %q", name, lab.network, ip)
	}
	return ip
}

// etcHosts returns the container's own /etc/hosts.
func (lab *aliasLab) etcHosts(name string) string {
	lab.t.Helper()
	return lab.docker("exec", name, "cat", "/etc/hosts")
}

func (lab *aliasLab) requireMapping(container, alias, ip string) {
	lab.t.Helper()
	hosts := lab.etcHosts(container)
	if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(ip) + `\s+` + regexp.QuoteMeta(alias) + `\s*$`).MatchString(hosts) {
		lab.t.Fatalf("container %s /etc/hosts does not map %s to %s:\n%s", container, alias, ip, hosts)
	}
}

func (lab *aliasLab) requireNoMapping(container, alias string) {
	lab.t.Helper()
	if hosts := lab.etcHosts(container); strings.Contains(hosts, alias) {
		lab.t.Fatalf("container %s /etc/hosts still mentions %s:\n%s", container, alias, hosts)
	}
}

// ---- fake servers --------------------------------------------------------

type aliasRequest struct{ from, host, method, path string }

// aliasServer is an HTTP server on every interface (so the docker network's
// gateway address reaches it) that records who asked for what.
type aliasServer struct {
	port int
	mu   sync.Mutex
	reqs []aliasRequest
}

func (lab *aliasLab) serve(handler func(w http.ResponseWriter, r *http.Request)) *aliasServer {
	lab.t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		lab.t.Fatal(err)
	}
	s := &aliasServer{port: ln.Addr().(*net.TCPAddr).Port}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.mu.Lock()
		s.reqs = append(s.reqs, aliasRequest{from: from, host: r.Host, method: r.Method, path: r.URL.Path})
		s.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		handler(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	lab.t.Cleanup(func() { _ = srv.Close() })
	return s
}

// fakeS3 answers the two path-style requests `thanos tools bucket ls` and the
// Store Gateway / Compactor make against an empty bucket (real capture:
// GET /<bucket>/?location=, then GET /<bucket>/?list-type=2&...).
func (lab *aliasLab) fakeS3() *aliasServer {
	return lab.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		if strings.Contains(r.URL.RawQuery, "location") {
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Prefix></Prefix><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>`)
	})
}

func (lab *aliasLab) fakeLoki() *aliasServer {
	return lab.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/loki/api/v1/push" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
}

func (s *aliasServer) saw(from, host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.reqs {
		if r.from == from && r.host == host {
			return true
		}
	}
	return false
}

func (s *aliasServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func (s *aliasServer) waitFor(from, host string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if s.saw(from, host) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (s *aliasServer) summary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]int{}
	for _, r := range s.reqs {
		seen[fmt.Sprintf("from %s Host=%s", r.from, r.host)]++
	}
	var lines []string
	for k, n := range seen {
		lines = append(lines, fmt.Sprintf("%s x%d", k, n))
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return "(no request reached the fake server)"
	}
	return strings.Join(lines, "; ")
}

// requireBucketLs runs the spec's own bucket probe inside container and
// requires that the fake S3 saw it arrive from that container under host.
func (lab *aliasLab) requireBucketLs(container string, s3 *aliasServer, host string) {
	lab.t.Helper()
	ip := lab.containerIP(container)
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := lab.dockerTry("exec", container, "thanos", "tools", "bucket", "ls", "--objstore.config-file=/etc/thanos/objstore.yml")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			lab.t.Fatalf("%s cannot read its bucket through the endpoint %s: %v\n%s\nfake S3 saw: %s", container, host, err, out, s3.summary())
		}
		time.Sleep(2 * time.Second)
	}
	if !s3.waitFor(ip, host, 10*time.Second) {
		lab.t.Fatalf("%s read its bucket but the fake S3 never saw a request from %s with Host %s; it saw: %s", container, ip, host, s3.summary())
	}
}

// ---- generated playbooks -------------------------------------------------

// labPlaybook is a playbook made of tasks extracted from a real apply
// playbook: same modules, same arguments, same tags and conditions.
type labPlaybook struct {
	lab  *aliasLab
	path string
	base map[string]any
	runs int
}

// aliasLabPick selects the tasks of a real play to run in the lab.
type aliasLabPick struct {
	prefixes []string // tasks whose name starts with one of these
}

var aliasMappingTaskRe = regexp.MustCompile(`alias_mode|_etc_hosts|resolve-hosts-alias-target`)

// isHostsPin reports whether task writes /etc/hosts. The lab never extracts
// those: the host's own /etc/hosts must stay out of the experiment.
func isHostsPin(task map[string]any) bool {
	m := aliasTaskArgs(task, "ansible.builtin.lineinfile", "lineinfile")
	path, _ := m["path"].(string)
	return strings.TrimSpace(path) == "/etc/hosts"
}

// picks reports whether the task is run in the lab: named in prefixes, or any
// task that resolves or maps a pinned alias (found by what it does, so a task
// added by a fix is run without the harness knowing its name).
func (p aliasLabPick) picks(task map[string]any) bool {
	if isHostsPin(task) {
		return false
	}
	name, _ := task["name"].(string)
	for _, prefix := range p.prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return aliasMappingTaskRe.MatchString(yamlText(task))
}

func flattenLabTasks(list any, p aliasLabPick, found map[string]bool, out *[]any) {
	items, _ := list.([]any)
	for _, item := range items {
		task, _ := item.(map[string]any)
		if task == nil {
			continue
		}
		if block, ok := task["block"]; ok {
			flattenLabTasks(block, p, found, out)
			continue
		}
		if p.picks(task) {
			name, _ := task["name"].(string)
			for _, prefix := range p.prefixes {
				if strings.HasPrefix(name, prefix) {
					found[prefix] = true
				}
			}
			*out = append(*out, task)
		}
	}
}

// labNames maps the real container names to the lab's.
func (lab *aliasLab) labName(name string) string {
	return lab.prefix + strings.TrimPrefix(name, "pilot")
}

// labBuild describes one generated playbook.
type labBuild struct {
	name, src  string
	pick       aliasLabPick
	containers []string            // real container names to rename
	ports      map[string][]string // real container name -> published ports
	rewrite    map[string]string   // literal text replacements in the generated file
	vars       map[string]any
	legacy     bool // strip etc_hosts: the shape the unmodified playbooks created
}

// buildPlaybook extracts the picked tasks of the first play of src, replaces
// the real container names by lab names, and writes a local-connection
// playbook next to symlinks to the real tasks/, files/ and templates/
// directories (so include_tasks and copy src resolve as they do for the real
// playbook). ports maps a real container name to its published ports.
// legacy removes etc_hosts and its comparison from every container: the
// container shape the unmodified playbooks created.
func (lab *aliasLab) buildPlaybook(b labBuild) *labPlaybook {
	lab.t.Helper()
	name, src, p, containers, ports, vars, stripEtcHosts := b.name, b.src, b.pick, b.containers, b.ports, b.vars, b.legacy
	plays, _ := loadYAML(lab.t, src).([]any)
	play, _ := plays[0].(map[string]any)
	found := map[string]bool{}
	var pre, tasks []any
	flattenLabTasks(play["pre_tasks"], p, found, &pre)
	flattenLabTasks(play["tasks"], p, found, &tasks)
	for _, prefix := range p.prefixes {
		if !found[prefix] {
			lab.t.Fatalf("%s: no task starts with %q any more; update the harness so it still runs it", src, prefix)
		}
	}
	for _, task := range append(append([]any{}, pre...), tasks...) {
		m := task.(map[string]any)
		if args := dockerContainerArgs(m); args != nil {
			name, _ := args["name"].(string)
			if ps, ok := ports[name]; ok {
				args["ports"] = ps
			} else {
				delete(args, "ports")
			}
			if stripEtcHosts {
				delete(args, "etc_hosts")
				if cmp, ok := args["comparisons"].(map[string]any); ok {
					delete(cmp, "etc_hosts")
					if len(cmp) == 0 {
						delete(args, "comparisons")
					}
				}
			}
		}
		if inc, ok := m["ansible.builtin.include_tasks"].(map[string]any); ok {
			if apply, ok := inc["apply"].(map[string]any); ok {
				apply["become"] = true // the drift check reads /proc/<pid>/root
			}
		}
	}
	allVars := map[string]any{}
	if rv, ok := play["vars"].(map[string]any); ok {
		for k, v := range rv {
			allVars[k] = v
		}
	}
	allVars["ansible_python_interpreter"] = lab.python
	for k, v := range vars {
		allVars[k] = v
	}
	doc := []any{map[string]any{
		"hosts": "all", "connection": "local", "gather_facts": false,
		"vars": allVars, "pre_tasks": pre, "tasks": tasks,
	}}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		lab.t.Fatal(err)
	}
	text := string(raw)
	for _, name := range containers {
		text = strings.ReplaceAll(text, name, lab.labName(name))
	}
	for from, to := range b.rewrite {
		text = strings.ReplaceAll(text, from, to)
	}
	dir := filepath.Join(lab.dir, "pb-"+name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		lab.t.Fatal(err)
	}
	for _, sub := range []string{"tasks", "files", "templates"} {
		target, err := filepath.Abs(filepath.Join(aliasLabPlaybooks, sub))
		if err != nil {
			lab.t.Fatal(err)
		}
		if _, err := os.Stat(target); err == nil {
			if err := os.Symlink(target, filepath.Join(dir, sub)); err != nil {
				lab.t.Fatal(err)
			}
		}
	}
	path := filepath.Join(dir, name+".yml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		lab.t.Fatal(err)
	}
	return &labPlaybook{lab: lab, path: path}
}

// run applies the playbook with the extra vars (merged over the base ones) and
// the extra ansible-playbook arguments.
func (p *labPlaybook) run(extra map[string]any, args ...string) (string, error) {
	p.lab.t.Helper()
	p.runs++
	merged := map[string]any{}
	for k, v := range p.base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		p.lab.t.Fatal(err)
	}
	varsFile := filepath.Join(filepath.Dir(p.path), fmt.Sprintf("extra-%d.json", p.runs))
	if err := os.WriteFile(varsFile, raw, 0o600); err != nil {
		p.lab.t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", append([]string{"-i", "localhost,", p.path, "-e", "@" + varsFile}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (p *labPlaybook) apply(extra map[string]any, args ...string) string {
	p.lab.t.Helper()
	out, err := p.run(extra, args...)
	if err != nil {
		p.lab.t.Fatalf("ansible-playbook %v: %v\n%s", args, err, out)
	}
	return out
}

var recapRe = regexp.MustCompile(`changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)`)

// requireNoChange fails unless every task of the run reported ok.
func requireNoChange(t *testing.T, what, out string) {
	t.Helper()
	m := recapRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("%s: no PLAY RECAP in\n%s", what, out)
	}
	if m[1] != "0" || m[3] != "0" {
		t.Fatalf("%s: a second run must be changed=0 failed=0, got changed=%s failed=%s\n%s", what, m[1], m[3], out)
	}
}

func labTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// playVar reads one play-level var of a real playbook.
func playVar(t *testing.T, src, name string) string {
	t.Helper()
	plays, _ := loadYAML(t, src).([]any)
	play, _ := plays[0].(map[string]any)
	vars, _ := play["vars"].(map[string]any)
	v, ok := vars[name]
	if !ok {
		t.Fatalf("%s declares no play var %s", src, name)
	}
	return fmt.Sprint(v)
}

// hostHostsFileMentions fails if the host's own /etc/hosts mentions any of the
// lab's names: the experiment must never rely on it.
func requireHostHostsUntouched(t *testing.T, names ...string) {
	t.Helper()
	raw, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return
	}
	for _, n := range names {
		if strings.Contains(string(raw), n) {
			t.Fatalf("the host's /etc/hosts mentions %s: the lab must never write it", n)
		}
	}
}

const labObjstore = `type: S3
config:
  bucket: "pilot-thanos-metrics"
  endpoint: %q
  access_key: "lab-access-key"
  secret_key: "lab-secret-key"
  insecure: true
`

// TestRegression_ContainerHostAliasOracleControl shows the lab's oracle can
// tell the two worlds apart without any playbook: a container on a
// user-defined bridge cannot reach an S3 endpoint named by an alias nothing
// resolves, and reaches the same server, under the same Host header, once the
// alias is an explicit ExtraHosts entry.
func TestRegression_ContainerHostAliasOracleControl(t *testing.T) {
	image := "thanosio/thanos:" + playVar(t, aliasLabPlaybooks+"/thanos-query-apply.yml", "thanos_version")
	lab := newAliasLab(t, image)
	s3 := lab.fakeS3()
	alias := lab.alias("s3")
	endpoint := fmt.Sprintf("%s:%d", alias, s3.port)
	cfg := filepath.Join(lab.mkdir("cfg"), "objstore.yml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(labObjstore, endpoint)), 0o644); err != nil {
		t.Fatal(err)
	}
	probe := func(extra ...string) (string, error) {
		args := append([]string{"run", "--rm", "--network", lab.network}, extra...)
		args = append(args, "-v", cfg+":/etc/thanos/objstore.yml:ro", image, "tools", "bucket", "ls", "--objstore.config-file=/etc/thanos/objstore.yml")
		return lab.dockerTry(args...)
	}
	if out, err := probe(); err == nil {
		t.Fatalf("a container resolved %s with no ExtraHosts entry; the lab's alias is not unresolvable here, so it proves nothing:\n%s", alias, out)
	}
	if s3.count() != 0 {
		t.Fatalf("the fake S3 was reached without a mapping: %s", s3.summary())
	}
	if out, err := probe("--add-host", alias+":"+lab.gateway); err != nil {
		t.Fatalf("a container with --add-host %s:%s still cannot read the bucket: %v\n%s", alias, lab.gateway, err, out)
	}
	s3.mu.Lock()
	defer s3.mu.Unlock()
	hit := false
	for _, r := range s3.reqs {
		hit = hit || r.host == endpoint
	}
	if !hit {
		t.Fatalf("the fake S3 never saw Host %s: %+v", endpoint, s3.reqs)
	}
	requireHostHostsUntouched(t, alias)
}

// ---- thanos-query: Store Gateway and Compactor -------------------------------

func thanosQueryLab(t *testing.T, lab *aliasLab, stripEtcHosts bool) *labPlaybook {
	t.Helper()
	src := aliasLabPlaybooks + "/thanos-query-apply.yml"
	pick := aliasLabPick{prefixes: []string{
		"Resolve inventory-overridable defaults added to the input contract",
		"Resolve inventory-overridable defaults without shadowing",
		"Gate: S3 destination must be resolvable",
		"Ensure config dir exists",
		"Guard: check for stray directory left at objstore.yml path",
		"Guard: clear stray directory left at objstore.yml path",
		"Render Thanos objstore config",
		"Ensure docker network",
		"Check whether pilot-thanos-store",
		"Thanos Store Gateway — run",
		"Check whether pilot-thanos-compact",
		"Thanos Compactor — run",
	}}
	name := "thanos-query"
	if stripEtcHosts {
		name += "-legacy"
	}
	return lab.buildPlaybook(labBuild{
		name: name, src: src, pick: pick, legacy: stripEtcHosts,
		containers: []string{"pilot-thanos-store", "pilot-thanos-compact"},
		vars: map[string]any{
			"thanos_config_dir":       lab.mkdir("cfg", "thanos"),
			"thanos_store_data_dir":   lab.mkdir("data", "store"),
			"thanos_compact_data_dir": lab.mkdir("data", "compact"),
			"docker_network_name":     lab.network,
		},
	})
}

func TestRegression_ContainerHostAliasThanosQueryRuntime(t *testing.T) {
	src := aliasLabPlaybooks + "/thanos-query-apply.yml"
	image := "thanosio/thanos:" + playVar(t, src, "thanos_version")
	lab := newAliasLab(t, image)
	s3 := lab.fakeS3()
	alias := lab.alias("s3")
	aliasEndpoint := fmt.Sprintf("%s:%d", alias, s3.port)
	ipEndpoint := fmt.Sprintf("%s:%d", lab.gateway, s3.port)
	store, compact := lab.labName("pilot-thanos-store"), lab.labName("pilot-thanos-compact")

	legacy := thanosQueryLab(t, lab, true)
	fixed := thanosQueryLab(t, lab, false)
	base := map[string]any{
		"thanos_aws_access_key_id":     "lab-access-key",
		"thanos_aws_secret_access_key": "lab-secret-key",
		"thanos_s3_alias":              alias,
		"thanos_s3_port":               s3.port,
	}
	legacy.base, fixed.base = base, base
	aliasMode := map[string]any{"thanos_s3_target_host": lab.gateway}
	external := map[string]any{"thanos_s3_endpoint": ipEndpoint, "thanos_s3_target_host": ""}

	// An S3 endpoint that is not the alias needs no target host and no mapping.
	// The containers the unmodified playbooks created have no ExtraHosts at all;
	// running the fixed playbook over them in this mode must not recreate them
	// (etc_hosts: {} under comparisons strict compares equal to none).
	legacy.apply(external)
	storeID, compactID := lab.containerID(store), lab.containerID(compact)
	out := fixed.apply(external)
	if lab.containerID(store) != storeID || lab.containerID(compact) != compactID {
		t.Fatalf("external-endpoint mode recreated containers that never needed a mapping:\n%s", out)
	}
	requireNoChange(t, "external endpoint over containers created without etc_hosts", out)
	lab.requireBucketLs(store, s3, ipEndpoint)
	lab.requireBucketLs(compact, s3, ipEndpoint)

	// A target host given next to an endpoint that is not the alias is only
	// ever used by the host's /etc/hosts pin: it adds no mapping and must not
	// recreate the containers either.
	withTarget := map[string]any{"thanos_s3_endpoint": ipEndpoint, "thanos_s3_target_host": lab.gateway}
	out = fixed.apply(withTarget)
	requireNoChange(t, "external endpoint with an unused target host", out)
	if lab.containerID(store) != storeID || lab.containerID(compact) != compactID {
		t.Fatalf("an unused target host recreated containers that never needed a mapping:\n%s", out)
	}
	lab.requireNoMapping(store, alias)
	lab.requireNoMapping(compact, alias)

	// The default shape: the endpoint is the alias, pinned for the host only.
	// The oracle: both containers read the bucket through the alias.
	out = fixed.apply(aliasMode)
	lab.step("Store Gateway reads the bucket through the alias", func() {
		lab.requireBucketLs(store, s3, aliasEndpoint)
	})
	lab.step("Compactor reads the bucket through the alias", func() {
		lab.requireBucketLs(compact, s3, aliasEndpoint)
	})
	lab.step("containers carry the mapping", func() {
		lab.requireMapping(store, alias, lab.gateway)
		lab.requireMapping(compact, alias, lab.gateway)
		requireHostHostsUntouched(lab.t, alias)
	})
	if lab.containerID(store) == storeID || lab.containerID(compact) == compactID {
		t.Fatalf("switching to the alias endpoint kept containers created without the mapping:\n%s", out)
	}

	storeID, compactID = lab.containerID(store), lab.containerID(compact)
	requireNoChange(t, "alias endpoint, second run", fixed.apply(aliasMode))
	if lab.containerID(store) != storeID || lab.containerID(compact) != compactID {
		t.Fatal("an unchanged alias endpoint recreated a container")
	}

	// A run scoped to the Compactor's row tags still sees the new target: the
	// resolve and mapping tasks run under any --tags.
	moved := map[string]any{"thanos_s3_target_host": "10.255.255.1"}
	fixed.apply(moved, "--tags", "C14")
	if lab.containerID(store) != storeID {
		t.Fatal("--tags C14 changed the Store Gateway")
	}
	if lab.containerID(compact) == compactID {
		t.Fatal("--tags C14 did not recreate the Compactor with the moved target")
	}
	lab.requireMapping(compact, alias, "10.255.255.1")
	lab.requireMapping(store, alias, lab.gateway)

	// The same with the Store Gateway's tag, back to the real target.
	fixed.apply(aliasMode, "--tags", "C2")
	lab.requireMapping(store, alias, lab.gateway)
	fixed.apply(aliasMode, "--tags", "C14")
	lab.requireMapping(compact, alias, lab.gateway)
	lab.requireBucketLs(compact, s3, aliasEndpoint)

	// Leaving the alias removes the mapping (comparisons strict) and the
	// containers still read the bucket, now by address.
	storeID, compactID = lab.containerID(store), lab.containerID(compact)
	out = fixed.apply(external)
	lab.requireNoMapping(store, alias)
	lab.requireNoMapping(compact, alias)
	lab.requireBucketLs(store, s3, ipEndpoint)
	lab.requireBucketLs(compact, s3, ipEndpoint)
	if lab.containerID(store) == storeID || lab.containerID(compact) == compactID {
		t.Fatalf("leaving the alias endpoint kept the old mapping's containers:\n%s", out)
	}
	requireNoChange(t, "external endpoint, second run", fixed.apply(external))

	// An empty target for the alias endpoint is refused before any change.
	storeID = lab.containerID(store)
	bad, err := fixed.run(map[string]any{"thanos_s3_endpoint": aliasEndpoint, "thanos_s3_target_host": ""})
	if err == nil || !strings.Contains(bad, "thanos_s3_target_host is empty") {
		t.Fatalf("alias endpoint without a target host must stop at the gate, got err=%v\n%s", err, bad)
	}
	if lab.containerID(store) != storeID {
		t.Fatal("the gate fired after a container was changed")
	}
}

// ---- prometheus: pilot-prometheus and the Thanos Sidecar ---------------------

func prometheusLab(t *testing.T, lab *aliasLab, promPort int) *labPlaybook {
	t.Helper()
	pick := aliasLabPick{prefixes: []string{
		"Resolve inventory-overridable defaults added to the input contract",
		"Resolve inventory-overridable defaults without shadowing",
		"Gate: S3 destination must be resolvable",
		"Compute the rule_files list",
		"Ensure config dirs exist",
		"Render prometheus.yml (with alerting",
		"Render prometheus.yml (without alerting",
		"Render alert-rules.yml",
		"Guard: check for stray directory left at objstore.yml path",
		"Guard: clear stray directory left at objstore.yml path",
		"Render Thanos objstore config",
		"Ensure docker network",
		"Check whether pilot-prometheus",
		"Prometheus — run pilot-prometheus",
		"Wait for Prometheus",
		"Check whether pilot-thanos-sidecar",
		"Thanos Sidecar — run",
	}}
	return lab.buildPlaybook(labBuild{
		name: "prometheus", src: aliasLabPlaybooks + "/prometheus-apply.yml", pick: pick,
		containers: []string{"pilot-prometheus", "pilot-thanos-sidecar"},
		ports:      map[string][]string{"pilot-prometheus": {fmt.Sprintf("127.0.0.1:%d:9090", promPort)}},
		rewrite:    map[string]string{"127.0.0.1:9090": fmt.Sprintf("127.0.0.1:%d", promPort)},
		vars: map[string]any{
			"prometheus_config_dir":                      lab.mkdir("cfg", "prometheus"),
			"thanos_config_dir":                          lab.mkdir("cfg", "thanos"),
			"prometheus_host_data_dir":                   lab.mkdir("data", "prometheus"),
			"docker_network_name":                        lab.network,
			"prometheus_site_label":                      "alias-lab",
			"prometheus_retention_time":                  "1h",
			"prometheus_host_health_alert_rules_enabled": false,
			"prometheus_node_exporter_targets":           []any{},
			"prometheus_dcgm_exporter_targets":           []any{},
			"monitoring_profiles_resolved":               map[string]any{},
			"prometheus_has_snmp_profile":                false,
			"prometheus_scrape_configs":                  "  []",
			"prometheus_node_exporter_scrape_block":      "",
			"prometheus_dcgm_exporter_scrape_block":      "",
			"prometheus_external_scrape_block":           "",
		},
	})
}

// startAlertmanager runs the real pinned Alertmanager on the lab network and
// returns its name and address.
func (lab *aliasLab) startAlertmanager() (string, string) {
	lab.t.Helper()
	name := lab.prefix + "-alertmanager"
	lab.docker("run", "-d", "--name", name, "--network", lab.network, alertmanagerImage)
	ip := lab.containerIP(name)
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get("http://" + ip + ":9093/-/ready")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return name, ip
			}
		}
		if time.Now().After(deadline) {
			lab.t.Fatalf("alertmanager %s on %s never became ready", name, ip)
		}
		time.Sleep(time.Second)
	}
}

func httpBody(url string) string {
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "(" + err.Error() + ")"
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// requireWatchdogAtAlertmanager waits for the always-firing Watchdog alert of
// the seed rules, carrying this site's external label, to be listed by the
// real Alertmanager: Prometheus can only have put it there by resolving the
// alertmanagers target from inside its container.
func (lab *aliasLab) requireWatchdogAtAlertmanager(amIP, site, promContainer string, promPort int, wait time.Duration) {
	lab.t.Helper()
	deadline := time.Now().Add(wait)
	var body string
	for {
		body = httpBody("http://" + amIP + ":9093/api/v2/alerts")
		if strings.Contains(body, `"alertname":"Watchdog"`) && strings.Contains(body, `"site":"`+site+`"`) {
			return
		}
		if time.Now().After(deadline) {
			logs, _ := lab.dockerTry("logs", "--tail", "8", promContainer)
			lab.t.Fatalf("Alertmanager never received the Watchdog alert within %s.\nAlertmanager /api/v2/alerts: %s\nPrometheus /api/v1/alertmanagers: %s\npilot-prometheus log tail:\n%s",
				wait, body, httpBody(fmt.Sprintf("http://127.0.0.1:%d/api/v1/alertmanagers", promPort)), logs)
		}
		time.Sleep(5 * time.Second)
	}
}

// runSpecRow runs the command of one row of a verification spec the way the
// local verifier does (sh -c) and returns its trimmed stdout. rewrite adapts
// the row's fixed host paths to the lab's; env and path reach the command.
func runSpecRow(t *testing.T, specPath, id string, rewrite map[string]string, env []string) string {
	t.Helper()
	s, err := Parse(specPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range s.Rows {
		if row.ID != id {
			continue
		}
		cmd := row.Command
		for from, to := range rewrite {
			if !strings.Contains(cmd, from) {
				t.Fatalf("%s %s no longer mentions %s; update the harness", specPath, id, from)
			}
			cmd = strings.ReplaceAll(cmd, from, to)
		}
		c := exec.Command("sh", "-c", cmd)
		c.Env = append(os.Environ(), env...)
		out, _ := c.Output()
		return strings.TrimSpace(string(out))
	}
	t.Fatalf("%s has no row %s", specPath, id)
	return ""
}

// curlShim writes a curl wrapper that adds --resolve for the lab alias and
// points the row's fixed 127.0.0.1:9090 at the lab's published port. It is
// the only place the harness teaches a host process about the alias, and it
// does so for curl only, never through /etc/hosts.
func (lab *aliasLab) curlShim(alias string, port int, ip string, promPort int) []string {
	lab.t.Helper()
	bin := lab.mkdir("shim")
	script := `#!/bin/bash
real=$(PATH="$LAB_REAL_PATH" command -v curl) || exit 127
args=()
for a in "$@"; do args+=("${a//127.0.0.1:9090/127.0.0.1:$LAB_PROM_PORT}"); done
exec "$real" --resolve "$LAB_ALIAS:$LAB_AM_PORT:$LAB_AM_IP" "${args[@]}"
`
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(script), 0o755); err != nil {
		lab.t.Fatal(err)
	}
	return []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"),
		"LAB_REAL_PATH=" + os.Getenv("PATH"),
		"LAB_PROM_PORT=" + strconv.Itoa(promPort),
		"LAB_ALIAS=" + alias,
		"LAB_AM_PORT=" + strconv.Itoa(port),
		"LAB_AM_IP=" + ip,
	}
}

func TestRegression_ContainerHostAliasPrometheusRuntime(t *testing.T) {
	src := aliasLabPlaybooks + "/prometheus-apply.yml"
	thanosImage := "thanosio/thanos:" + playVar(t, src, "thanos_version")
	promImage := "prom/prometheus:" + playVar(t, src, "prometheus_version")
	lab := newAliasLab(t, promImage, thanosImage, alertmanagerImage)
	s3 := lab.fakeS3()
	s3Alias, amAlias := lab.alias("s3"), lab.alias("am")
	s3AliasEndpoint := fmt.Sprintf("%s:%d", s3Alias, s3.port)
	s3IPEndpoint := fmt.Sprintf("%s:%d", lab.gateway, s3.port)
	_, amIP := lab.startAlertmanager()
	promPort := labTCPPort(t)
	prom, sidecar := lab.labName("pilot-prometheus"), lab.labName("pilot-thanos-sidecar")

	pb := prometheusLab(t, lab, promPort)
	pb.base = map[string]any{
		"thanos_aws_access_key_id":     "lab-access-key",
		"thanos_aws_secret_access_key": "lab-secret-key",
		"thanos_s3_alias":              s3Alias,
		"thanos_s3_port":               s3.port,
		"alertmanager_alias":           amAlias,
		"alertmanager_port":            9093,
	}
	aliasMode := map[string]any{"thanos_s3_target_host": lab.gateway, "alertmanager_target_host": amIP}

	// 1. The default shape: both aliases are pinned for the host only.
	pb.apply(aliasMode)
	cfg := filepath.Join(lab.dir, "cfg", "prometheus", "prometheus.yml")
	lab.step("Sidecar reads the bucket through the alias", func() {
		lab.requireBucketLs(sidecar, s3, s3AliasEndpoint)
	})
	lab.step("Prometheus delivers the Watchdog alert to Alertmanager through the alias", func() {
		lab.requireWatchdogAtAlertmanager(amIP, "alias-lab", prom, promPort, 150*time.Second)
	})
	lab.step("spec row C25 passes on the real answers", func() {
		row := runSpecRow(lab.t, "../../docs/verification/prometheus.md", "C25",
			map[string]string{"/etc/pilot/prometheus/prometheus.yml": cfg},
			lab.curlShim(amAlias, 9093, amIP, promPort))
		if row != "0" {
			lab.t.Fatalf("spec row C25 printed %q, want 0, with Watchdog delivered to the real Alertmanager through alias %s", row, amAlias)
		}
	})
	lab.step("containers carry the mappings", func() {
		lab.requireMapping(prom, amAlias, amIP)
		lab.requireMapping(sidecar, s3Alias, lab.gateway)
		requireHostHostsUntouched(lab.t, s3Alias, amAlias)
	})

	promID, sidecarID := lab.containerID(prom), lab.containerID(sidecar)
	requireNoChange(t, "both aliases, second run", pb.apply(aliasMode))
	if lab.containerID(prom) != promID || lab.containerID(sidecar) != sidecarID {
		t.Fatal("an unchanged alias setup recreated a container")
	}

	// 2. A run scoped to the Sidecar's tag sees a moved S3 target: the resolve
	// and mapping tasks run under any --tags, and only the Sidecar changes.
	pb.apply(map[string]any{"thanos_s3_target_host": "10.255.255.1", "alertmanager_target_host": amIP}, "--tags", "C2")
	lab.requireMapping(sidecar, s3Alias, "10.255.255.1")
	lab.requireMapping(prom, amAlias, amIP)
	if lab.containerID(prom) != promID {
		t.Fatal("--tags C2 changed pilot-prometheus")
	}
	if lab.containerID(sidecar) == sidecarID {
		t.Fatal("--tags C2 did not recreate the Sidecar with the moved target")
	}
	// ... and one scoped to C25 sees a moved Alertmanager target.
	pb.apply(map[string]any{"thanos_s3_target_host": lab.gateway, "alertmanager_target_host": "10.255.255.2"}, "--tags", "C25")
	lab.requireMapping(prom, amAlias, "10.255.255.2")
	pb.apply(aliasMode)
	lab.requireMapping(prom, amAlias, amIP)
	lab.requireMapping(sidecar, s3Alias, lab.gateway)

	// 3. The S3 endpoint no longer the alias: the Sidecar keeps reading the
	// bucket, by address, and the old mapping is gone.
	sidecarID = lab.containerID(sidecar)
	// The target host stays given: the mapping goes because the endpoint is no
	// longer the alias, not because the target went away.
	external := map[string]any{"thanos_s3_endpoint": s3IPEndpoint, "thanos_s3_target_host": lab.gateway, "alertmanager_target_host": amIP}
	pb.apply(external)
	lab.requireNoMapping(sidecar, s3Alias)
	lab.requireBucketLs(sidecar, s3, s3IPEndpoint)
	if lab.containerID(sidecar) == sidecarID {
		t.Fatal("leaving the alias endpoint kept the old mapping's container")
	}
	sidecarID = lab.containerID(sidecar)
	requireNoChange(t, "external endpoint, second run", pb.apply(external))
	if lab.containerID(sidecar) != sidecarID {
		t.Fatal("an unchanged external endpoint recreated the Sidecar")
	}

	// 4. Alerting switched off (no Alertmanager target): no mapping, no
	// alerting block.
	pb.apply(map[string]any{"thanos_s3_endpoint": s3IPEndpoint, "thanos_s3_target_host": "", "alertmanager_target_host": ""})
	lab.requireNoMapping(prom, amAlias)
	if raw, err := os.ReadFile(cfg); err != nil || strings.Contains(string(raw), "alerting:") {
		t.Fatalf("prometheus.yml still has an alerting block with no Alertmanager target (%v):\n%s", err, raw)
	}
}

// ---- log-shipping: pilot-promtail -------------------------------------------

func TestRegression_ContainerHostAliasLogShippingRuntime(t *testing.T) {
	src := aliasLabPlaybooks + "/log-shipping-apply.yml"
	image := "grafana/promtail:" + playVar(t, src, "promtail_version")
	lab := newAliasLab(t, image)
	loki := lab.fakeLoki()
	alias := lab.alias("loki")
	aliasEndpoint := fmt.Sprintf("%s:%d", alias, loki.port)
	ipEndpoint := fmt.Sprintf("%s:%d", lab.gateway, loki.port)
	promtail := lab.labName("pilot-promtail")
	logs := lab.mkdir("siem", "host1")
	logFile := filepath.Join(logs, "auth.log")
	appendLine := func(line string) {
		t.Helper()
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := fmt.Fprintln(f, line); err != nil {
			t.Fatal(err)
		}
	}
	appendLine("2026-12-04T00:00:00Z host1 sshd: lab line one")

	pick := aliasLabPick{prefixes: []string{
		"Resolve inventory-overridable defaults added to the input contract",
		"Resolve inventory-overridable defaults without shadowing",
		"Resolve the loki_endpoint and promtail_wazuh_job_label defaults",
		"Detect a co-located wazuh-manager container",
		"Resolve siem_log_root_effective",
		"Resolve siem_log_root_wazuh_detected",
		"Ensure config + positions dirs exist",
		"Render Promtail config",
		"Ensure docker network",
		"Check whether pilot-promtail",
		"Promtail — run pilot-promtail container",
	}}
	pb := lab.buildPlaybook(labBuild{
		name: "log-shipping", src: src, pick: pick, containers: []string{"pilot-promtail"},
		vars: map[string]any{
			"promtail_config_dir":    lab.mkdir("cfg", "promtail"),
			"promtail_positions_dir": lab.mkdir("data", "positions"),
			"docker_network_name":    lab.network,
			"siem_log_root":          filepath.Join(lab.dir, "siem"),
			"loki_alias":             alias,
			"loki_port":              loki.port,
			"loki_target_host":       lab.gateway,
		},
	})

	pb.apply(nil)
	ip := lab.containerIP(promtail)
	if !loki.waitFor(ip, aliasEndpoint, 60*time.Second) {
		t.Fatalf("Promtail never pushed to Loki through %s; the fake Loki saw: %s\n%s", aliasEndpoint, loki.summary(), lab.docker("logs", "--tail", "8", promtail))
	}
	lab.requireMapping(promtail, alias, lab.gateway)
	requireHostHostsUntouched(t, alias)
	id := lab.containerID(promtail)
	requireNoChange(t, "alias endpoint, second run", pb.apply(nil))
	if lab.containerID(promtail) != id {
		t.Fatal("an unchanged alias setup recreated Promtail")
	}

	// The endpoint is no longer the alias: the mapping goes, pushes continue by address.
	pb.apply(map[string]any{"loki_endpoint": ipEndpoint})
	lab.requireNoMapping(promtail, alias)
	if lab.containerID(promtail) == id {
		t.Fatal("leaving the alias endpoint kept the old mapping's container")
	}
	ip = lab.containerIP(promtail)
	appendLine("2026-12-04T00:00:01Z host1 sshd: lab line two")
	if !loki.waitFor(ip, ipEndpoint, 60*time.Second) {
		t.Fatalf("Promtail never pushed to Loki through %s after leaving the alias; the fake Loki saw: %s", ipEndpoint, loki.summary())
	}
	id = lab.containerID(promtail)
	requireNoChange(t, "external endpoint, second run", pb.apply(map[string]any{"loki_endpoint": ipEndpoint}))
	if lab.containerID(promtail) != id {
		t.Fatal("an unchanged external endpoint recreated Promtail")
	}
}

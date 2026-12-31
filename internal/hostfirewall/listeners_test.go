package hostfirewall

// Native listeners (kjelly/pilot#660, merge-gate P1): the published-port scan in
// coverage_test.go sees only docker_container ports, so a daemon an apply playbook
// starts natively (keycloak-ssh-monitor on 0.0.0.0:7291) was invisible to it and the
// contracts never said Keycloak calls it back. This scan reads every apply playbook,
// task file and template for the ways a listener is written, and fails when the
// component that owns the file has no endpoint for the port.
//
// What counts as a listener (a literal or a variable that resolves to a number):
//
//   - a config key: listen_address, listen_addr, listenAddr, listen-address,
//     bind_address (value host:port) and http_listen_port, grpc_listen_port;
//   - a command line flag: --web.listen-address=, --listen-address=,
//     --http-address=, --grpc-address=;
//   - an nginx `listen` directive;
//   - rsyslog input(type="imtcp|imudp|imrelp" ... port=) and $InputTCPServerRun style
//     legacy directives;
//   - systemd ListenStream= and ListenDatagram= with a port (a socket path is not one);
//   - sshd Port and ListenAddress host:port in a file that is recognisably an sshd
//     configuration.
//
// Loopback addresses (127/8, ::1, localhost) and port 0 are skipped; an address written
// with a Jinja expression is treated as non-loopback. A docker_container body is skipped
// unless it uses host networking: its ports are the published-port scan's business.
// Comment lines are ignored. Every owner of the file must declare the port, with the same
// protocol, as a non-unix endpoint (any audience: `local` is a declaration too); when the
// port comes from a variable that is one of the owner's groupVars, the endpoint's portVar
// must be that variable.
//
// What this scan cannot see: a listener written in a script or data file under
// playbooks/apply/files (Python, shell), one whose port is computed in a loop or by a
// filter chain the resolver does not read (the log-server external syslog receiver, which
// is operator policy and listed below), a port an upstream package fixes in its own
// configuration, and a listener a variable `-e` override moves.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
)

// ---- reading the playbooks and their templates -------------------------------

// scanFiles reads every .yml, .yaml and .j2 under playbooks/apply keyed by the slash path
// relative to the repo root.
func scanFiles(t testing.TB, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	base := filepath.Join(root, "playbooks", "apply")
	err := filepath.WalkDir(base, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !isScanned(path) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func isScanned(path string) bool {
	return strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".j2")
}

func isTemplate(file string) bool { return strings.HasSuffix(file, ".j2") }

// yamlOnly drops the templates, which are not YAML documents.
func yamlOnly(files map[string]string) map[string]string {
	out := map[string]string{}
	for name, text := range files {
		if !isTemplate(name) {
			out[name] = text
		}
	}
	return out
}

// ownersWithTemplates is ownersOf extended to templates: a template belongs to the
// components that own a file naming it (a whole string value `x.j2`, `templates/x.j2` or
// a path ending in `/x.j2`, which is how `src:` writes it).
func ownersWithTemplates(t testing.TB, components []contract.Contract, files map[string]string) map[string][]contract.Contract {
	t.Helper()
	owners := ownersOf(t, components, yamlOnly(files))
	for file, text := range files {
		if isTemplate(file) {
			continue
		}
		walkStrings(decode(t, file, text), func(value string) {
			value = strings.TrimSpace(value)
			for other := range files {
				if !isTemplate(other) {
					continue
				}
				base := filepath.Base(other)
				if value != base && !strings.HasSuffix(value, "/"+base) {
					continue
				}
				for _, owner := range owners[file] {
					known := false
					for _, have := range owners[other] {
						known = known || have.ID == owner.ID
					}
					if !known {
						owners[other] = append(owners[other], owner)
					}
				}
			}
		})
	}
	return owners
}

// ---- finding the listeners ---------------------------------------------------

type listener struct {
	File     string
	Kind     string // which way of writing a listener matched
	Addr     string
	Proto    string
	Port     int    // 0 when unresolved
	Variable string // the variable the port came from, "" for a literal
	Text     string // the port as written
	Resolved bool
}

// key identifies a listener for the allowlist: the file and either the resolved
// protocol and port or the unresolved variable.
func (l listener) key() string {
	if l.Resolved {
		return fmt.Sprintf("%s %s/%d", l.File, l.Proto, l.Port)
	}
	return fmt.Sprintf("%s variable:%s", l.File, l.Variable)
}

var (
	listenAddrKey  = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:listen_address|listen_addr|listenAddr|listen-address|bind_address)["']?\s*[:=]\s*["']?((?:\{\{.*?\}\}|[^\s"',;])+)`)
	listenPortKey  = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:http_listen_port|grpc_listen_port)["']?\s*[:=]\s*["']?((?:\{\{.*?\}\}|[^\s"',;])+)`)
	listenFlag     = regexp.MustCompile(`--(?:web\.listen-address|listen-address|http-address|grpc-address)=["']?((?:\{\{.*?\}\}|[^\s"',;])+)`)
	nginxListen    = regexp.MustCompile(`(?m)^[ \t]*listen[ \t]+([^;\n]+);`)
	rsyslogInput   = regexp.MustCompile(`input\(\s*type\s*=\s*"im(tcp|udp|relp)"`)
	rsyslogLegacy  = regexp.MustCompile(`(?mi)^[ \t]*\$(InputTCPServerRun|UDPServerRun|InputRELPServerRun)[ \t]+(\S+)`)
	systemdListen  = regexp.MustCompile(`(?m)^[ \t]*Listen(Stream|Datagram)=(\S+)`)
	sshdPort       = regexp.MustCompile(`(?m)^[ \t]*Port[ \t]+(\S+)[ \t]*$`)
	sshdListenAddr = regexp.MustCompile(`(?m)^[ \t]*ListenAddress[ \t]+(\S+)[ \t]*$`)
	sshdMarker     = regexp.MustCompile(`ForceCommand|PermitRootLogin|AllowUsers|AllowGroups|AuthorizedKeysCommand|MaxStartups|PermitOpen|(?m)^[ \t]*ListenAddress[ \t]|(?m)^[ \t]*Match[ \t]+(?:Address|Group|User)[ \t]`)
	portExpression = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\|\s*default\(\s*['"]?(\d+)['"]?\s*(?:,\s*(?:true|false)\s*)?\))?\s*(?:\|\s*int\s*)?\}\}$`)
	allDigits      = regexp.MustCompile(`^[0-9]+$`)
)

// stripComments drops comment-only lines: an example in a comment is not a listener.
func stripComments(chunk string) string {
	lines := strings.Split(chunk, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// chunksOf is the text a file is scanned as: every string value of a YAML file (a task's
// `content: |` is one), the whole text of a template. A docker_container body that does not
// use host networking is skipped: its ports are published, and the published-port scan
// reads them.
func chunksOf(t testing.TB, file, text string) []string {
	t.Helper()
	if isTemplate(file) {
		return []string{stripComments(text)}
	}
	var chunks []string
	var visit func(node any)
	visit = func(node any) {
		switch typed := node.(type) {
		case string:
			chunks = append(chunks, stripComments(typed))
		case map[string]any:
			for key, value := range typed {
				if body, ok := value.(map[string]any); ok && isDockerModule(key) && body["network_mode"] != "host" {
					continue
				}
				// a mapping pair written as YAML (`listen_address: "0.0.0.0:7291"`) reads like config text
				if lower := strings.ToLower(key); strings.Contains(lower, "listen") || strings.Contains(lower, "bind_address") {
					if scalar, ok := value.(string); ok {
						chunks = append(chunks, key+": "+scalar)
					} else if number, ok := value.(int); ok {
						chunks = append(chunks, key+": "+strconv.Itoa(number))
					}
				}
				visit(value)
			}
		case []any:
			for _, item := range typed {
				visit(item)
			}
		}
	}
	visit(decode(t, file, text))
	return chunks
}

func isDockerModule(key string) bool {
	for _, name := range dockerModules {
		if key == name {
			return true
		}
	}
	return false
}

// splitHostPort splits `addr:port`, `[::]:port` and a bare `port`; a `{{ }}` may hold a colon.
func splitHostPort(token string) (addr, port string, hadColon bool) {
	token = strings.TrimSpace(token)
	var templates []string
	masked := templateToken.ReplaceAllStringFunc(token, func(match string) string {
		templates = append(templates, match)
		return fmt.Sprintf("\x00%d\x00", len(templates)-1)
	})
	unmask := func(s string) string {
		for i, template := range templates {
			s = strings.ReplaceAll(s, fmt.Sprintf("\x00%d\x00", i), template)
		}
		return s
	}
	if strings.HasPrefix(masked, "[") {
		if end := strings.Index(masked, "]"); end >= 0 {
			rest := masked[end+1:]
			return unmask(masked[:end+1]), unmask(strings.TrimPrefix(rest, ":")), strings.HasPrefix(rest, ":")
		}
	}
	if i := strings.LastIndex(masked, ":"); i >= 0 {
		return unmask(masked[:i]), unmask(masked[i+1:]), true
	}
	return "", unmask(masked), false
}

// templateFields is strings.Fields that keeps a `{{ ... }}` (which has spaces) in one piece.
func templateFields(text string) []string {
	var templates []string
	masked := templateToken.ReplaceAllStringFunc(text, func(match string) string {
		templates = append(templates, match)
		return fmt.Sprintf("\x00%d\x00", len(templates)-1)
	})
	fields := strings.Fields(masked)
	for i := range fields {
		for j, template := range templates {
			fields[i] = strings.ReplaceAll(fields[i], fmt.Sprintf("\x00%d\x00", j), template)
		}
	}
	return fields
}

func isLoopback(addr string) bool {
	addr = strings.Trim(strings.TrimSpace(addr), `[]"'`)
	if strings.Contains(addr, "{{") || strings.Contains(addr, "{%") {
		return false // computed: it may well be a public address
	}
	return addr == "localhost" || addr == "::1" || addr == "127.0.0.1" || strings.HasPrefix(addr, "127.")
}

// rsyslogArguments returns the text of every input(...) call that starts at a match: the
// closing parenthesis is the first one outside a double quoted string (a port="{{ x |
// default(514) }}" holds a parenthesis of its own).
func rsyslogArguments(text string) []struct{ Kind, Args string } {
	var out []struct{ Kind, Args string }
	for _, m := range rsyslogInput.FindAllStringSubmatchIndex(text, -1) {
		start := m[1]
		quoted := false
		end := len(text)
		for i := start; i < len(text); i++ {
			if text[i] == '"' {
				quoted = !quoted
			}
			if text[i] == ')' && !quoted {
				end = i
				break
			}
		}
		out = append(out, struct{ Kind, Args string }{text[m[2]:m[3]], text[start:end]})
	}
	return out
}

func quotedArgument(args, name string) string {
	m := regexp.MustCompile(`\b` + name + `\s*=\s*"([^"]*)"`).FindStringSubmatch(args)
	if m == nil {
		return ""
	}
	return m[1]
}

// scanChunk finds the listeners written in one chunk of text.
func scanChunk(file, chunk string) []listener {
	var found []listener
	add := func(kind, addr, proto, portToken string) {
		if isLoopback(addr) {
			return
		}
		found = append(found, listener{File: file, Kind: kind, Addr: addr, Proto: proto, Text: strings.Trim(strings.TrimSpace(portToken), `"'`)})
	}
	// hostPort reads `addr:port`; a value without a colon is a port only when bare says so
	// (nginx `listen 80;`), otherwise it is an address alone and not a listener to resolve.
	hostPort := func(kind, proto, value string, bare bool) {
		addr, port, hadColon := splitHostPort(value)
		if port == "" || (!hadColon && !bare) {
			return
		}
		add(kind, addr, proto, port)
	}
	for _, m := range listenAddrKey.FindAllStringSubmatch(chunk, -1) {
		hostPort("listen address", "tcp", m[1], false)
	}
	for _, m := range listenPortKey.FindAllStringSubmatch(chunk, -1) {
		add("listen port", "", "tcp", m[1])
	}
	for _, m := range listenFlag.FindAllStringSubmatch(chunk, -1) {
		hostPort("listen flag", "tcp", m[1], false)
	}
	for _, m := range nginxListen.FindAllStringSubmatch(chunk, -1) {
		fields := templateFields(m[1])
		if len(fields) == 0 || strings.HasPrefix(fields[0], "unix:") {
			continue
		}
		proto := "tcp"
		for _, field := range fields[1:] {
			if field == "udp" {
				proto = "udp"
			}
		}
		hostPort("nginx listen", proto, fields[0], true)
	}
	for _, call := range rsyslogArguments(chunk) {
		port := quotedArgument(call.Args, "port")
		if port == "" {
			continue
		}
		proto := "tcp"
		if call.Kind == "udp" {
			proto = "udp"
		}
		add("rsyslog input", quotedArgument(call.Args, "address"), proto, port)
	}
	for _, m := range rsyslogLegacy.FindAllStringSubmatch(chunk, -1) {
		proto := "tcp"
		if strings.EqualFold(m[1], "UDPServerRun") {
			proto = "udp"
		}
		add("rsyslog legacy directive", "", proto, m[2])
	}
	for _, m := range systemdListen.FindAllStringSubmatch(chunk, -1) {
		value := m[2]
		if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "@") {
			continue // a socket path
		}
		addr, port, hadColon := splitHostPort(value)
		if !hadColon && !allDigits.MatchString(value) {
			continue // `{{ socket_path }}`: no port to read
		}
		proto := "tcp"
		if m[1] == "Datagram" {
			proto = "udp"
		}
		add("systemd socket", addr, proto, port)
	}
	if sshdMarker.MatchString(chunk) {
		for _, m := range sshdPort.FindAllStringSubmatch(chunk, -1) {
			add("sshd Port", "", "tcp", m[1])
		}
		for _, m := range sshdListenAddr.FindAllStringSubmatch(chunk, -1) {
			hostPort("sshd ListenAddress", "tcp", m[1], false)
		}
	}
	return found
}

// resolveListeners fills in the port of every listener: a number, a variable the owner's files
// give a number (a numeric string counts), then a contract endpoint's portVar, then the
// default written in the expression itself.
func resolveListeners(found []listener, numbers map[string]int, portVars map[string]int) []listener {
	for i := range found {
		l := &found[i]
		token := l.Text
		if allDigits.MatchString(token) {
			l.Port, l.Resolved = atoi(token), true
		} else if m := portExpression.FindStringSubmatch(token); m != nil {
			l.Variable = m[1]
			if n, ok := numbers[m[1]]; ok {
				l.Port, l.Resolved = n, true
			} else if n, ok := portVars[m[1]]; ok {
				l.Port, l.Resolved = n, true
			} else if m[2] != "" {
				l.Port, l.Resolved = atoi(m[2]), true
			}
		} else {
			l.Variable = token
		}
	}
	return found
}

// ---- the scan ----------------------------------------------------------------

type listenerProblem struct{ Key, Text string }

// listenerProblems is the scan before the allowlist: every listener the owning component's
// contract does not declare.
func listenerProblems(t testing.TB, files map[string]string, components []contract.Contract) []listenerProblem {
	t.Helper()
	owners := ownersWithTemplates(t, components, files)
	portVars := map[string]int{}
	for _, component := range components {
		for _, endpoint := range component.Endpoints {
			if endpoint.PortVar != "" {
				portVars[endpoint.PortVar] = endpoint.Port
			}
		}
	}
	// the numbers each component's own files give variables, in file name order
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	ownNumbers := map[string]map[string]int{} // file -> numbers
	byComponent := map[string]map[string]int{}
	for _, name := range names {
		if isTemplate(name) {
			continue
		}
		numbers := map[string]int{}
		for variable, n := range fileNumbers(decode(t, name, files[name])) {
			if n != 0 { // 0 is a "disabled" placeholder a later task computes the real port over, not a port
				numbers[variable] = n
			}
		}
		ownNumbers[name] = numbers
		for _, owner := range owners[name] {
			if byComponent[owner.ID] == nil {
				byComponent[owner.ID] = map[string]int{}
			}
			for variable, n := range numbers {
				if _, seen := byComponent[owner.ID][variable]; !seen {
					byComponent[owner.ID][variable] = n
				}
			}
		}
	}
	var problems []listenerProblem
	seen := map[string]bool{}
	for _, file := range names {
		var found []listener
		for _, chunk := range chunksOf(t, file, files[file]) {
			found = append(found, scanChunk(file, chunk)...)
		}
		numbers := map[string]int{}
		for _, owner := range owners[file] {
			for variable, n := range byComponent[owner.ID] {
				numbers[variable] = n
			}
		}
		for variable, n := range ownNumbers[file] { // the file's own value wins
			numbers[variable] = n
		}
		for _, l := range resolveListeners(found, numbers, portVars) {
			if l.Resolved && l.Port == 0 {
				continue
			}
			if seen[l.key()] {
				continue
			}
			seen[l.key()] = true
			problems = append(problems, judgeListener(l, owners[file])...)
		}
	}
	sort.Slice(problems, func(i, j int) bool { return problems[i].Key < problems[j].Key })
	return problems
}

// judgeListener says what is wrong with one listener, if anything.
func judgeListener(l listener, owners []contract.Contract) []listenerProblem {
	where := fmt.Sprintf("%s listens (%s, address %q)", l.File, l.Kind, l.Addr)
	if !l.Resolved {
		return []listenerProblem{{l.key(), fmt.Sprintf("%s on a port from %q, which the scan cannot resolve to a number; give the variable a numeric value in the playbook or a contract portVar, or list the file with a reason", where, l.Text)}}
	}
	if len(owners) == 0 {
		return []listenerProblem{{l.key(), fmt.Sprintf("%s on %s/%d, but no component's playbook includes the file, so no contract can declare it; list the file with a reason", where, l.Proto, l.Port)}}
	}
	var out []listenerProblem
	for _, owner := range owners {
		var matched *contract.Endpoint
		for i := range owner.Endpoints {
			endpoint := owner.Endpoints[i]
			if endpoint.Scheme != "unix" && endpoint.Port == l.Port && endpoint.Protocol() == l.Proto {
				matched = &owner.Endpoints[i]
			}
		}
		if matched == nil {
			out = append(out, listenerProblem{l.key(), fmt.Sprintf("%s on %s/%d, which no endpoint of %s declares; add it to contracts/%s.yaml endpoints (audience local, peers, users or peers-and-users) and, for a peer, a connects entry on the component that connects to it", where, l.Proto, l.Port, owner.ID, owner.ID)})
			continue
		}
		for _, groupVar := range owner.GroupVars {
			if groupVar.Name == l.Variable && matched.PortVar != l.Variable {
				out = append(out, listenerProblem{l.key(), fmt.Sprintf("%s on %s/%d from %s, an input of %s, but endpoint %s.%s has no portVar %s", where, l.Proto, l.Port, l.Variable, owner.ID, owner.ID, matched.Name, l.Variable)})
			}
		}
	}
	return out
}

// nativeListenerAllowlist lists a listener whose port the contracts deliberately do not declare.
// An entry is `<file> <proto>/<port>` for a resolved port and `<file> variable:<name>` for one the
// scan cannot resolve, with the reason; the ratchet fails an entry the scan no longer needs.
var nativeListenerAllowlist = map[string]string{
	"playbooks/apply/templates/internal-endpoint-nginx.conf.j2 tcp/80": "The internal-endpoint apply renders the reverse proxy's server blocks " +
		"(the vhosts for the manifest's endpoints), but the proxy is the reverse-proxy component, whose http endpoint (tcp 80, audience users) is the declaration; " +
		"the template is owned by internal-endpoint, so the owner does not match. The port is for people's browsers, which the operator policy opens " +
		"(docs/runbooks/host-firewall.md section 1.1).",
	"playbooks/apply/templates/internal-endpoint-nginx.conf.j2 tcp/443": "Same template, the TLS server blocks: reverse-proxy's https endpoint (tcp 443, audience users) is the declaration. " +
		"The port is the manifest entry's tls.port (default 443); a manifest that moves it is an operator policy rule.",
	"playbooks/apply/log-server-apply.yml variable:siem_network_tcp_port_n": "The optional external device syslog receiver (siem_network_syslog_*) listens on a port the operator chooses, " +
		"for devices whose address the inventory cannot tell: it is the operator's policy rule, deliberately not an endpoint (docs/verification/host-firewall.md section 1.8).",
	"playbooks/apply/log-server-apply.yml variable:siem_network_udp_port_n": "Same optional external device syslog receiver, UDP side.",
}

func TestRegression_EveryNativeListenerIsADeclaredEndpoint(t *testing.T) {
	components := loadComponents(t)
	var problems []string
	for _, problem := range listenerProblems(t, scanFiles(t, repoRoot(t)), components) {
		if _, ok := nativeListenerAllowlist[problem.Key]; !ok {
			problems = append(problems, problem.Text)
		}
	}
	if len(problems) > 0 {
		t.Fatalf("%d native listener(s) the contracts do not declare:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

// The allowlist is a ratchet: an entry the scan no longer needs fails.
func TestRegression_NativeListenerAllowlistHoldsOnlyLiveEntries(t *testing.T) {
	live := map[string]bool{}
	for _, problem := range listenerProblems(t, scanFiles(t, repoRoot(t)), loadComponents(t)) {
		live[problem.Key] = true
	}
	for key, reason := range nativeListenerAllowlist {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("native listener allowlist entry %q has no reason", key)
		}
		if !live[key] {
			t.Errorf("native listener allowlist entry %q is not needed any more; remove it", key)
		}
	}
}

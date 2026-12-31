package hostfirewall

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
)

// The native listener scan is only worth anything if it fires. Each shape below is written the
// way the real playbooks write it (AGENTS.md section 5.12); a case that must be reported and
// one that must pass for every way of writing a listener the scan knows.

func listenerTexts(t *testing.T, files map[string]string, components []contract.Contract) string {
	t.Helper()
	var out []string
	for _, problem := range listenerProblems(t, files, components) {
		out = append(out, problem.Text)
	}
	return strings.Join(out, "\n")
}

func TestNativeListenerScanFires(t *testing.T) {
	const file = "playbooks/apply/web-apply.yml"
	declared := []contract.Endpoint{
		{Name: "api", Scheme: "http", Port: 7291, Audience: "peers"},
		{Name: "syslog", Scheme: "tcp", Port: 514, PortVar: "web_syslog_port"},
		{Name: "syslogUdp", Scheme: "udp", Port: 514},
		{Name: "socket", Scheme: "unix", Path: "/run/web.sock"},
	}
	web := func(edit ...func(*contract.Contract)) []contract.Contract {
		return []contract.Contract{svc("web", "web", file, declared, edit...)}
	}
	// the task of keycloak-ssh-monitor's config: a numeric string play variable and a listen address
	monitor := func(addr string) string {
		return "- hosts: web\n  vars:\n    kc_monitor_port: \"7291\"\n  tasks:\n    - name: config\n      ansible.builtin.copy:\n        dest: /etc/x.yml\n        content: |\n          monitor:\n            listen_address: \"" + addr + "\"\n"
	}
	task := func(content string) string {
		return "- hosts: web\n  tasks:\n    - name: config\n      ansible.builtin.copy:\n        dest: /etc/x\n        content: |\n" + indent(content, "          ")
	}
	pass := func(name string, files map[string]string, components []contract.Contract) {
		t.Run("passes: "+name, func(t *testing.T) {
			if got := listenerTexts(t, files, components); got != "" {
				t.Fatalf("must pass, got:\n%s", got)
			}
		})
	}
	fire := func(name string, files map[string]string, components []contract.Contract, want ...string) {
		t.Run("fires: "+name, func(t *testing.T) {
			got := listenerTexts(t, files, components)
			if got == "" {
				t.Fatalf("the listener was not reported")
			}
			containsAll(t, []string{got}, want...)
		})
	}

	// the pam-oidc-sshd shape: 0.0.0.0:{{ kc_monitor_port }} with kc_monitor_port: "7291"
	pass("the monitor shape, declared", map[string]string{file: monitor("0.0.0.0:{{ kc_monitor_port }}")}, web())
	fire("the monitor shape, no endpoint", map[string]string{file: monitor("0.0.0.0:{{ kc_monitor_port }}")},
		[]contract.Contract{svc("web", "web", file, nil)}, "tcp/7291", "no endpoint of web declares")
	fire("the monitor shape, another port", map[string]string{file: monitor("0.0.0.0:{{ kc_monitor_port }}")},
		[]contract.Contract{svc("web", "web", file, []contract.Endpoint{{Name: "api", Scheme: "http", Port: 7292}})}, "tcp/7291")
	fire("a port from an input of the owner needs the endpoint's portVar", map[string]string{file: monitor("0.0.0.0:{{ kc_monitor_port }}")},
		[]contract.Contract{svc("web", "web", file, []contract.Endpoint{{Name: "api", Scheme: "http", Port: 7291, Audience: "local"}}, func(c *contract.Contract) {
			c.GroupVars = []contract.GroupVar{{Name: "kc_monitor_port"}}
		})}, "has no portVar kc_monitor_port")
	pass("a literal port", map[string]string{file: monitor("0.0.0.0:7291")}, web())
	fire("a literal port nobody declares", map[string]string{file: monitor("0.0.0.0:7777")}, web(), "tcp/7777")
	pass("no address, only a port", map[string]string{file: monitor(":7291")}, web())

	// loopback and port 0 are not exposed
	for name, addr := range map[string]string{"127.0.0.1": "127.0.0.1:9999", "127/8": "127.5.5.5:9999", "localhost": "localhost:9999", "ipv6 loopback": "[::1]:9999", "port 0": "0.0.0.0:0"} {
		pass("loopback or zero: "+name, map[string]string{file: monitor(addr)}, web())
	}
	// ... but a computed address might be public
	fire("an address chosen by a Jinja conditional", map[string]string{file: monitor("{{ '127.0.0.1' if local_only else '0.0.0.0' }}:9999")}, web(), "tcp/9999")
	fire("an address in a variable", map[string]string{file: monitor("{{ bind_addr }}:9998")}, web(), "tcp/9998")

	// the other config keys and flags
	for name, text := range map[string]string{
		"listen_addr":          "listen_addr = 0.0.0.0:9001\n",
		"listenAddr":           "listenAddr: \"0.0.0.0:9002\"\n",
		"listen-address":       "listen-address: :9003\n",
		"bind_address":         "bind_address = 10.0.0.1:9004\n",
		"http_listen_port":     "server:\n  http_listen_port: 9005\n",
		"grpc_listen_port":     "server:\n  grpc_listen_port: 9006\n",
		"web.listen-address":   "ExecStart=/usr/bin/x --web.listen-address=:9007\n",
		"listen-address flag":  "ExecStart=/usr/bin/x --listen-address=0.0.0.0:9008\n",
		"http-address flag":    "ExecStart=/usr/bin/x --http-address=0.0.0.0:9009\n",
		"grpc-address flag":    "ExecStart=/usr/bin/x --grpc-address=[::]:9010\n",
		"a quoted flag":        "ExecStart=/usr/bin/x --web.listen-address=\"0.0.0.0:9011\"\n",
		"a templated flag":     "ExecStart=/usr/bin/x --web.listen-address=0.0.0.0:{{ never_set | default(9012) }}\n",
		"a templated ip":       "listen_address = {{ ansible_default_ipv4.address }}:9013\n",
		"after a hash in text": "name = x # not a comment line\nlisten_address = 0.0.0.0:9014\n",
	} {
		fire(name, map[string]string{file: task(text)}, web(), "no endpoint of web declares")
	}
	pass("a key with no port is an address, not a listener", map[string]string{file: task("listen_address = 0.0.0.0\n")}, web())
	pass("a commented example is not a listener", map[string]string{file: task("# listen_address = 0.0.0.0:9099\n  # --web.listen-address=:9098\n")}, web())
	pass("a similar key name is another setting", map[string]string{file: task("kc_listen_address = 0.0.0.0:9097\n")}, web())

	// nginx
	fire("nginx listen", map[string]string{file: task("server {\n    listen 8081;\n}\n")}, web(), "nginx listen", "tcp/8081")
	fire("nginx listen on ipv6", map[string]string{file: task("server {\n    listen [::]:8082 ssl;\n}\n")}, web(), "tcp/8082")
	fire("nginx listen with a templated port", map[string]string{file: task("server {\n    listen {{ web_tls | default(8083) }} ssl;\n}\n")}, web(), "tcp/8083")
	pass("nginx listen on loopback", map[string]string{file: task("server {\n    listen 127.0.0.1:8084;\n}\n")}, web())
	pass("nginx listen on a unix socket", map[string]string{file: task("server {\n    listen unix:/run/x.sock;\n}\n")}, web())
	fire("nginx listen udp", map[string]string{file: task("stream {\n    server {\n        listen 5353 udp;\n    }\n}\n")}, []contract.Contract{svc("web", "web", file, []contract.Endpoint{{Name: "dns", Scheme: "tcp", Port: 5353}})}, "udp/5353")

	// rsyslog (the port expression has parentheses of its own)
	rsyslog := "module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"{{ web_syslog_port | default(514) }}\" ruleset=\"r\")\n"
	pass("rsyslog imtcp, declared with a portVar", map[string]string{file: task(rsyslog)}, web())
	fire("rsyslog imtcp, undeclared", map[string]string{file: task(rsyslog)}, []contract.Contract{svc("web", "web", file, nil)}, "rsyslog input", "tcp/514")
	fire("rsyslog imudp where only tcp is declared", map[string]string{file: task("input(type=\"imudp\" port=\"514\")\n")},
		[]contract.Contract{svc("web", "web", file, []contract.Endpoint{{Name: "syslog", Scheme: "tcp", Port: 514}})}, "udp/514")
	pass("rsyslog imudp declared as udp", map[string]string{file: task("input(type=\"imudp\" port=\"514\")\n")}, web())
	pass("rsyslog bound to loopback", map[string]string{file: task("input(type=\"imtcp\" address=\"127.0.0.1\" port=\"6514\")\n")}, web())
	fire("rsyslog imrelp on a computed address", map[string]string{file: task("input(type=\"imrelp\"\n      address=\"{{ bind }}\"\n      port=\"20514\")\n")}, web(), "tcp/20514")
	fire("rsyslog legacy directive", map[string]string{file: task("$InputTCPServerRun 10514\n")}, web(), "tcp/10514")
	fire("a port from a loop variable cannot be resolved", map[string]string{file: task("input(type=\"imtcp\" port=\"{{ siem_tcp_port_n }}\")\n")}, web(), "cannot resolve", "siem_tcp_port_n")

	// systemd
	fire("ListenStream with a port", map[string]string{file: task("[Socket]\nListenStream=0.0.0.0:8085\n")}, web(), "tcp/8085")
	fire("ListenDatagram is udp", map[string]string{file: task("[Socket]\nListenDatagram=8086\n")}, web(), "udp/8086")
	pass("ListenStream with a path", map[string]string{file: task("[Socket]\nListenStream=/run/web.sock\n")}, web())
	pass("ListenStream with a templated path", map[string]string{file: task("[Socket]\nListenStream={{ web_socket_path }}\n")}, web())

	// sshd
	fire("an sshd Port", map[string]string{file: task("Port 2222\nForceCommand /usr/bin/x\n")}, web(), "sshd Port", "tcp/2222")
	pass("a client ssh_config Port is not a listener", map[string]string{file: task("Host *\n    Port 2223\n    ForwardAgent no\n")}, web())
	fire("an sshd ListenAddress with a port", map[string]string{file: task("ListenAddress 10.0.0.1:2224\nPermitRootLogin no\n")}, web(), "tcp/2224")

	// docker containers: their ports are the published-port scan's
	container := func(network, command string) string {
		return "- hosts: web\n  tasks:\n    - community.docker.docker_container:\n        name: x\n" + network + "        command:\n          - \"" + command + "\"\n"
	}
	pass("a bridge container's flag", map[string]string{file: container("", "--web.listen-address=:9101")}, web())
	fire("a host network container's flag", map[string]string{file: container("        network_mode: host\n", "--web.listen-address=:9101")}, web(), "tcp/9101")

	// ownership
	fire("a file no component owns", map[string]string{"playbooks/apply/orphan.yml": monitor("0.0.0.0:7291")}, web(), "no component's playbook includes the file")
	t.Run("a task file belongs to the playbook that includes it, and every owner must declare", func(t *testing.T) {
		other := "playbooks/apply/other-apply.yml"
		files := map[string]string{
			file:                            "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/run.yml\n",
			other:                           "- hosts: other\n  tasks:\n    - ansible.builtin.include_tasks: tasks/run.yml\n",
			"playbooks/apply/tasks/run.yml": "- ansible.builtin.copy:\n    dest: /etc/x\n    content: |\n      listen_address = 0.0.0.0:7291\n",
		}
		components := []contract.Contract{svc("web", "web", file, declared), svc("other", "other", other, nil)}
		containsAll(t, []string{listenerTexts(t, files, components)}, "no endpoint of other declares")
		if strings.Contains(listenerTexts(t, files, components), "no endpoint of web declares") {
			t.Fatalf("web declares 7291: %s", listenerTexts(t, files, components))
		}
	})
	t.Run("a template belongs to the playbook whose task names it", func(t *testing.T) {
		files := map[string]string{
			file:                                    "- hosts: web\n  tasks:\n    - ansible.builtin.template:\n        src: ../templates/web.conf.j2\n        dest: /etc/web.conf\n",
			"playbooks/apply/templates/web.conf.j2": "# listen 9999;\nserver {\n    listen 8087;\n}\n",
		}
		containsAll(t, []string{listenerTexts(t, files, web())}, "templates/web.conf.j2 listens", "no endpoint of web declares", "tcp/8087")
		files["playbooks/apply/templates/web.conf.j2"] = "server {\n    listen 7291;\n}\n"
		if got := listenerTexts(t, files, web()); got != "" {
			t.Fatalf("a declared template listener must pass: %s", got)
		}
	})
	t.Run("a template nobody names has no owner", func(t *testing.T) {
		files := map[string]string{file: "- hosts: web\n  tasks: []\n", "playbooks/apply/templates/stray.conf.j2": "listen 8088;\n"}
		containsAll(t, []string{listenerTexts(t, files, web())}, "no component's playbook includes the file")
	})
	t.Run("a variable the owner's other file gives a number resolves", func(t *testing.T) {
		files := map[string]string{
			file:                            "- hosts: web\n  vars:\n    web_port: \"8090\"\n  tasks:\n    - ansible.builtin.include_tasks: tasks/run.yml\n",
			"playbooks/apply/tasks/run.yml": "- ansible.builtin.copy:\n    dest: /etc/x\n    content: |\n      listen_address = 0.0.0.0:{{ web_port }}\n",
		}
		containsAll(t, []string{listenerTexts(t, files, web())}, "tcp/8090")
	})
	t.Run("a placeholder 0 does not hide the real port", func(t *testing.T) {
		files := map[string]string{file: "- hosts: web\n  vars:\n    web_port: 0\n  tasks:\n    - ansible.builtin.copy:\n        dest: /etc/x\n        content: |\n          listen_address = 0.0.0.0:{{ web_port }}\n"}
		containsAll(t, []string{listenerTexts(t, files, web())}, "cannot resolve", "web_port")
	})
	t.Run("the same listener twice is reported once", func(t *testing.T) {
		files := map[string]string{file: task("listen_address = 0.0.0.0:7777\nlisten_address = 0.0.0.0:7777\n")}
		if n := len(listenerProblems(t, files, web())); n != 1 {
			t.Fatalf("%d problems, want 1", n)
		}
	})
	t.Run("the allowlist key is the file and the port", func(t *testing.T) {
		files := map[string]string{file: task("listen_address = 0.0.0.0:7777\n")}
		problems := listenerProblems(t, files, web())
		if len(problems) != 1 || problems[0].Key != file+" tcp/7777" {
			t.Fatalf("%+v", problems)
		}
		files = map[string]string{file: task("input(type=\"imtcp\" port=\"{{ n_port }}\")\n")}
		problems = listenerProblems(t, files, web())
		if len(problems) != 1 || problems[0].Key != file+" variable:n_port" {
			t.Fatalf("%+v", problems)
		}
	})
}

func indent(text, prefix string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n") + "\n"
}

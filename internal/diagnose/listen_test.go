package diagnose

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/contract"
)

func dcgmContract() contract.Contract {
	return contract.Contract{
		ID:        "dcgm-exporter",
		GroupVars: []contract.GroupVar{{Name: "dcgm_exporter_port", Type: "integer", Default: 9400}},
		Endpoints: []contract.Endpoint{{Name: "metrics", Scheme: "http", Port: 9400}},
		Diagnostics: contract.Diagnostics{
			Runtime:     contract.DiagnosticsRuntime{Kind: "docker", Name: testContainer},
			Logs:        contract.DiagnosticsLogs{Source: "docker", Lookback: "30m"},
			Listen:      contract.DiagnosticsListen{Endpoint: "metrics", PortVar: "dcgm_exporter_port"},
			Accelerator: contract.DiagnosticsAccelerator{Kind: "nvidia"},
		},
	}
}

func TestResolveListenPort(t *testing.T) {
	for name, tc := range map[string]struct {
		hostVars map[string]any
		port     int
		source   string
	}{
		"no host value: the contract default":  {map[string]any{}, 9400, "contract_default"},
		"nil host value: the contract default": {map[string]any{"dcgm_exporter_port": nil}, 9400, "contract_default"},
		"int from the inventory":               {map[string]any{"dcgm_exporter_port": 9500}, 9500, "inventory"},
		"float64 (ansible-inventory JSON)":     {map[string]any{"dcgm_exporter_port": float64(9500)}, 9500, "inventory"},
		"decimal string":                       {map[string]any{"dcgm_exporter_port": "9500"}, 9500, "inventory"},
		"json.Number":                          {map[string]any{"dcgm_exporter_port": json.Number("9500")}, 9500, "inventory"},
		"lowest port":                          {map[string]any{"dcgm_exporter_port": 1}, 1, "inventory"},
		"highest port":                         {map[string]any{"dcgm_exporter_port": 65535}, 65535, "inventory"},
		"unrelated vars are ignored":           {map[string]any{"snmp_exporter_port": 1234}, 9400, "contract_default"},
		"port 0":                               {map[string]any{"dcgm_exporter_port": 0}, 0, "unresolved"},
		"negative":                             {map[string]any{"dcgm_exporter_port": -1}, 0, "unresolved"},
		"above 65535":                          {map[string]any{"dcgm_exporter_port": 65536}, 0, "unresolved"},
		"fractional float":                     {map[string]any{"dcgm_exporter_port": 9400.5}, 0, "unresolved"},
		"non-numeric string":                   {map[string]any{"dcgm_exporter_port": "metrics"}, 0, "unresolved"},
		"string with a shell metacharacter":    {map[string]any{"dcgm_exporter_port": "9400; reboot"}, 0, "unresolved"},
		"bool":                                 {map[string]any{"dcgm_exporter_port": true}, 0, "unresolved"},
		"list":                                 {map[string]any{"dcgm_exporter_port": []any{9400}}, 0, "unresolved"},
		"unrendered template":                  {map[string]any{"dcgm_exporter_port": "{{ vault_dcgm_port }}"}, 0, "unresolved"},
		"template statement":                   {map[string]any{"dcgm_exporter_port": "{% if x %}9400{% endif %}"}, 0, "unresolved"},
		"template comment":                     {map[string]any{"dcgm_exporter_port": "{# 9400 #}"}, 0, "unresolved"},
		"too large for int64":                  {map[string]any{"dcgm_exporter_port": "99999999999999999999"}, 0, "unresolved"},
	} {
		t.Run(name, func(t *testing.T) {
			got := ResolveListenPort(dcgmContract(), tc.hostVars)
			if got.Port != tc.port || got.PortSource != tc.source || got.Endpoint != "metrics" || got.PortVar != "dcgm_exporter_port" {
				t.Fatalf("listen = %+v", got)
			}
			// A resolved port has a basis and no note; an unresolved one has a
			// note (missing evidence) and no basis. The audit record reads any
			// non-empty *_note as a report that evidence is missing.
			if resolved := tc.source != "unresolved"; resolved != (got.PortBasis != "") || resolved == (got.PortNote != "") {
				t.Fatalf("basis/note do not match the resolution (resolved=%v): %+v", resolved, got)
			}
			if tc.source == "unresolved" && got.Port != 0 {
				t.Fatalf("an unresolved port carries a value: %+v", got)
			}
			if tc.source == "inventory" && !strings.Contains(got.PortBasis, "-e") {
				t.Fatalf("an inventory port does not say what it cannot see: %q", got.PortBasis)
			}
		})
	}
	// A template is named as such in the note (not just "not a port"), so an
	// operator knows the inventory holds something pilot does not evaluate.
	for _, template := range []string{"{{ vault_dcgm_port }}", "{% if x %}1{% endif %}", "{# 9400 #}"} {
		got := ResolveListenPort(dcgmContract(), map[string]any{"dcgm_exporter_port": template})
		if !strings.Contains(got.PortNote, "unrendered template") {
			t.Errorf("%q: note = %q", template, got.PortNote)
		}
	}
	if got := ResolveListenPort(dcgmContract(), map[string]any{"dcgm_exporter_port": "metrics"}); strings.Contains(got.PortNote, "template") {
		t.Errorf("a non-template value was called a template: %q", got.PortNote)
	}
	// A value that holds the placeholder ansible-core 2.22 prints for a vault
	// value is not a port pilot may use, whole or in part, and the note names
	// the masking without echoing the value.
	for _, masked := range []string{ansible.MaskPlaceholder, "94" + ansible.MaskPlaceholder, ansible.MaskPlaceholder + "00", "9" + ansible.MaskPlaceholder + "0"} {
		got := ResolveListenPort(dcgmContract(), map[string]any{"dcgm_exporter_port": masked})
		if got.Port != 0 || got.PortSource != "unresolved" || got.PortBasis != "" || !strings.Contains(got.PortNote, "masked") {
			t.Errorf("%q: %+v", masked, got)
		}
		if ansible.Masked(got.PortNote) || strings.Contains(got.PortNote, masked) {
			t.Errorf("%q: the note echoes the value: %q", masked, got.PortNote)
		}
		spec := ComponentSpec{Listen: &got}
		for _, s := range ComponentSteps(spec, nil) {
			if s.ID == "listen-socket" || strings.Contains(s.Command, "ss ") {
				t.Errorf("%q: a masked port produced a socket probe: %+v", masked, s)
			}
		}
	}
	// A contract whose default is not a usable port leaves an absent host value unresolved.
	c := dcgmContract()
	c.GroupVars = []contract.GroupVar{{Name: "dcgm_exporter_port", Type: "integer"}}
	if got := ResolveListenPort(c, nil); got.Port != 0 || got.PortSource != "unresolved" {
		t.Fatalf("no default: %+v", got)
	}
}

// The port reaches a command only as a validated integer; a hostile value
// never does.
func TestListenStepCarriesOnlyAnInteger(t *testing.T) {
	if got := ListenStep(9500).Command; got != `ss -Htln "sport = :9500"` {
		t.Fatalf("command = %q", got)
	}
	hostile := ResolveListenPort(dcgmContract(), map[string]any{"dcgm_exporter_port": "9400; touch /tmp/x"})
	spec := ComponentSpec{Listen: &hostile}
	for _, s := range ComponentSteps(spec, nil) {
		if strings.Contains(s.Command, "touch") || s.ID == "listen-socket" {
			t.Fatalf("a hostile port produced a step: %+v", s)
		}
	}
}

func ssResult(stdout string) AdHocResult { return AdHocResult{RCKnown: true, Stdout: stdout} }

func TestObserveHostSocket(t *testing.T) {
	// Real capture, port 22 (nothing here listens on 9400).
	got := observeHostSocket(22, ssResult(string(readTestdata(t, "dcgm/ss-listening-22.txt"))))
	if got.Status != StatusOK || strings.Join(got.Addresses, ",") != "0.0.0.0:22,[::]:22" {
		t.Fatalf("real capture = %+v", got)
	}
	// ss prints nothing and exits 0 when nothing listens (real behaviour).
	if got := observeHostSocket(9400, ssResult("")); got.Status != StatusNotListening || got.Reason == "" {
		t.Fatalf("empty = %+v", got)
	}
	for name, tc := range map[string]struct {
		r    AdHocResult
		want string
	}{
		"ss exits non-zero":           {AdHocResult{RCKnown: true, RC: 1, Stderr: "boom"}, StatusFailed},
		"ss missing":                  {AdHocResult{RCKnown: true, RC: 127}, StatusFailed},
		"unreachable":                 {AdHocResult{Unreachable: true}, StatusUnknown},
		"runner timeout":              {AdHocResult{RunErr: fmt.Errorf("ansible diagnose step timed out after 5s")}, StatusTimeout},
		"a line that is not a LISTEN": {ssResult("ESTAB 0 0 10.0.0.1:9400 10.0.0.2:5555\n"), StatusUnknown},
		"another port":                {ssResult("LISTEN 0 4096 0.0.0.0:9401 0.0.0.0:*\n"), StatusUnknown},
		"too few fields":              {ssResult("LISTEN 0 4096\n"), StatusUnknown},
		"hostile address":             {ssResult("LISTEN 0 4096 0.0.0.0:9400$(x) 0.0.0.0:*\n"), StatusUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			if got := observeHostSocket(9400, tc.r); got.Status != tc.want || got.Reason == "" || len(got.Addresses) != 0 {
				t.Fatalf("host socket = %+v, want %s", got, tc.want)
			}
		})
	}
	// Addresses are bounded.
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, fmt.Sprintf("LISTEN 0 4096 10.0.0.%d:9400 0.0.0.0:*", i))
	}
	if got := observeHostSocket(9400, ssResult(strings.Join(many, "\n"))); got.Status != StatusOK || len(got.Addresses) != maxListenAddresses {
		t.Fatalf("addresses = %d", len(got.Addresses))
	}
}

func inspectWith(t *testing.T, mutate func(map[string]any)) *ContainerObservation {
	t.Helper()
	obs := ParseDockerInspect(testContainer, inspectDoc(t, mutate))
	return &obs
}

func ports9400(hostIP, hostPort string) map[string]any {
	return map[string]any{"9400/tcp": []any{map[string]any{"HostIp": hostIP, "HostPort": hostPort}}}
}

func TestObserveListen_HostSocketAndDockerMappingAreSeparate(t *testing.T) {
	spec := ListenSpec{Endpoint: "metrics", PortVar: "dcgm_exporter_port", Port: 9400, PortSource: "contract_default", PortBasis: "n"}
	listening := ssResult("LISTEN 0 4096 0.0.0.0:9400 0.0.0.0:*\nLISTEN 0 4096 [::]:9400 [::]:*\n")
	silent := ssResult("")
	published := inspectWith(t, func(d map[string]any) {
		d["NetworkSettings"] = map[string]any{"Ports": ports9400("0.0.0.0", "9400")}
	})
	unpublished := inspectWith(t, func(d map[string]any) {
		d["NetworkSettings"] = map[string]any{"Ports": map[string]any{}}
		d["HostConfig"].(map[string]any)["PortBindings"] = map[string]any{}
	})
	other := inspectWith(t, func(d map[string]any) {
		d["NetworkSettings"] = map[string]any{"Ports": map[string]any{"9400/tcp": []any{map[string]any{"HostIp": "0.0.0.0", "HostPort": "9411"}}}}
	})
	exitedConfigured := inspectWith(t, func(d map[string]any) {
		st := stateOf(d)
		st["Status"], st["Running"] = "exited", false
		d["NetworkSettings"] = map[string]any{"Ports": map[string]any{}}
		d["HostConfig"].(map[string]any)["PortBindings"] = ports9400("0.0.0.0", "9400")
	})
	absent := func() *ContainerObservation {
		obs := ParseDockerInspect(testContainer, absentInspectResult(t, testContainer).Result)
		return &obs
	}()
	daemonDown := func() *ContainerObservation {
		obs := ParseDockerInspect(testContainer, AdHocResult{RCKnown: true, RC: 1, Stdout: "[]", Stderr: string(readTestdata(t, "dcgm/docker-daemon-unreachable.stderr"))})
		return &obs
	}()

	cases := []struct {
		name       string
		socket     AdHocResult
		container  *ContainerObservation
		overall    string
		hostSocket string
		mapping    string
		degrades   bool
	}{
		{"healthy: socket and mapping", listening, published, StatusOK, StatusOK, StatusOK, false},
		{"socket but docker publishes nothing", listening, unpublished, StatusOK, StatusOK, StatusAbsent, false},
		{"no socket, docker publishes the port (D4: shown, not degraded)", silent, published, StatusNotListening, StatusNotListening, StatusOK, false},
		{"no socket, docker publishes nothing", silent, unpublished, StatusNotListening, StatusNotListening, StatusAbsent, true},
		{"no socket, docker publishes another host port", silent, other, StatusNotListening, StatusNotListening, StatusAbsent, true},
		{"no socket, configured (not live) binding of a stopped container", silent, exitedConfigured, StatusNotListening, StatusNotListening, StatusOK, false},
		{"no socket, container absent", silent, absent, StatusNotListening, StatusNotListening, StatusNotApplicable, true},
		{"no socket, daemon unreachable: mapping unknown", silent, daemonDown, StatusNotListening, StatusNotListening, StatusUnknown, false},
		{"runtime is not a container", silent, nil, StatusNotListening, StatusNotListening, StatusNotApplicable, true},
		{"ss unreachable", AdHocResult{Unreachable: true}, published, StatusUnknown, StatusUnknown, StatusOK, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ObserveListen(spec, tc.socket, tc.container)
			if got.Status != tc.overall || got.HostSocket.Status != tc.hostSocket || got.DockerMapping.Status != tc.mapping || got.degrades() != tc.degrades {
				t.Fatalf("listen = %s / socket %s / mapping %s / degrades %v: %+v", got.Status, got.HostSocket.Status, got.DockerMapping.Status, got.degrades(), got)
			}
			if got.Port != 9400 || got.PortSource != "contract_default" || got.PortBasis != "n" {
				t.Fatalf("port fields lost: %+v", got)
			}
		})
	}

	// The source of the mapping says whether it is live or only configured.
	if got := ObserveListen(spec, silent, published); got.DockerMapping.Source != "live" || len(got.DockerMapping.Bindings) != 1 {
		t.Fatalf("live mapping = %+v", got.DockerMapping)
	}
	if got := ObserveListen(spec, silent, exitedConfigured); got.DockerMapping.Source != "configured" {
		t.Fatalf("configured mapping = %+v", got.DockerMapping)
	}

	// An unresolved port is unknown across the board and runs no probe.
	unresolved := ListenSpec{Endpoint: "metrics", PortVar: "dcgm_exporter_port", PortSource: "unresolved", PortNote: "template"}
	got := ObserveListen(unresolved, AdHocResult{}, published)
	if got.Status != StatusUnknown || got.HostSocket.Status != StatusNotApplicable || got.DockerMapping.Status != StatusNotApplicable || got.Reason != "template" || got.degrades() {
		t.Fatalf("unresolved = %+v", got)
	}
}

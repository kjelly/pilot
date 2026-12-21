package diagnose

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/contract"
)

// ListenSpec is the host port a component is expected to listen on, resolved
// from the component's contract and the target host's own inventory values.
// Port is zero when it could not be resolved; PortNote then says why. The
// port is never taken from the caller of the diagnosis.
//
// PortBasis and PortNote are exclusive. PortBasis is standing information about
// a port that WAS resolved (where it was read from and what that cannot show);
// it is not a report of missing evidence. PortNote is the cause of a port that
// could not be resolved, which is missing evidence: the audit record's
// completeness reads every field whose name ends in "_note" as such a report,
// so the two must not share a name.
type ListenSpec struct {
	Endpoint string
	PortVar  string
	Port     int
	// PortSource is "inventory" (the host's resolved value of PortVar),
	// "contract_default" (the host has none, so the contract's default) or
	// "unresolved".
	PortSource string
	PortBasis  string
	PortNote   string
}

// portLimitBasis is what a port read from the inventory cannot show: a value
// given at deploy time (`-e`) or from an encrypted vault never reaches the
// resolved inventory.
const portLimitBasis = "read from the resolved inventory; a value given at deploy time with -e or kept in a vault is not visible to pilot"

// ResolveListenPort resolves the host port of a contract's diagnostics.listen
// block for one host. hostVars is the host's resolved inventory variables.
// The value is normalized with contract.NormalizeInteger (the rule the
// preflight uses for an integer input) and must be a TCP port; an unrendered
// Jinja template, a value that holds the placeholder ansible-core 2.22 prints
// for a vault value (the real value is not what pilot read), a non-integer or
// an out-of-range value leaves the port unresolved rather than being guessed or
// passed on. The note names the cause and never echoes the value: a partly
// masked one holds real fragments of the secret.
func ResolveListenPort(c contract.Contract, hostVars map[string]any) ListenSpec {
	l := c.Diagnostics.Listen
	spec := ListenSpec{Endpoint: l.Endpoint, PortVar: l.PortVar, PortSource: "unresolved"}
	if value, ok := hostVars[l.PortVar]; ok && value != nil {
		if text, isText := value.(string); isText {
			switch {
			case ansible.Masked(text):
				spec.PortNote = "the inventory value of " + l.PortVar + " is masked (ansible-core 2.22 prints a placeholder for a vault value), so it is not the real port; pilot does not use it"
				return spec
			case containsJinja(text):
				spec.PortNote = "the inventory value of " + l.PortVar + " is an unrendered template; pilot does not evaluate it"
				return spec
			}
		}
		n, ok := contract.NormalizeInteger(value)
		if !ok || n < 1 || n > 65535 {
			spec.PortNote = "the inventory value of " + l.PortVar + " is not a TCP port (an integer from 1 to 65535)"
			return spec
		}
		spec.Port, spec.PortSource, spec.PortBasis = int(n), "inventory", portLimitBasis
		return spec
	}
	for _, groupVar := range c.GroupVars {
		if groupVar.Name != l.PortVar {
			continue
		}
		n, ok := contract.NormalizeInteger(groupVar.Default)
		if !ok || n < 1 || n > 65535 {
			break
		}
		spec.Port, spec.PortSource = int(n), "contract_default"
		spec.PortBasis = "the host has no value for " + l.PortVar + ", so the contract default applies; " + portLimitBasis
		return spec
	}
	spec.PortNote = "no value for " + l.PortVar + " in the inventory and no usable contract default"
	return spec
}

// ListenStep is the host-socket probe: `ss -Htln "sport = :<port>"`. The port
// is a validated integer formatted here; nothing else is interpolated.
func ListenStep(port int) Step {
	return Step{ID: "listen-socket", Description: "host TCP listening sockets on the component port", Module: "command",
		Command: fmt.Sprintf(`ss -Htln "sport = :%d"`, port)}
}

// HostSocket is what the host's own socket table says about the port.
type HostSocket struct {
	Section
	Addresses []string `json:"addresses,omitempty"`
}

// DockerMapping is what Docker says it publishes for the port. It is a
// different fact from HostSocket: with docker-proxy there is a host socket for
// each published port, with the userland proxy disabled Docker publishes by
// NAT rules and there is none, and a mapping Docker lists is not a socket that
// accepts connections.
type DockerMapping struct {
	Section
	Source   string        `json:"source,omitempty"`
	Bindings []PortBinding `json:"bindings,omitempty"`
}

// ListenSection reports the port, where pilot read it from, and the host
// socket and the docker mapping side by side. PortBasis is said of a resolved
// port, PortNote of one that could not be resolved (see ListenSpec).
type ListenSection struct {
	Section
	Endpoint      string        `json:"endpoint"`
	PortVar       string        `json:"port_var"`
	Port          int           `json:"port,omitempty"`
	PortSource    string        `json:"port_source"`
	PortBasis     string        `json:"port_basis,omitempty"`
	PortNote      string        `json:"port_note,omitempty"`
	HostSocket    HostSocket    `json:"host_socket"`
	DockerMapping DockerMapping `json:"docker_mapping"`
}

var ssLocalAddress = regexp.MustCompile(`^[0-9A-Za-z.:*%\[\]_-]{1,64}$`)

const maxListenAddresses = 16

// ObserveListen builds the listen section. socket is the listen-socket step's
// result (ignored when the port is unresolved); container is the observation
// of the component's docker runtime, or nil for a runtime that is not a
// container.
func ObserveListen(spec ListenSpec, socket AdHocResult, container *ContainerObservation) ListenSection {
	out := ListenSection{
		Section:  Section{StepIDs: stepIDs("listen-socket")},
		Endpoint: spec.Endpoint, PortVar: spec.PortVar, Port: spec.Port, PortSource: spec.PortSource, PortBasis: spec.PortBasis, PortNote: spec.PortNote,
	}
	if container != nil {
		out.StepIDs = append(out.StepIDs, "runtime-state")
	}
	if spec.Port == 0 {
		out.Status, out.Reason = StatusUnknown, spec.PortNote
		out.HostSocket = HostSocket{Section: Section{Status: StatusNotApplicable, Reason: "the port is unresolved"}}
		out.DockerMapping = DockerMapping{Section: Section{Status: StatusNotApplicable, Reason: "the port is unresolved"}}
		return out
	}
	out.HostSocket = observeHostSocket(spec.Port, socket)
	out.DockerMapping = observeDockerMapping(spec.Port, container)

	switch out.HostSocket.Status {
	case StatusOK:
		out.Status = StatusOK
	case StatusNotListening:
		out.Status = StatusNotListening
		switch out.DockerMapping.Status {
		case StatusOK:
			out.Reason = fmt.Sprintf("no host socket on port %d, but docker publishes it (NAT without a userland proxy publishes no socket)", spec.Port)
		default:
			out.Reason = fmt.Sprintf("no host socket listens on port %d", spec.Port)
		}
	default:
		out.Status, out.Reason = out.HostSocket.Status, out.HostSocket.Reason
	}
	return out
}

func observeHostSocket(port int, r AdHocResult) HostSocket {
	out := HostSocket{Section: Section{StepIDs: stepIDs("listen-socket")}}
	if status, reason, unavailable := stepUnavailable("ss", r); unavailable {
		out.Status, out.Reason = status, reason
		return out
	}
	if r.RC != 0 {
		out.Status = StatusFailed
		out.Reason = fmt.Sprintf("ss exited %d", r.RC)
		return out
	}
	want := ":" + strconv.Itoa(port)
	for _, line := range strings.Split(r.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// Captured: "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*": state, Recv-Q,
		// Send-Q, local address:port, peer address:port.
		if len(fields) < 5 || fields[0] != "LISTEN" || !ssLocalAddress.MatchString(fields[3]) || !strings.HasSuffix(fields[3], want) {
			out.Status, out.Reason = StatusUnknown, "ss printed a line that is not a listening socket on port "+strconv.Itoa(port)
			out.Addresses = nil
			return out
		}
		if len(out.Addresses) < maxListenAddresses {
			out.Addresses = append(out.Addresses, fields[3])
		}
	}
	if len(out.Addresses) == 0 {
		// Captured: ss prints nothing and exits 0 when nothing listens.
		out.Status, out.Reason = StatusNotListening, fmt.Sprintf("no TCP socket is listening on port %d", port)
		return out
	}
	out.Status = StatusOK
	return out
}

func observeDockerMapping(port int, container *ContainerObservation) DockerMapping {
	out := DockerMapping{Section: Section{StepIDs: stepIDs("runtime-state")}}
	switch {
	case container == nil:
		out.Status, out.Reason = StatusNotApplicable, "the runtime is not a docker container"
		return out
	case container.Section.Status == StatusAbsent:
		out.Status, out.Reason = StatusNotApplicable, "the container does not exist, so docker publishes nothing"
		return out
	case !container.Present:
		out.Status, out.Reason = container.Section.Status, "the container could not be inspected: "+container.Section.Reason
		return out
	}
	out.Source, out.Bindings = container.BindingsSource, container.Bindings
	for _, b := range container.Bindings {
		if b.HostPort == port && strings.HasSuffix(b.ContainerPort, "/tcp") {
			out.Status = StatusOK
			return out
		}
	}
	out.Status = StatusAbsent
	if len(container.Bindings) == 0 {
		out.Reason = fmt.Sprintf("docker publishes no port for the container (%s)", container.BindingsSource)
	} else {
		out.Reason = fmt.Sprintf("docker publishes no TCP binding for host port %d", port)
	}
	return out
}

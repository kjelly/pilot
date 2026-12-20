package diagnose

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// DockerInspectStep is the one read-only command that tells whether a docker
// runtime exists and what state it is in: `docker inspect --type container
// <name>`. Its stdout is the whole inspect document, parsed in Go
// (ParseDockerInspect) instead of cut with a Go-template `-f` format.
//
// The command carries no Jinja delimiter on purpose. An ad-hoc `-a` string is
// templated by Ansible before it runs, so the previous
// `docker inspect -f '{{.State.Status}}'` never reached Docker: the task failed
// at "Finalization of task args" with no command result at all, and the
// `2>/dev/null || echo absent` around it would have turned a daemon that could
// not be reached into "absent". name must already satisfy the contract linter's
// docker runtime name rule (the first line of defence); it is also quoted with
// shlexQuote, as the commands this replaced did, so that a name that got past
// the linter still reaches the `command` module as one opaque argv element.
// The quoting adds no Jinja delimiter (TestNoDiagnoseStepCommandHoldsAJinjaDelimiter).
//
// The raw document includes Config.Env, so it is never put into evidence:
// EvidenceView replaces it with the projection (EvidenceDockerInspect).
func DockerInspectStep(name string) Step {
	return Step{ID: "runtime-state", Description: "docker container present/running state", Module: "command",
		Command:  "docker inspect --type container " + shlexQuote(name),
		Evidence: EvidenceDockerInspect, Subject: name}
}

// RestartPolicy is a container's configured restart policy.
type RestartPolicy struct {
	Name              string `json:"name"`
	MaximumRetryCount int    `json:"maximum_retry_count"`
}

// PortBinding is one published container port as Docker reports it.
type PortBinding struct {
	ContainerPort string `json:"container_port"`
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port"`
}

// ContainerSection is the projection of `docker inspect` that pilot reports:
// existence and run state, the last recorded exit, restart behaviour. It is
// derived field by field from the inspect document; nothing else of the
// document (Config.Env, mounts, labels, health output) is carried over.
type ContainerSection struct {
	Section
	Name string `json:"name"`
	// State is Docker's State.Status verbatim (running, exited, created,
	// restarting, paused, dead, removing).
	State      string `json:"state,omitempty"`
	Running    bool   `json:"running"`
	Restarting bool   `json:"restarting"`
	Paused     bool   `json:"paused"`
	OOMKilled  bool   `json:"oom_killed"`
	// ExitRecorded is false when Docker reports no exit at all (State.FinishedAt
	// is the zero time: the container was never stopped), in which case
	// ExitCode is absent: State.ExitCode of such a container is not an exit
	// code anything produced.
	ExitRecorded  bool           `json:"exit_recorded"`
	ExitCode      *int           `json:"exit_code,omitempty"`
	StartedAt     string         `json:"started_at,omitempty"`
	FinishedAt    string         `json:"finished_at,omitempty"`
	RestartCount  *int           `json:"restart_count,omitempty"`
	RestartPolicy *RestartPolicy `json:"restart_policy,omitempty"`
	// DockerError is State.Error (why Docker could not start the container),
	// redacted and bounded.
	DockerError string `json:"docker_error,omitempty"`
	// Health is State.Health.Status when the image or run configured a
	// health check; the check's output is never carried.
	Health string `json:"health,omitempty"`
}

// ContainerObservation is ParseDockerInspect's result: the section plus the
// published ports the listen diagnosis compares with the host's sockets.
type ContainerObservation struct {
	Section ContainerSection
	// Bindings are the published ports: the live ones (NetworkSettings.Ports)
	// of a running container, the configured ones (HostConfig.PortBindings)
	// of any other.
	Bindings       []PortBinding
	BindingsSource string // "live" | "configured"
	// Present is true when Docker reported the container (whatever its state).
	Present bool
}

type dockerInspectDoc struct {
	Name         string `json:"Name"`
	RestartCount *int   `json:"RestartCount"`
	State        *struct {
		Status     *string `json:"Status"`
		Running    *bool   `json:"Running"`
		Paused     *bool   `json:"Paused"`
		Restarting *bool   `json:"Restarting"`
		OOMKilled  *bool   `json:"OOMKilled"`
		ExitCode   *int    `json:"ExitCode"`
		Error      *string `json:"Error"`
		StartedAt  *string `json:"StartedAt"`
		FinishedAt *string `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig *struct {
		RestartPolicy *struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
		PortBindings map[string][]dockerHostBinding `json:"PortBindings"`
	} `json:"HostConfig"`
	NetworkSettings *struct {
		Ports map[string][]dockerHostBinding `json:"Ports"`
	} `json:"NetworkSettings"`
}

type dockerHostBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

var (
	// dockerNoSuchContainer is the daemon's answer for a name it does not know
	// (captured: "Error response from daemon: No such container: <name>", rc 1,
	// stdout "[]"). Older clients printed "Error: No such container: <name>".
	dockerNoSuchContainer = regexp.MustCompile(`(?i)\bno such container\b`)
	// dockerPermissionDenied is the client's answer when the connection user
	// may not use the daemon socket. Docker 29 says "docker API", earlier
	// releases "Docker daemon socket".
	dockerPermissionDenied = regexp.MustCompile(`(?i)permission denied while trying to connect to the docker (api|daemon socket)`)
	// dockerDaemonUnreachable matches "Cannot connect to the Docker daemon at
	// <host>. Is the docker daemon running?" and Docker 29's "failed to connect
	// to the docker API at <host>; check if the path is correct and if the
	// daemon is running".
	dockerDaemonUnreachable = regexp.MustCompile(`(?i)(cannot connect to the docker daemon|failed to connect to the docker api)`)
	healthStatuses          = map[string]bool{"starting": true, "healthy": true, "unhealthy": true}
)

const (
	maxPortBindings    = 32
	maxDockerErrorText = 300
)

// ParseDockerInspect classifies one `docker inspect --type container <name>`
// result. It fails closed: a container is reported absent only when the
// daemon answered "No such container" (rc 1, stdout "[]"); a daemon that could
// not be reached, a permission failure or any output it does not recognise is
// a status that says pilot does not know, never "absent".
func ParseDockerInspect(name string, r AdHocResult) ContainerObservation {
	section := ContainerSection{Name: name, Section: Section{StepIDs: stepIDs("runtime-state")}}
	obs := ContainerObservation{Section: section}
	fail := func(status, reason string) ContainerObservation {
		obs.Section.Status, obs.Section.Reason = status, clipReason(reason)
		return obs
	}

	if status, reason, unavailable := stepUnavailable("docker inspect", r); unavailable {
		if status == StatusToolMissing {
			reason = "docker inspect: the docker CLI was not found on the host"
		}
		return fail(status, reason)
	}
	stdout, stderr := strings.TrimSpace(r.Stdout), strings.TrimSpace(r.Stderr)
	if r.RC != 0 {
		switch {
		case r.RC == 1 && stdout == "[]" && dockerNoSuchContainer.MatchString(stderr):
			return fail(StatusAbsent, "docker reports no such container "+name)
		case dockerPermissionDenied.MatchString(stderr):
			return fail(StatusPermissionDenied, "the connection user may not use the docker daemon socket; run with a user in the docker group or with become")
		case dockerDaemonUnreachable.MatchString(stderr):
			return fail(StatusUnknown, "the docker daemon is not reachable")
		case r.RC == 127:
			return fail(StatusToolMissing, "docker inspect: the docker CLI was not found on the host")
		}
		return fail(StatusUnknown, fmt.Sprintf("docker inspect exited %d without a recognised answer: %s", r.RC, ansible.RedactSecrets(stderr)))
	}

	var docs []dockerInspectDoc
	if err := json.Unmarshal([]byte(stdout), &docs); err != nil {
		return fail(StatusUnknown, "docker inspect output is not a JSON document")
	}
	if len(docs) != 1 {
		return fail(StatusUnknown, fmt.Sprintf("docker inspect returned %d containers, want exactly 1", len(docs)))
	}
	doc := docs[0]
	if got := strings.TrimPrefix(doc.Name, "/"); got != name {
		return fail(StatusUnknown, "docker inspect answered for a different container than "+name)
	}
	st := doc.State
	if st == nil || st.Status == nil || st.Running == nil || st.Restarting == nil || st.FinishedAt == nil {
		return fail(StatusUnknown, "docker inspect output lacks State.Status, Running, Restarting or FinishedAt")
	}
	finished, err := time.Parse(time.RFC3339Nano, *st.FinishedAt)
	if err != nil {
		return fail(StatusUnknown, "State.FinishedAt is not a timestamp")
	}

	obs.Present = true
	sec := &obs.Section
	sec.State = *st.Status
	sec.Running, sec.Restarting = *st.Running, *st.Restarting
	sec.Paused = st.Paused != nil && *st.Paused
	sec.OOMKilled = st.OOMKilled != nil && *st.OOMKilled
	sec.RestartCount = doc.RestartCount
	if !finished.IsZero() {
		sec.ExitRecorded = true
		sec.ExitCode = st.ExitCode
		sec.FinishedAt = finished.UTC().Format(time.RFC3339Nano)
	}
	if st.StartedAt != nil {
		if started, err := time.Parse(time.RFC3339Nano, *st.StartedAt); err == nil && !started.IsZero() {
			sec.StartedAt = started.UTC().Format(time.RFC3339Nano)
		}
	}
	if st.Error != nil && *st.Error != "" {
		text := ansible.RedactSecrets(strings.Join(strings.Fields(*st.Error), " "))
		if len(text) > maxDockerErrorText {
			text = text[:maxDockerErrorText] + "..."
		}
		sec.DockerError = text
	}
	if st.Health != nil && st.Health.Status != "" {
		sec.Health = "unrecognized"
		if healthStatuses[st.Health.Status] {
			sec.Health = st.Health.Status
		}
	}
	if doc.HostConfig != nil && doc.HostConfig.RestartPolicy != nil {
		policy := doc.HostConfig.RestartPolicy
		sec.RestartPolicy = &RestartPolicy{Name: clipReason(policy.Name), MaximumRetryCount: policy.MaximumRetryCount}
	}

	switch {
	case *st.Restarting || *st.Status == "restarting":
		sec.Status, sec.Reason = StatusRestarting, "docker is restarting the container (restart loop)"
	case *st.Status == "running" && *st.Running:
		sec.Status = StatusOK
	case *st.Status == "running":
		sec.Status, sec.Reason = StatusUnknown, "docker reports State.Status running but State.Running false"
	case *st.Status == "exited" || *st.Status == "dead":
		sec.Status = StatusExited
		sec.Reason = "the container is " + *st.Status
	case *st.Status == "created" || *st.Status == "paused" || *st.Status == "removing":
		sec.Status, sec.Reason = StatusNotRunning, "the container state is "+*st.Status
	default:
		sec.Status, sec.Reason = StatusUnknown, fmt.Sprintf("unrecognized docker state %q", clipReason(*st.Status))
	}

	if sec.Running && doc.NetworkSettings != nil {
		obs.Bindings, obs.BindingsSource = projectBindings(doc.NetworkSettings.Ports), "live"
	} else if doc.HostConfig != nil {
		obs.Bindings, obs.BindingsSource = projectBindings(doc.HostConfig.PortBindings), "configured"
	}
	return obs
}

// projectBindings flattens Docker's port map, sorted for a stable report.
// An exposed-but-unpublished port ("9400/tcp": null) has no host side and is
// dropped.
func projectBindings(ports map[string][]dockerHostBinding) []PortBinding {
	var out []PortBinding
	for containerPort, bindings := range ports {
		for _, b := range bindings {
			hostPort, err := strconv.Atoi(b.HostPort)
			if err != nil || hostPort <= 0 || hostPort > 65535 {
				continue
			}
			out = append(out, PortBinding{ContainerPort: clipReason(containerPort), HostIP: clipReason(b.HostIP), HostPort: hostPort})
		}
	}
	sort.Slice(out, func(i, j int) bool { return lessBinding(out[i], out[j]) })
	if len(out) > maxPortBindings {
		out = out[:maxPortBindings]
	}
	return out
}

func lessBinding(a, b PortBinding) bool {
	if a.ContainerPort != b.ContainerPort {
		return a.ContainerPort < b.ContainerPort
	}
	if a.HostPort != b.HostPort {
		return a.HostPort < b.HostPort
	}
	return a.HostIP < b.HostIP
}

// RuntimeState is what the single runtime-state step says about a runtime.
type RuntimeState string

// The three answers a runtime-state step can give.
const (
	RuntimeRunning RuntimeState = "running"
	RuntimeDown    RuntimeState = "down"
	RuntimeUnknown RuntimeState = "unknown"
)

// RuntimeObservation is the shared reading of a runtime-state step result,
// for every caller that needs "is it running" rather than the full
// container projection (the monitoring pipeline, the repair dependency
// preflight).
type RuntimeObservation struct {
	State RuntimeState
	// Detail is the state word: Docker's State.Status or "absent" for a
	// container, `systemctl is-active`'s output for a unit.
	Detail string
	Reason string
}

// ObserveRuntime reads the result of RuntimeStateStep(kind, name). Neither an
// absent result code, a failed module nor a daemon that could not be reached
// is "running" or "down": only an answer from the runtime is.
func ObserveRuntime(kind, name string, r AdHocResult) RuntimeObservation {
	switch kind {
	case "docker":
		obs := ParseDockerInspect(name, r)
		sec := obs.Section
		detail := sec.State
		switch sec.Status {
		case StatusOK:
			return RuntimeObservation{State: RuntimeRunning, Detail: detail}
		case StatusAbsent:
			return RuntimeObservation{State: RuntimeDown, Detail: "absent", Reason: sec.Reason}
		case StatusExited, StatusRestarting, StatusNotRunning:
			return RuntimeObservation{State: RuntimeDown, Detail: detail, Reason: sec.Reason}
		}
		return RuntimeObservation{State: RuntimeUnknown, Detail: detail, Reason: sec.Reason}
	case "systemd":
		if !r.HasCommandResult() || r.RunErr != nil || r.Unreachable {
			return RuntimeObservation{State: RuntimeUnknown, Reason: clipReason(r.UnavailableReason())}
		}
		// `systemctl is-active` exits 0 and prints "active" (or "reloading")
		// for a running unit; any other word, whatever the exit code, is not.
		detail := strings.TrimSpace(r.Stdout)
		if r.CommandSucceeded() && (detail == "active" || detail == "reloading" || detail == "running") {
			return RuntimeObservation{State: RuntimeRunning, Detail: detail}
		}
		return RuntimeObservation{State: RuntimeDown, Detail: detail}
	}
	return RuntimeObservation{State: RuntimeUnknown, Reason: "no runtime kind to observe"}
}

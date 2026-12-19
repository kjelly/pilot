package diagnose

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// NvidiaModuleVersionPath is where the loaded NVIDIA kernel module publishes
// its version; the file only exists while the module is loaded.
const NvidiaModuleVersionPath = "/sys/module/nvidia/version"

// NvidiaSMIArgs is the GPU probe: the same `nvidia-smi -L` the dcgm-exporter
// apply playbook uses to decide whether a host has a usable GPU, so a
// diagnosis and an apply cannot disagree about what "usable" means
// (TestDCGMExporterDiagnosticsAgreeWithTheApplyPlaybook).
var NvidiaSMIArgs = []string{"nvidia-smi", "-L"}

const (
	// DefaultComponentStepTimeout is the per-step budget assumed when a caller
	// gives none.
	DefaultComponentStepTimeout = 20 * time.Second
	smiKillGrace                = 2 * time.Second
	smiSlack                    = 3 * time.Second
	smiMinInner                 = 2 * time.Second
	smiMaxInner                 = 10 * time.Second
)

// nvidiaSMIInnerSeconds is the limit `timeout` puts on nvidia-smi. A wedged
// driver makes nvidia-smi hang, so it never runs without one; the limit plus
// the kill grace and slack for launching it stay below the step's own budget,
// which makes `timeout` (exit 124, or 137 after the kill) the one to report
// the hang instead of the whole step being cut off with nothing to classify.
func nvidiaSMIInnerSeconds(step time.Duration) int {
	if step <= 0 {
		step = DefaultComponentStepTimeout
	}
	inner := step - smiKillGrace - smiSlack
	if inner < smiMinInner {
		inner = smiMinInner
	}
	if inner > smiMaxInner {
		inner = smiMaxInner
	}
	return int(inner / time.Second)
}

// AcceleratorSteps returns the fixed read-only probes of an accelerator kind:
// the kernel module's version file and `nvidia-smi -L` under `timeout`.
func AcceleratorSteps(kind string, stepTimeout time.Duration) []Step {
	if kind != "nvidia" {
		return nil
	}
	return []Step{
		{ID: "accelerator-driver", Description: "NVIDIA kernel module loaded and its version", Module: "command",
			Command: "cat " + NvidiaModuleVersionPath},
		{ID: "accelerator-smi", Description: "nvidia-smi can list the GPUs", Module: "command",
			Command: fmt.Sprintf("timeout -k %d %d %s", int(smiKillGrace/time.Second), nvidiaSMIInnerSeconds(stepTimeout), strings.Join(NvidiaSMIArgs, " "))},
	}
}

// AcceleratorDriver is whether the kernel module is loaded, and its version.
type AcceleratorDriver struct {
	Section
	Version string `json:"version,omitempty"`
}

// AcceleratorSMI is what nvidia-smi -L answered.
type AcceleratorSMI struct {
	Section
	GPUCount     int `json:"gpu_count"`
	MIGInstances int `json:"mig_instances"`
}

// AcceleratorSection reports the driver and the GPU tool separately and an
// overall status derived from both.
type AcceleratorSection struct {
	Section
	Kind   string            `json:"kind"`
	Driver AcceleratorDriver `json:"driver"`
	SMI    AcceleratorSMI    `json:"nvidia_smi"`
}

var (
	moduleVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]{0,63}$`)
	smiGPULine    = regexp.MustCompile(`(?m)^GPU [0-9]+:`)
	smiMIGLine    = regexp.MustCompile(`(?m)^\s+MIG `)
	// timeoutNotFoundLine is `timeout`'s own message for a command it could
	// not find, on a line of its own that starts with the program's name. GNU
	// coreutils ("timeout: failed to run command 'x': No such file or
	// directory"), uutils ("timeout: failed to execute process: No such file or
	// directory (os error 2)") and busybox ("timeout: can't execute 'x': No such
	// file or directory") all say it this way (testdata/dcgm/timeout-command-not-found.*).
	timeoutNotFoundLine = regexp.MustCompile(`(?m)^timeout: .*No such file or directory`)
)

// ObserveAccelerator classifies the two accelerator probes. Failure modes are
// kept apart so the report says which one it is: the tool is missing, it
// failed, it hung, the driver is not loaded or cannot be talked to, or the
// host has no GPU.
func ObserveAccelerator(kind string, driver, smi AdHocResult) AcceleratorSection {
	out := AcceleratorSection{Kind: kind}
	out.Driver = observeNvidiaModule(driver)
	out.SMI = observeNvidiaSMI(smi)
	out.StepIDs = stepIDs("accelerator-driver", "accelerator-smi")

	switch {
	case out.SMI.Status == StatusOK:
		out.Status = StatusOK
		if out.Driver.Status == StatusNotLoaded {
			out.Reason = "nvidia-smi lists the GPUs although " + NvidiaModuleVersionPath + " is absent"
		}
	case out.Driver.Status == StatusNotLoaded:
		out.Status, out.Reason = StatusNotLoaded, "the nvidia kernel module is not loaded ("+NvidiaModuleVersionPath+" is absent)"
	default:
		out.Status, out.Reason = out.SMI.Status, out.SMI.Reason
		if out.Status == StatusUnknown && out.Driver.unobserved() {
			out.Reason = clipReason(out.SMI.Reason + "; " + out.Driver.Reason)
		}
	}
	return out
}

func observeNvidiaModule(r AdHocResult) AcceleratorDriver {
	out := AcceleratorDriver{Section: Section{StepIDs: stepIDs("accelerator-driver")}}
	if status, reason, unavailable := stepUnavailable("reading "+NvidiaModuleVersionPath, r); unavailable {
		out.Status, out.Reason = status, reason
		return out
	}
	switch {
	case r.RC == 0:
		version := strings.TrimSpace(r.Stdout)
		if !moduleVersion.MatchString(version) {
			out.Status, out.Reason = StatusUnknown, "the module version file has an unexpected format"
			return out
		}
		out.Status, out.Version = StatusOK, version
	case r.RC == 1 && strings.Contains(r.Stderr, "No such file or directory"):
		// Captured: cat's answer for a module that is not loaded.
		out.Status, out.Reason = StatusNotLoaded, "the nvidia kernel module is not loaded"
	default:
		out.Status, out.Reason = StatusFailed, fmt.Sprintf("reading %s exited %d", NvidiaModuleVersionPath, r.RC)
	}
	return out
}

// observeNvidiaSMI reads `timeout -k <grace> <n> nvidia-smi -L`. The exit
// codes are `timeout`'s own (124 timed out, 137 had to be killed, 125 and 126
// could not run it, 127 not found) plus nvidia-smi's documented return codes
// (6 a query for an object found nothing, 9 the driver is not loaded, 4
// permission); its messages are matched first because they are what an
// operator reads. The messages and return codes are NVIDIA's documentation,
// not captures from a target (no vm-target has a GPU).
//
// The program the `command` module starts is `timeout`, not nvidia-smi, so two
// different things look like "not found":
//
//   - Ansible could not start `timeout` itself (ENOENT from the launcher). That
//     says nothing about nvidia-smi, which was never run: the section is
//     `unknown` and the reason names `timeout`.
//   - `timeout` ran and could not find nvidia-smi: it exits 127 and says so on
//     stderr (timeoutNotFoundLine). That is `tool_missing`. An exit code of 127
//     without that message is not told apart from nvidia-smi (or the dynamic
//     loader, for a library it needs) exiting 127 itself, so it is `failed` with
//     that reason and no claim that the tool is absent.
func observeNvidiaSMI(r AdHocResult) AcceleratorSMI {
	out := AcceleratorSMI{Section: Section{StepIDs: stepIDs("accelerator-smi")}}
	if r.CommandStartFailed && r.LauncherRCKnown && r.LauncherRC == 2 {
		out.Status = StatusUnknown
		out.Reason = "`timeout`, which limits how long nvidia-smi may run, was not found on the host, so nvidia-smi was not run and nothing is known about it"
		return out
	}
	if status, reason, unavailable := stepUnavailable("timeout (which runs nvidia-smi -L)", r); unavailable {
		out.Status, out.Reason = status, reason
		return out
	}
	text := strings.ToLower(r.Stdout + "\n" + r.Stderr)
	switch {
	case r.RC == 124 || r.RC == 137:
		out.Status, out.Reason = StatusTimeout, "nvidia-smi did not answer before its time limit (a hung driver)"
	case r.RC == 127 && timeoutNotFoundLine.MatchString(r.Stderr):
		out.Status, out.Reason = StatusToolMissing, "nvidia-smi was not found on the host (timeout could not run it)"
	case r.RC == 127:
		out.Status = StatusFailed
		out.Reason = "the probe exited 127 without timeout's own `command not found` message, so it is not shown whether nvidia-smi is missing or it (or a library it loads) exited 127 itself"
	case r.RC == 126 || r.RC == 125:
		out.Status, out.Reason = StatusFailed, fmt.Sprintf("nvidia-smi could not be run (exit %d)", r.RC)
	case strings.Contains(text, "no devices were found") || r.RC == 6:
		out.Status, out.Reason = StatusNoGPU, "nvidia-smi found no GPU on this host"
	case strings.Contains(text, "couldn't communicate with the nvidia driver") ||
		strings.Contains(text, "driver/library version mismatch") ||
		strings.Contains(text, "failed to initialize nvml") || r.RC == 9:
		out.Status, out.Reason = StatusDriverUnavailable, "nvidia-smi cannot communicate with the NVIDIA driver"
	case r.RC == 4:
		out.Status, out.Reason = StatusPermissionDenied, "nvidia-smi was refused access to the GPU device"
	case r.RC != 0:
		out.Status, out.Reason = StatusFailed, fmt.Sprintf("nvidia-smi exited %d", r.RC)
	default:
		out.GPUCount = len(smiGPULine.FindAllString(r.Stdout, -1))
		out.MIGInstances = len(smiMIGLine.FindAllString(r.Stdout, -1))
		if out.GPUCount == 0 {
			out.Status, out.Reason = StatusFailed, "nvidia-smi succeeded but listed no GPU"
			return out
		}
		out.Status = StatusOK
	}
	return out
}

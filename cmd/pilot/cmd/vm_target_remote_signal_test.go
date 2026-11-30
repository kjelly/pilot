package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests run the real pilot binary against a fake ssh and send it the
// signals a terminal and a service manager send. The ssh of a remote request
// runs in a session of its own (childproc.Isolate), so only pilot itself can
// end it when pilot is ended by a signal (spec §4.4, vmremote's interrupt
// guard). Nothing here signals the go test process or its process group:
// every signal goes to the pilot the test started, in a group of its own.

// sigFakeSSH is the ssh of one remote host. Preparation commands run here
// as a login shell would; the worker request blocks like a long remote
// command: it records its own pid (the ssh process, its session and group
// leader), starts a proxy that inherits ssh's stderr in the same group (a
// ProxyJump hop), and waits for the release file, after which it answers a
// list request.
const sigFakeSSH = `#!/bin/sh
while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
case "$*" in
*"vm-target worker"*)
  echo $$ > "$FAKE_DIR/ssh.pid"
  sleep "$FAKE_PROXY_SLEEP" &
  proxy=$!
  echo $proxy > "$FAKE_DIR/proxy.pid"
  while [ ! -e "$FAKE_DIR/release" ]; do sleep 0.05; done
  kill "$proxy"
  printf '%s\n' '{"v":1,"ok":true,"targets":[],"error":null}'
  exit 0 ;;
esac
exec /bin/sh -c "$*"
`

// sigRig is one fake remote host for a series of pilot runs.
type sigRig struct {
	root, bin, cfg, dataDir, shims string
}

func newSigRig(t *testing.T) *sigRig {
	t.Helper()
	root, err := os.MkdirTemp("", "pilotsig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	r := &sigRig{root: root, bin: buildPilotBinary(t), cfg: filepath.Join(root, "config.yaml"), dataDir: filepath.Join(root, "local-data"), shims: filepath.Join(root, "shims")}
	if err := os.MkdirAll(r.shims, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(r.shims, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("ssh", sigFakeSSH)
	write("ssh-keygen", "#!/bin/sh\nf=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"-f\" ] && f=\"$2\"; shift; done\necho private > \"$f\"; echo \""+e2eControllerPub+"\" > \"$f.pub\"\n")
	remoteData, remoteVMs := filepath.Join(root, "remote-data"), filepath.Join(root, "remote-vms")
	if err := os.WriteFile(r.cfg, []byte("vm_target:\n  remotes:\n    lab:\n      ssh_host: kvm-lab\n      name_prefix: tester\n      remote_data_dir: "+remoteData+"\n      vm_dir: "+remoteVMs+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// sigRun is one pilot process on the rig and the files its fake ssh writes.
type sigRun struct {
	t      *testing.T
	cmd    *exec.Cmd
	dir    string // FAKE_DIR: ssh.pid, proxy.pid, release
	token  string // in the ssh command line (its host) and the proxy's (its sleep)
	stderr string // path
	done   chan error
}

// start runs `pilot --config ... --data-dir ... args...` in a process group
// of its own. wrap, if not empty, is a shell prefix the pilot is exec'd
// through (to start it with a signal ignored).
func (r *sigRig) start(t *testing.T, row int, wrap string, args ...string) *sigRun {
	t.Helper()
	run := &sigRun{t: t, dir: filepath.Join(r.root, fmt.Sprintf("run-%d", row)), token: strconv.Itoa(7100 + row), done: make(chan error, 1)}
	if err := os.MkdirAll(run.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	run.stderr = filepath.Join(run.dir, "stderr")
	errFile, err := os.Create(run.stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errFile.Close() })
	// The host of the config is part of ssh's command line: the token that
	// tells this run's ssh from an unrelated process that got its pid.
	cfg := filepath.Join(run.dir, "config.yaml")
	data, err := os.ReadFile(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(data), "kvm-lab", "kvm-"+run.token, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	full := append([]string{"--config", cfg, "--data-dir", r.dataDir}, args...)
	if wrap != "" {
		run.cmd = exec.Command("/bin/sh", append([]string{"-c", wrap + ` exec "$0" "$@"`, r.bin}, full...)...)
	} else {
		run.cmd = exec.Command(r.bin, full...)
	}
	run.cmd.Env = append(os.Environ(),
		"PATH="+r.shims+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DIR="+run.dir, "FAKE_PROXY_SLEEP="+run.token,
		"PILOT_SSH_KEYGEN_BIN="+filepath.Join(r.shims, "ssh-keygen"))
	run.cmd.Stdout, run.cmd.Stderr = errFile, errFile
	run.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := run.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pilotPid := run.cmd.Process.Pid
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(run.dir, "release"), nil, 0o600)
		_ = syscall.Kill(-pilotPid, syscall.SIGKILL)
		for _, name := range []string{"ssh.pid", "proxy.pid"} {
			if pid, ok := readPid(filepath.Join(run.dir, name)); ok && pid > 1 {
				// ssh is the leader of its own group; the proxy is in it.
				if name == "ssh.pid" {
					_ = syscall.Kill(-pid, syscall.SIGKILL)
				}
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	go func() { run.done <- run.cmd.Wait() }()
	return run
}

func sigName(sig syscall.Signal) string {
	return map[syscall.Signal]string{syscall.SIGINT: "SIGINT", syscall.SIGTERM: "SIGTERM", syscall.SIGHUP: "SIGHUP"}[sig]
}

func readPid(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return pid, err == nil && pid > 1
}

// waitBlocked waits until the fake ssh has started its worker request and
// its proxy, and returns their pids.
func (run *sigRun) waitBlocked() (ssh, proxy int) {
	run.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		s, sok := readPid(filepath.Join(run.dir, "ssh.pid"))
		p, pok := readPid(filepath.Join(run.dir, "proxy.pid"))
		if sok && pok {
			return s, p
		}
		select {
		case err := <-run.done:
			run.t.Fatalf("pilot ended before its ssh was running: %v\n%s", err, run.errText())
		case <-time.After(10 * time.Millisecond):
		}
	}
	run.t.Fatalf("the fake ssh never started its worker request\n%s", run.errText())
	return 0, 0
}

func (run *sigRun) errText() string {
	b, _ := os.ReadFile(run.stderr)
	return string(b)
}

// alive reports whether pid is a live process whose command line carries
// token (a zombie, a pid that is gone and a pid given to another process are
// all not alive).
func alive(pid int, token string) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	if i := strings.LastIndexByte(string(stat), ')'); i >= 0 && len(stat) > i+2 && stat[i+2] == 'Z' {
		return false
	}
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	// A process in the middle of exec has an empty command line for a
	// moment: it is still the process.
	return len(cmdline) == 0 || strings.Contains(string(cmdline), token)
}

// endedBy waits for pilot to end and requires it to have been terminated by
// sig, which is what a local Ctrl-C gives (shell status 128+n).
func (run *sigRun) endedBy(sig syscall.Signal) {
	run.t.Helper()
	select {
	case err := <-run.done:
		status, ok := run.cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != sig {
			run.t.Fatalf("pilot ended with %v (%v), want terminated by %s\n%s", run.cmd.ProcessState, err, sigName(sig), run.errText())
		}
	case <-time.After(5 * time.Second):
		run.t.Fatalf("pilot did not exit within 5s of %s\n%s", sigName(sig), run.errText())
	}
}

// TestVMTargetRemoteSignalEndsTheSSHWithPilot: a signal that ends pilot ends
// the ssh of every request in flight, and the proxy it started, whatever
// the way the signal arrives (a terminal sends it to the foreground group, a
// service manager to the pid), and the user is told what to do next.
func TestVMTargetRemoteSignalEndsTheSSHWithPilot(t *testing.T) {
	rig := newSigRig(t)
	type delivery struct {
		sig   syscall.Signal
		group bool // to the process group (a terminal) or the pid
	}
	deliveries := []delivery{{syscall.SIGINT, true}, {syscall.SIGTERM, false}, {syscall.SIGHUP, true}}
	type op struct {
		name string
		args []string
		want []string
	}
	ops := []op{
		{"list", []string{"vm-target", "list", "--remote", "lab"}, []string{"remote lab: list interrupted by %s"}},
		{"snapshot", []string{"vm-target", "snapshot", "--remote", "lab", "--name", "n", "--tag", "t"}, []string{"remote lab: snapshot of n interrupted by %s", "`pilot vm-target list --remote lab`"}},
		{"up", []string{"vm-target", "up", "--remote", "lab", "--name", "n", "--base-image", "ubuntu-24.04"}, []string{"remote lab: up of n interrupted by %s", "`pilot vm-target down --remote lab --name n`"}},
	}
	row := 0
	for _, d := range deliveries {
		for _, o := range ops {
			row++
			n := row
			t.Run(d.sig.String()+"/"+o.name, func(t *testing.T) {
				run := rig.start(t, n, "", o.args...)
				ssh, proxy := run.waitBlocked()
				if !alive(ssh, "kvm-"+run.token) || !alive(proxy, run.token) {
					t.Fatalf("the fake ssh (%d) and its proxy (%d) are not both running before the signal", ssh, proxy)
				}
				target := run.cmd.Process.Pid
				if d.group {
					target = -target
				}
				if err := syscall.Kill(target, d.sig); err != nil {
					t.Fatal(err)
				}
				by := sigName(d.sig)
				run.endedBy(d.sig)
				deadline := time.Now().Add(5 * time.Second)
				for alive(ssh, "kvm-"+run.token) || alive(proxy, run.token) {
					if time.Now().After(deadline) {
						t.Fatalf("ssh pid %d (kvm-%s) or its proxy %d is still alive 5s after pilot was ended by %s", ssh, run.token, proxy, by)
					}
					time.Sleep(20 * time.Millisecond)
				}
				got := run.errText()
				for _, w := range o.want {
					w = strings.ReplaceAll(w, "%s", by)
					if !strings.Contains(got, w) {
						t.Errorf("stderr lacks %q:\n%s", w, got)
					}
				}
				if o.name == "up" {
					if _, err := os.Stat(filepath.Join(rig.dataDir, "vm-target-remote", "lab", "n")); err != nil {
						t.Errorf("an interrupted up must keep its session (the way to `down` the target): %v", err)
					}
				}
			})
		}
	}
}

// TestVMTargetRemoteIgnoredSignalStaysIgnored: a pilot started with SIGHUP
// ignored (nohup) keeps running when its group is hung up, and its remote
// request completes.
func TestVMTargetRemoteIgnoredSignalStaysIgnored(t *testing.T) {
	rig := newSigRig(t)
	run := rig.start(t, 90, `trap "" HUP;`, "vm-target", "list", "--remote", "lab")
	ssh, proxy := run.waitBlocked()
	if err := syscall.Kill(-run.cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-run.done:
		t.Fatalf("pilot ended on a SIGHUP that was ignored at its start: %v\n%s", err, run.errText())
	case <-time.After(700 * time.Millisecond):
	}
	if !alive(ssh, "kvm-"+run.token) || !alive(proxy, run.token) {
		t.Fatalf("the ssh (%d) or its proxy (%d) was ended by an ignored signal\n%s", ssh, proxy, run.errText())
	}
	if err := os.WriteFile(filepath.Join(run.dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-run.done:
		if err != nil {
			t.Fatalf("the request did not complete after the release: %v\n%s", err, run.errText())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("pilot did not finish after the release\n%s", run.errText())
	}
}

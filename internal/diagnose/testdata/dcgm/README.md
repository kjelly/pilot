# testdata/dcgm

Fixtures for `pilot_diagnose_component` on the dcgm-exporter component
(kjelly/pilot#632). Nothing here comes from a vm-target or from a host with a
dcgm-exporter container: the real captures were taken on the development
machine (Ubuntu 26.04, docker 29.9.1, uutils coreutils, an NVIDIA laptop GPU),
read-only (`docker inspect`/`docker logs` on containers that already existed,
`ss -Htln`, `nvidia-smi -L`, `cat /sys/module/nvidia/version`), and are NOT an
authoritative capture of the target OS family. Target captures are Root's.

## Real captures (shape and wording are what the tools printed)

| file | what it is | what was changed |
|---|---|---|
| `inspect-running.json` | `docker inspect --type container` of a running, health-less container, restart policy `unless-stopped`, one published port | reduced to the keys the parser reads (Name, RestartCount, State without Pid/Dead/Health.Log, HostConfig.RestartPolicy/PortBindings, NetworkSettings.Ports); `Config` (Env, Cmd, Labels), Mounts, GraphDriver etc. dropped; `Name` replaced by `/pilot-dcgm-exporter`; ports are the captured container's (9090/tcp), not 9400 |
| `inspect-exited-0.json` | the same for a container that exited 0 two weeks earlier (`State.FinishedAt` set, `NetworkSettings.Ports` empty because it is not running) | same reduction and rename |
| `inspect-exited-128.json` | a container whose start failed (`ExitCode` 128, `State.Error` set by Docker, `Health.Status` unhealthy) | same reduction and rename; `Health.Log` (the health command's output) dropped; the host address of the published port replaced by 192.0.2.10 |
| `inspect-created.json` | a created, never-started container (`StartedAt` and `FinishedAt` are `0001-01-01T00:00:00Z`: no exit record) | same reduction and rename |
| `docker-no-such-container.stderr` | `docker inspect --type container <missing>`: rc 1, stdout `[]`, this stderr | container name only |
| `docker-daemon-unreachable.stderr` | docker 29.9.1 with `DOCKER_HOST` pointing at a socket that does not exist: **also rc 1 and stdout `[]`** | none |
| `docker-daemon-unreachable-tcp.stderr` | the same with a TCP host nothing listens on | none |
| `docker-permission-denied.stderr` | docker 29.9.1 against a socket file the user may not open: also rc 1 and stdout `[]` | socket path replaced by `/root/docker.sock` |
| `docker-logs.stderr` | four lines of `docker logs --timestamps --tail 4` of a Prometheus container: the whole output is on the CLI's **stderr**, stdout is empty | none (startup lines, no secrets) |
| `ss-listening-22.txt` | `ss -Htln "sport = :22"`: IPv4 and IPv6 wildcard listeners | none (port 22 because nothing here listens on 9400) |
| `nvidia-module-version.txt` / `nvidia-module-missing.stderr` | `cat /sys/module/nvidia/version` (loaded) and the same for a module that is not loaded (rc 1) | the missing-module path |
| `nvidia-smi-L.txt` | `nvidia-smi -L` | the GPU UUID replaced by an all-zero placeholder |
| `timeout-command-not-found.gnu.stderr` / `.gnu-c-locale.stderr` | `timeout -k 2 2 nvidia-smi -L` of GNU coreutils 9.7 (program name `timeout`) with no `nvidia-smi` on PATH: rc 127 and this stderr, in a UTF-8 locale (curly quotes) and in the C locale | none |
| `timeout-command-not-found.uutils.stderr` | the same with uutils coreutils 0.10.0 (the Ubuntu 26.04 default): rc 127, a message that does not name the command | none |
| `timeout-command-not-found.busybox.stderr` | the same with busybox `timeout`: rc 127 | none |
| `nvidia-smi-missing-library.stderr` | a dynamically linked `nvidia-smi` (a stub built for this fixture) whose shared library cannot be found, run under `timeout -k 2 2 nvidia-smi -L`: the dynamic loader exits **127** with this stderr, and `timeout` forwards it, so rc 127 is not always "nvidia-smi not found" | the library's name replaced by `libnvidia-ml.so.1` |

## Synthetic (written from documentation, labelled `.synthetic.`)

No machine available here can produce these, so they are not captures:

* `nvidia-smi-no-devices.synthetic.txt` - NVIDIA's documented "No devices were found" (return code 6).
* `nvidia-smi-driver-unavailable.synthetic.txt` - the well-known "couldn't communicate with the NVIDIA driver" message (return code 9).
* `nvidia-smi-version-mismatch.synthetic.txt` - "Failed to initialize NVML: Driver/library version mismatch".
* `docker-permission-denied-pre29.synthetic.stderr` - the wording of Docker before 29 ("Got permission denied while trying to connect to the Docker daemon socket"), kept because targets run older Docker.

The `timeout`-wrapped exit codes (124 timed out, 137 killed, 127 not found,
126 not runnable) are `timeout(1)`'s documented codes; the not-found case is told
apart from nvidia-smi exiting 127 itself by `timeout`'s own stderr line (the
`timeout-command-not-found.*` captures above), and a launcher that Ansible
cannot start at all is a different thing again (`testdata/adhoc/missing-executable.json`). The real-Ansible test
(`TestRealAnsible...`) exercises the missing-executable and Jinja behaviour
against a real ansible-core; the nvidia-smi rc 6/9 behaviour is covered only by
these synthetic strings, and the GPU-present healthy path has not been run on
any target (no vm-target has a GPU).

Container logs, restart loops and the dcgm container's own state are built in
the tests from Go structs in the same shape; they are synthetic.

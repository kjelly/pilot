# systemd time stamps: real captures (kjelly/pilot#408)

Fixtures for `internal/spec/systemd_timestamp_utc_behavior_test.go`. They hold only time
stamps and systemd's own messages: no host names, addresses or secrets.

## `<zone>/<style>.stdout`

Captured on a development host (Ubuntu 26.04.1, systemd 259.9, `date` = uutils coreutils 0.10.0,
GNU coreutils 9.7 as `gnudate`) on 2026-12-07 with:

    TZ=<zone> LC_ALL=C systemctl show [--timestamp=<style>] -p ActiveEnterTimestamp --value systemd-journald

for `<zone>` in `Asia/Taipei`, `UTC`, `America/Chicago` (directory names write `/` as `-`) and
`<style>` in `pretty`, `us`, `us+utc`, `utc`, `unix`; `default.stdout` is the same command without
`--timestamp`. Every file describes one instant, 2026-12-04 01:24:41.700638 UTC (`unix`:
`@1796347481`), so the tests can place a file's mtime before or after it. The exit status was 0 for
all of them. What they show:

| style | Asia/Taipei | America/Chicago | UTC |
|---|---|---|---|
| default, `pretty` | `Fri 2026-12-04 09:24:41 CST` | `Thu 2026-12-03 19:24:41 CST` | `Fri 2026-12-04 01:24:41 UTC` |
| `us` | `Fri 2026-12-04 09:24:41.700638 CST` | `Thu 2026-12-03 19:24:41.700638 CST` | `Fri 2026-12-04 01:24:41.700638 UTC` |
| `us+utc` | `Fri 2026-12-04 01:24:41.700638 UTC` | same | same |
| `utc` | `Fri 2026-12-04 01:24:41 UTC` | same | same |
| `unix` | `@1796347481` | same | same |

The local-zone styles end in the zone abbreviation, which is what `date -d` then has to read. On the
same host, `date -d 'Fri 2026-12-04 09:24:41.700638 CST' +%s.%N` printed, for every `TZ`
(`Asia/Taipei`, `UTC`, `America/Chicago`):

| date | `TZ=Asia/Taipei` | `TZ=UTC` | `TZ=America/Chicago` |
|---|---|---|---|
| uutils 0.10.0 (`/usr/bin/date`) | `1796397881.700638000` | `1796397881.700638000` | `1796397881.700638000` |
| GNU 9.7 (`/usr/bin/gnudate`) | `1796347481.700638000` | `1796397881.700638000` | `1796397881.700638000` |

`1796347481` is the true instant. uutils reads `CST` as US Central whatever the zone is (50400 s,
14 h, late for Asia/Taipei); GNU date reads the abbreviations of the current `TZ` first. The same
`us+utc` text (`... UTC`) gives `1796347481.700638000` with both. `date -d '' +%s.%N` printed
midnight today (rc 0) with both, for every zone.

## `never-active.stdout`

`systemctl show --timestamp=us+utc -p ActiveEnterTimestamp --value no-such-unit-xyz.service` on the
same host (systemd 259.9), for a unit that does not exist (a unit that was never active prints the
same): exit status 0, stdout one newline (`ActiveEnterTimestamp` is empty), nothing on stderr. `date -d ""`
of that is midnight today with exit status 0. systemd 249.11 prints `n/a` for the same unit, also with
exit status 0 (`ubuntu-22.04-systemd-249.11/never-active.stdout`, below). Neither ends in ` UTC`, so a
probe that checks for the suffix treats both as an unreadable start time and fails closed.

## `no-systemd-bus.stderr`, `invalid-value.stderr`

stderr of `systemctl show --timestamp=us+utc -p ActiveEnterTimestamp --value systemd-journald`
(exit status 1, nothing on stdout) and of `systemctl show --timestamp=bogus -p ... --value ...` (exit
status 1), run in `docker run --rm --network none almalinux:9` (systemd 252, `252-67.el9_8.6.alma.1`,
AlmaLinux 9.8; no systemd as PID 1, so there is no bus). The first is a real failing `systemctl show`
whose message goes to stderr, which `$(...)` does not capture; the second is the format of a rejected
`--timestamp=` value.

## `ubuntu-22.04-systemd-249.11/`: real capture on Ubuntu 22.04

Captured on 2026-12-07 on a vm-target VM: Ubuntu 22.04, `systemd 249 (249.11-0ubuntu3.23)`, GNU
coreutils date 8.32, host zone Asia/Taipei. Commands (the unit is `rsyslog`, running):

    systemctl show [--timestamp=<style>] -p ActiveEnterTimestamp --value rsyslog       # host zone
    TZ=UTC systemctl show [--timestamp=us] -p ActiveEnterTimestamp --value rsyslog
    systemctl show --timestamp=us+utc -p ActiveEnterTimestamp --value no-such-unit-xyz.service

Every file describes one instant, 2026-12-07 10:03:03.865857 UTC (epoch `1796637783`). The files
hold only time stamps and systemd's own message, no host name, address or secret. What they show:

| command | printed | exit |
|---|---|---|
| no option, host zone (`Asia-Taipei/default.stdout`) | `Mon 2026-12-07 18:03:03 CST` | 0 |
| `--timestamp=us+utc` (`Asia-Taipei/us+utc.stdout`) | `Mon 2026-12-07 10:03:03.865857 UTC` (applied) | 0 |
| `--timestamp=us` (`Asia-Taipei/us.stdout`) | `Mon 2026-12-07 18:03:03.865857 CST` | 0 |
| `--timestamp=unix` (`Asia-Taipei/unix.stderr`) | stderr `Invalid value: unix.`, nothing on stdout | 1 |
| `TZ=UTC`, no option (`UTC/default.stdout`) | `Mon 2026-12-07 10:03:03 UTC` (whole seconds) | 0 |
| `TZ=UTC --timestamp=us` (`UTC/us.stdout`) | `Mon 2026-12-07 10:03:03.865857 UTC` | 0 |
| unit that was never active (`never-active.stdout`) | `n/a` | 0 |

GNU date 8.32 under `TZ=Asia/Taipei` read both `Mon 2026-12-07 10:03:03 UTC` and the local text
`Mon 2026-12-07 18:03:03 CST` as `1796637783.000000000` (it reads the abbreviation of the current
zone first), so the 22.04 default `date` is not hit by the CST misreading that uutils date shows; the
probes still must not depend on which `date` is installed. The text has the same shape as the 259.9
captures above, with different time values: the fake `systemctl` prints these files byte for byte
(`TestSystemdFakeSystemctlMatchesTheUbuntu2204Capture`).

## What is a capture and what is modelled

| model | systemd | where it comes from |
|---|---|---|
| `honour` | 251 and later | real capture on 259.9 (every style, three zones); `TestSystemdFakeSystemctlMatchesTheCaptures` proves the fake prints exactly those files. Ubuntu 24.04 and EL9 (252) are in this range by the upstream source; of them only the 252 error format (the two stderr files) was captured |
| `backport` | 249.11 and 250.4 | real capture on Ubuntu 22.04 (249.11-0ubuntu3.23, the directory above). Upstream applied `--timestamp` in `systemctl show` only from 251 (commit a59e5c625d); the v249 and v250 stable branches backported it in 249.11 and 250.4 (99a6dc5172). `unix` exists only from 251 and is still `Invalid value: unix.` there. 250.4 is the same code by the source, not observed on a host |
| `ignore` | 247, 248, 249.0-249.10, 250.0-250.3 | MODEL from the upstream source, not observed on a host: `--timestamp=pretty\|us\|utc\|us+utc` is accepted and ignored, so the text is whole seconds in the local zone; `unix` is `Invalid value: unix.` |
| `reject` | 239 (EL8) | MODEL from the upstream source and getopt's message, not observed on a host: any `--timestamp` is `unrecognized option`, exit 1 |

The Issue proposed `--timestamp=unix`: it exists only from 251 (the real 249.11 rejects it) and carries
whole seconds only, while the probes that compare at 500 ms need microseconds. The first version of
this change used `--timestamp=us+utc`: that works on 249.11+/250.4+/251+ (including Ubuntu 22.04, as
captured above) but prints the local zone on 247-250.3, where the option is ignored, and fails on 239,
where it is rejected, so on those versions a host whose zone is not UTC failed closed on every run. The probes
therefore run `systemctl` with `TZ=UTC`, which makes every version print `... UTC`: it does not depend
on `--timestamp` or on what a distribution backported, and it is the criterion the guard checks. They
try `--timestamp=us` first for the microseconds a systemd that applies it gives, and fall back to no
option; they accept the text only when it ends in ` UTC`. The whole-second fallback rounds the start
time down, so the comparison with the file's mtime can only err towards restarting, never away from it.

The model-specific behaviours that are modelled (`ignore`, `reject`) and the real systemd of an EL8
and an EL9 target are not observed here; a vm-target run on such a target is what would show them.

Real captures (2026-10-31, issue #214) used by the freeipa-identity sudo refresh
regression tests: `ldbsearch` against `/var/lib/sss/db/cache_<domain>.ldb` on an
Ubuntu 24.04 client (SSSD 2.9.4, ldb-tools 2.8.0) and an AlmaLinux 9.8 client
(SSSD 2.9.8). `ldbsearch-no-container` is rc 0 with zero records; `ldbsearch-no-db`
is rc 1 (stdout and stderr were captured together; shown here as stderr). The fakes only substitute the epoch in `sudoLastFullRefreshTime`.

## `systemctl show` (issue #470, restart confirmation)

`systemctl-show-*.stdout` are the real output of
`systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic <unit>` (rc 0, nothing
on stderr), captured 2026-12-07 on Ubuntu 26.04.1 (systemd 259, 259.9-0ubuntu0.1);
the captured units are not sssd. The helper asks for the same two
properties with sssd as the unit and parses them by key, not by position.

- `systemctl-show-active.stdout`: `ssh.service` of the system manager (active; the
  second value is the unit's last entry into `active` in microseconds on
  CLOCK_MONOTONIC, the clock `time.monotonic_ns()` reads on Linux).
- `systemctl-show-activating.stdout`: a transient user unit
  (`systemd-run --user -p Type=notify -p NotifyAccess=none sleep 50`, which never
  notifies, so it stays `activating`); it has not been active, so the timestamp is 0.
- `systemctl-show-inactive.stdout`: the same transient unit after
  `systemctl --user stop`; never active, timestamp 0.

The fake `systemctl` substitutes the state word only where a test needs another state
and the timestamp for the unit it models; it prints these captured lines otherwise. The
AlmaLinux 9.8 (systemd 252) and vm-target forms are not captured here: the
target captures are added later by the run on the target, they are not invented.

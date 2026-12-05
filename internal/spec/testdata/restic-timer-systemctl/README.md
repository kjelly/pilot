Real captures of `systemctl show --property=<X> --value restic-backup.timer`
(X = UnitFileState, LoadState, ActiveState), one directory per unit state, one
`<X>.stdout` / `<X>.stderr` / `<X>.rc` triple per property. They back the
`restic-backup.md` C8/C9 rows (AGENTS.md section 5.6: a fixture is transcribed
from a real capture, never written from a guess).

Captured on a throwaway vm-target node (Ubuntu 24.04.4, systemd 255) with a
stand-in unit named restic-backup.timer, root, stdout/stderr/rc kept apart; the
`show --value` lines were identical on AlmaLinux 9.8 (systemd 252). The capture
log records stdout trimmed; each stdout file here is that value plus the single
newline `show --value` prints (an absent UnitFileState is one empty line).

| directory | state | capture |
|---|---|---|
| absent | no unit | UnitFileState empty, LoadState `not-found`, ActiveState `inactive`, rc 0 |
| enabled-active, enabled-inactive, disabled-inactive, disabled-active | the four enabled x active combinations | the matching values, `loaded`, rc 0 |
| unit-removed-no-reload | unit file deleted, no `daemon-reload` yet (was enabled and active) | UnitFileState `bad`, LoadState `loaded`, ActiveState `active` |
| ghost | after the `daemon-reload` that follows the deletion | UnitFileState empty, LoadState `not-found`, ActiveState `failed` |
| enabled-runtime | `systemctl enable --runtime` | UnitFileState `enabled-runtime`, `loaded`, `active` |
| masked | `systemctl mask` | UnitFileState `masked`, LoadState `masked`, ActiveState `inactive` |
| query-failure-a | bus and private socket unusable | every query (the three `show` properties, `is-enabled` and `is-active`) rc 1, stdout empty, stderr `Failed to connect to bus: Connection refused` |
| query-failure-b | tmpfs over /run/systemd | every `show` query rc 1, stdout empty, stderr two lines: `System has not been booted with systemd as init system (PID 1). Can't operate.` and `Failed to connect to bus: Host is down` |

`is-enabled.*` and `is-active.*` exist only in query-failure-a: the tests replay them
to run the previous rows (which used those two verbs) against a failed query.

Two facts the rows rely on: `show --value` exits 0 for every unit state (absent
and masked included), so only a failed query has a non-zero rc; and
`is-enabled`/`is-active` cannot tell a state from an error by rc (`is-enabled` of
a disabled unit and of an unreachable bus are both rc 1; systemd 252 and 255
differ on the rc for an absent unit), which is why the rows read the value.

NOT captured, and used by the tests only as synthetic inputs: ActiveState
`activating`, `deactivating`, `reloading`; UnitFileState `static`, `linked`,
`transient`, `alias`, `indirect`, `generated`; an empty UnitFileState with
LoadState `loaded`; and every intent value other than `true`/`false`.
The query-failure directories hold no content from any host: no names, addresses
or credentials.

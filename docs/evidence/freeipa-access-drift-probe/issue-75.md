# freeipa-access-drift-probe: empty sudo/HBAC listing (issue #75) — live run of candidate d4dd6611, 2026-12-18

This record covers the change that makes the drift probe (`playbooks/check/freeipa-access-drift-probe.yml`, behind
`pilot access drift`, `pilot identity drift` and `pilot access health`) read an `ipa hbacrule-find` or
`ipa sudorule-find` that matches nothing as an empty list, while every other failure stays fatal. The run is a
**reduced core run** on a freshly installed disposable FreeIPA server: the issue's own scenario (a new realm has no
sudo rule), the same command on the base revision for contrast, a non-empty listing, a listing taken while the
server is down, and a realm with neither HBAC nor sudo rules. It is not a `vm-target test` chain: the probe is a
read-only `playbooks/check` playbook, not an apply playbook, so there is no apply, verify-spec or `changed=0` step.

| Item | Value |
|---|---|
| Candidate | `d4dd6611e47dcc87c93c51a55603dfded5670e8b` (tree `a2e0fca5fe4fd5a6075a97fbced03c654f4cce98`), run from a clean read-only `git archive` export of that commit; every `pilot` and `ansible-playbook` command ran from the export. Base for the contrast arm: `635ed3ce9568af1d45c7504baf868d80b7486143`, built the same way. **The arms were run twice on the same server**, first on the earlier candidate `273e0d21816023d35ebd73cf268e9647abed5b5a` (tree `7ba32c35312c956b501c1e9e381553f0ebe4d34f`) and again, with the same results in every arm, on `d4dd6611`. The two commits differ only in a Go test file, an allowlist test file, `AGENTS.md` and this record; `playbooks/check/freeipa-access-drift-probe.yml` and the two include files below are byte-identical in both (the hashes below are the same blobs). The tables describe the second run; the first run's only deviation is the one listed under "Deviations" |
| Run window | 2026-12-18 03:22–03:45 UTC (first run) and about 03:50–04:01 UTC (second run). Operator: a coding agent on the maintainer's workstation |
| Controller | ansible-core 2.19.2, go1.26.8; `pilot` built from each export with `-buildvcs=false` |
| Target | One new `pilot vm-target`, 2 vCPU, 4096 MiB, 30 GiB, from the `almalinux-9` golden image (sha256 `b780998adca7c69ff6dbd41a05b51769ef6ab6708a7defbd286195186fbcc8ac`): AlmaLinux 9.8, `ipa-server` `4.13.4-1.el9_9.2`, `389-ds-base` `2.9.0-6.el9_9`, realm `IPA.PILOT.INTERNAL`, server `ipa1.ipa.pilot.internal`. Installed with `freeipa-server-apply.yml` (ok=61 changed=16 failed=0 skipped=7), 9 of 9 `ipactl` services running, then snapshotted. The VM was created with `--hosts freeipa-server`, so the inventory has the server in group `freeipa-server` and no `target_group` override is used |
| Inputs | A sandbox vault vars file outside the repository supplying `ipa_admin_password` (only the key name was listed; the value was never printed), passed as `--vars-file`. A scratch roster outside the repository: `schema_version: 2`, the admin principal with the password as a template of the vault value, no users, no groups |
| Verdict | **PASS** for every arm below. One deviation that did not come from the candidate (a stale SSH control socket after a snapshot rollback), under "Deviations" |

## Execution-affecting file hashes (sha256, identical in both candidates)

| File | SHA-256 |
|---|---|
| `playbooks/check/freeipa-access-drift-probe.yml` | `75fcd350472ac1606bb8ae2801d1cdccb369a842163e07d5f2355d27fae49bac` |
| `playbooks/apply/tasks/freeipa-private-ccache-open.yml` | `0ba10a862699cc1081b94410db7d1911c77c113eaf60f0cae5523d00a9851e79` |
| `playbooks/apply/tasks/freeipa-private-ccache-close.yml` | `4b26601f007f3e840ac888fb1d29c08b47f188c7bc2c99dd5670f521719f504d` |

The Go tests, the allowlist lint and the two new captures (`hbacrule-find-no-rules`, `sudorule-find-raw-some`, under
`internal/spec/testdata/freeipa-ipa-cli/`) are not read by the live run; they are exercised by the native-tool
tests (`go test -run 'IdentitySecretDriftProbe|IPAFind' ./internal/accessgrants/ ./internal/spec/`).

## Captures taken for the fixtures

The two missing fixtures were taken on 2026-12-18 from a separate, already running disposable FreeIPA 4.13.4 /
AlmaLinux 9.8 server with read-only queries (a host-keytab ticket in a private cache, destroyed afterwards; nothing
on that server was changed), `LC_ALL=C`, stdout, stderr and exit code saved separately:

| Capture | Command | rc | stdout | stderr |
|---|---|---|---|---|
| `hbacrule-find-no-rules` | `ipa hbacrule-find --raw --sizelimit=0 --timelimit=0 <a criteria no rule contains>` | 1 | zero-match banner, then `Number of entries returned 0` | empty |
| `sudorule-find-raw-some` | `ipa sudorule-find --raw --sizelimit=0 --timelimit=0` (one rule in the realm) | 0 | `1 Sudo Rule matched`, `cn:` lines, `Number of entries returned 1` | empty |

Arm E below ran the same HBAC find **without** a criteria on the new server's realm after its two built-in HBAC
rules were deleted: rc 1, the same stdout and an empty stderr, byte-for-byte the shape of the committed capture.

## Arms

`drift` is `pilot access drift <roster> -i <inventory> --vars-file <vault> --format json`; `health` is
`pilot access health …` and `identity drift` is `pilot identity drift … --exit-code`. All three run the same probe.

| # | Realm state | Revision | Actual result |
|---|---|---|---|
| A | Fresh install: 0 sudo rules (`ipa sudorule-find` rc 1), 2 built-in HBAC rules | candidate | `drift` exit 0, `{"Items": null}`. `health` exit 0, `freeipa_reachable` true, status `healthy` |
| B | Same realm (the snapshot, unchanged) | base | `drift` exit 1: `drift-probe playbook exited 2: a command returned a non-zero return code (task: List live sudo rule names)`. `health` exit 0 with status `unknown`, `freeipa_reachable` false and that same probe error. This is the issue's report |
| C | One sudo rule `pilot-grant-sudo-evidence-75` added | candidate | `drift` exit 0, one item: category `sudo_orphan`, name `pilot-grant-sudo-evidence-75`. `health` `sudo_drift_count` 1, status `critical` (the rule is Pilot-named but no grant compiles to it). A non-empty listing keeps listing its names |
| D | `httpd` stopped on the server (rule listing cannot succeed) | candidate | `drift` exit 1 at task `List live HBAC rule names`, empty stdout. `health` status `unknown`, `freeipa_reachable` false, probe error naming that task. An error is not read as "no rules". `httpd` was started again afterwards |
| E | Rolled back to the post-install snapshot, then both built-in HBAC rules deleted: 0 sudo rules and 0 HBAC rules | candidate | `drift` exit 0, `{"Items": null}`. `health` status `healthy`. `identity drift --exit-code` exit 3 (partial coverage, 0 items; the documented clean result), against base exit 1 at task `List live HBAC rule names` on the same realm |

## Deviations

- The first `drift` run after the snapshot rollback in arm E did not return: the SSH control master the previous
  run had left (`ControlPersist 60s`) pointed at the pre-rollback server. The operator ended its own `pilot` and
  `ansible-playbook` processes, closed the stale control socket and ran it again; the second run passed. The same
  effect is described in the earlier identity-drift record; it concerns the inventory's `ControlPersist` setting,
  not this change.

## Failure paths and what this run did not cover

- **Fail closed, HBAC task:** arm D (server down). **Fail closed, sudo task:** only by the native-tool tests
  (`TestRegression_IdentitySecretDriftProbeFindFailuresAreNotEmptyListings`, real `ansible-playbook` with a fake
  `ipa` answering real captures); no way was found to make only the sudo find fail on the live server while the HBAC
  find still succeeds. Both tasks carry the same expression.
- **Truncated listing** (rc 0, `Search result has been truncated` on stderr) was not induced live; the real
  truncated capture is used by the native-tool tests.
- **No Kerberos ticket** cannot occur in the probe (it runs `kinit` first); the real no-ticket capture is used by the
  native-tool tests.
- One FreeIPA server, one realm; no replica, no other FreeIPA version, no other OS.
- `pilot access reconcile` and `--repair-managed` were not run.

## Redaction

The vault password and the roster were handled only through files outside the repository and a pipe; no password,
hash or key appears in this record. The captures committed with the change contain only rule names and the
generic footer lines.

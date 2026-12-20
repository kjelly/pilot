# freeipa-access-drift-probe: empty sudo/HBAC listing (issue #75) — live run of candidate 0e857b31, 2026-12-20

This record covers the change that makes the drift probe (`playbooks/check/freeipa-access-drift-probe.yml`, behind
`pilot access drift`, `pilot identity drift` and `pilot access health`) read an `ipa hbacrule-find` or
`ipa sudorule-find` that matches nothing as an empty list, while every other failure stays fatal. The run is a
**reduced core run** on a freshly installed disposable FreeIPA server: the issue's own scenario (a new realm has no
sudo rule), the same command on the base revision for contrast, a non-empty listing, a listing taken while the
server is down, and a realm with neither HBAC nor sudo rules. The same arms were run earlier on candidates `273e0d21`
and `d4dd6611` with the same results; this record replaces that one because the candidate branch has since merged main
(`37fbf00d`), which makes the earlier run not reusable (the merge touched `AGENTS.md` on both sides). It is not a `vm-target test` chain: the probe is a
read-only `playbooks/check` playbook, not an apply playbook, so there is no apply, verify-spec or `changed=0` step.

| Item | Value |
|---|---|
| Candidate | `0e857b311f7c345adddca41ccd6f1f90952e6ff9` (tree `0fee53fd4454f9328e610386c0d9dd4420de41a5`), the merge of main `37fbf00d5c2bd2068788fba95be894d8e307e274` into the PR branch, run from a clean read-only `git archive` export of that commit; every `pilot` and `ansible-playbook` command ran from the export. Base for the contrast arm: main `37fbf00d5c2bd2068788fba95be894d8e307e274` (tree `d9d5413a910fca1b6b9e3b9ee9dfb7034f4b2b97`), built the same way. `pilot` binaries built with `-buildvcs=false`: candidate sha256 `64d9bf46561c3952bb6c2a020d768beaaed88fd52222148b1703027923474598`, base `685f5fe081d4bc2a7405ad02b97bfaa1996000ba46740c364174f72d98f5b774`. `playbooks/check/freeipa-access-drift-probe.yml` and the two include files below are byte-identical to the earlier candidate `d4dd6611` (the hashes below are the same blobs) |
| Run window | 2026-12-20, about 08:25–08:37 UTC (VM created, server installed, all arms run once on the same server). Operator: a coding agent on the maintainer's workstation |
| Controller | ansible-core 2.19.2, go1.26.8 |
| Target | One new `pilot vm-target`, 2 vCPU, 4096 MiB, 30 GiB, from the `almalinux-9` golden image (sha256 `b780998adca7c69ff6dbd41a05b51769ef6ab6708a7defbd286195186fbcc8ac`): AlmaLinux 9.8, `ipa-server` `4.13.4-1.el9_9.2`, `389-ds-base` `2.9.0-6.el9_9`, realm `IPA.PILOT.INTERNAL`, server `ipa1.ipa.pilot.internal`. Installed with `freeipa-server-apply.yml` (ok=61 changed=16 failed=0 skipped=7), 9 of 9 `ipactl` services running, then snapshotted (`post-install`). The VM was created with `--hosts freeipa-server`, so the inventory has the server in group `freeipa-server` and no `target_group` override is used |
| Inputs | A sandbox vault vars file outside the repository supplying `ipa_admin_password` (only the key name was listed; the value was never printed), passed as `--vars-file`. A scratch roster outside the repository: `schema_version: 2`, the admin principal with the password as a template of the vault value, no users, no groups |
| Verdict | **PASS** for every arm below. No deviation |

## Execution-affecting file hashes (sha256, identical to the earlier candidate `d4dd6611`)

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
| A | Fresh install: no sudo rule (arm B shows the listing failing on this realm), 2 built-in HBAC rules (arm E deletes exactly those two) | candidate | `drift` exit 0, `{"Items": null}`. `health` exit 0, `freeipa_reachable` true, status `healthy` |
| B | Same realm (the snapshot, unchanged) | base | `drift` exit 1: `drift-probe playbook exited 2: a command returned a non-zero return code (task: List live sudo rule names)`. `health` exit 0 with status `unknown`, `freeipa_reachable` false and that same probe error. This is the issue's report |
| C | One sudo rule `pilot-grant-sudo-evidence-629` added | candidate | `drift` exit 0, one item: category `sudo_orphan`, name `pilot-grant-sudo-evidence-629`. `health` `sudo_drift_count` 1, status `critical` (the rule is Pilot-named but no grant compiles to it). A non-empty listing keeps listing its names |
| D | `httpd` stopped on the server (rule listing cannot succeed) | candidate | `drift` exit 1 at task `List live HBAC rule names`, empty stdout. `health` status `unknown`, `freeipa_reachable` false, probe error naming that task. An error is not read as "no rules". `httpd` was started again afterwards |
| E | Rolled back to the post-install snapshot, then both built-in HBAC rules deleted: 0 sudo rules and 0 HBAC rules | candidate | `drift` exit 0, `{"Items": null}`. `health` status `healthy`. `identity drift --exit-code` exit 3 (partial coverage, 0 items; the documented clean result), against base exit 1 at task `List live HBAC rule names` on the same realm |

## Deviations

None. Before arm E the operator closed the SSH control master left from the earlier arms (`ssh -O exit`) so the rollback
could not leave a connection to the pre-rollback server; no run was repeated.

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

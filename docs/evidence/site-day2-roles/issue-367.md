# Site-wide deploy lists the host roles site.yml does not run — issue #367 (2026-11-30)

## Tested revision

| Item | Value |
|---|---|
| Candidate | **commit `acac5505a190`, tree `ed4a3f4ffa4c94b1ceff7fcfda3c01a51d6e4186`**. It is the #367 change (`2f714811`, `0534a893`) merged with `main` `2ee0c8f2f435`. |
| Base | `main` `2ee0c8f2f435`, the commit merged into the candidate (its second parent). |
| Earlier candidate | `3607792f` (base `main` `f9cbd198`) gave the same results in every row below on two fresh VMs of the same topology. The merge of `2ee0c8f2` brought in compiled Go that the deploy path does not use, so the run was repeated for this candidate. The earlier record is in this file's Git history. |
| Checkout | The candidate and the base were each exported with `git archive` into a scratch directory outside the repository. `pilot` was built inside each copy, and every command ran from the copy it was built in, so each binary read its own `playbooks/site.yml` and `contracts/`. |
| Target | Two disposable libvirt VMs from the Ubuntu 24.04 golden image (2 vCPU, 2048 MiB), created by `pilot vm-target topology up --fresh` immediately before the runs. The topology was a per-run file with `services: none`: <br>• `i367-a` in groups `ntp` and `pilot-access-target-policy` <br>• `i367-b` in groups `ntp` and `agent-controller` |
| Inventory | Rendered by `pilot vm-target topology inventory`. `ansible-inventory --graph` gave `ntp: i367-a, i367-b`, `pilot-access-target-policy: i367-a`, `agent-controller: i367-b`. |
| Workspace | Only that inventory, plus `.vault/main.yaml` with random placeholder values for the two keys the deploy completeness gate asks for when these roles are assigned (`ipa_admin_password`, `agent_controller_webhook_secret`). No hosts.yml. Each binary used its own `--data-dir`. |
| Tools | ansible-core 2.19.2 on the controller. |

## What was asked

`site.yml` does not import `agent-controller` or `pilot-access-target-policy`. A site-wide deploy silently skipped those roles when the inventory assigned them, and still reported success.

The invariant checked here has four parts:
- the candidate lists every in-scope host whose role site.yml will not run, with the command that applies it;
- the list appears at plan time and next to the result;
- the run record carries the list as metadata, never as deployed components or hosts;
- what `ansible-playbook` is asked to do is identical to base.

## Results (base vs candidate, same VMs, same workspace)

Every run used `pilot deploy --dir <ws> --stage sandbox`, with the flags listed in each row.

| # | Flags | Base | Candidate |
|---|---|---|---|
| R1/R2 | `--preview-only` | exit 0, no list | exit 0, the list printed twice (before `deployment run:` and after the run): <br>• `i367-b` `agent-controller` → `pilot deploy --component agent-controller --show-experimental` <br>• `i367-a` `pilot-access-target-policy` → `pilot deploy --component pilot-access-target-policy` |
| R3 | `--preview-only --limit i367-a` | exit 0, no list | exit 0, lists only `i367-a` `pilot-access-target-policy` |
| R3 | `--preview-only --limit 'all:!i367-a'` | exit 0, no list | exit 0, lists only `i367-b` `agent-controller` |
| R3 | `--preview-only --limit agent-controller` (a group) | exit 0, no list | exit 0, lists only `i367-b` `agent-controller` |

In all four rows the full `ansible-playbook --check --diff playbooks/site.yml …` command line was byte-identical between base and candidate. That covers `--limit` (`localhost,i367-a,i367-b`, `i367-a`, `all:!i367-a` and `agent-controller` respectively), the `-e` arguments and the vault file. Every PLAY RECAP was identical too, with `failed=0` on both.

**R4: two candidate `--force` runs** (a real apply; sandbox, so no confirmation is needed).
- Both runs: exit 0, the list printed twice.
- First run: the ntp play `changed=3` on each host.
- Second run: `changed=0` on every host.
- `pilot runs show` for each run:
  - `components: ntp`, `hosts: i367-a,i367-b`;
  - `metadata.site_roles_not_run` = `["i367-a:pilot-access-target-policy:pilot-access-target-policy", "i367-b:agent-controller:agent-controller"]`;
  - no `site_roles_not_run_error`.
- `pilot runs affected --component pilot-access-target-policy` and `--component agent-controller` returned no run; `--component ntp` returned both `--force` runs, plus the four earlier cancelled `--preview-only` runs.
- The `site_roles_not_run` value of both runs and the whole `runs affected` output were captured without truncation. The base `--data-dir` holds only its four cancelled preview runs.

## Failure paths and arms

- **Not run on VMs.** Two cases are covered only by the CLI tests:
  - a failure to compute the list — `TestDeploySiteWideReportFailureDoesNotStopTheRun_CLI`. The warning does not replace or abort the run's own path: the run goes on to its own selection and returns that result. The test's failing fake `ansible` also breaks that selection, so no test shows a run that completes despite a failed list;
  - a host that carries only roles site.yml does not run — `TestDeploySiteWideListsRolesSiteYMLDoesNotRun_CLI`, `TestDeploySiteWideRecordsRolesSiteYMLDoesNotRun_CLI`.

  For the second case, the existing "selected deployment resolves no active component hosts" error is unchanged.
- **Not compared against base:** the `--force` runs, because base writes no metadata for them.

## Not covered / limits

- The listed apply commands (`pilot deploy --component …`) were not run against the VMs. The CLI test `TestSiteRolesNotRun_HasOneSource` checks that the deploy and reconcile selectors accept each command.
- Only the two roles that are inventory roles today (`agent-controller`, `pilot-access-target-policy`) were assigned. `freeipa-realm-replacement` and `pilot-gateway-scope` are listed only when a hand-written inventory defines those groups; that case is covered by the unit test only.
- The wizard's topology graph, printed before the list, still counts the unrun components as `已部署元件`. Tracked in #417.
- No dependency expansion was exercised on the VMs: ntp has no providers. The two-hop `--limit` case is covered by `TestSiteRolesNotRun_LimitIsTheOperatorsNotTheDependencyExpandedScope`.

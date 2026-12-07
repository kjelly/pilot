# Site-wide deploy lists the host roles site.yml does not run — issue #367 (2026-12-06)

## Tested revision

| Item | Value |
|---|---|
| Candidate | **commit `0fa861558b32`, tree `e76e0012d3692b943c781e0673d00bdd57b023a1`**. It is the #367 change (`2f714811`, `0534a893`) merged with `main` `955d535f62c8`. |
| Base | `main` `955d535f62c8`, tree `7b79a504e91c5998653ce7f6a410543caee00dd7`, the commit merged into the candidate (its second parent). |
| Earlier candidates | `acac5505` (base `main` `2ee0c8f2`) and `3607792f` (base `main` `f9cbd198`) gave the same results in the rows they ran. Each merge of `main` brought in compiled Go, so the whole run was repeated for this candidate. Nothing in this record is carried over from them; the earlier records are in this file's Git history. |
| Checkout | The candidate and the base were each exported with `git archive` into a scratch directory outside the repository. `pilot` was built inside each copy (`CGO_ENABLED=0 go build -trimpath`), and every command ran from the copy it was built in, so each binary read its own `playbooks/site.yml` and `contracts/`. |
| Target | Two disposable libvirt VMs from the Ubuntu 24.04 golden image (2 vCPU, 2048 MiB), created by `pilot vm-target topology up --fresh` immediately before the runs. The topology was a per-run file with `services: none`: <br>• `i367-a` in groups `ntp` and `pilot-access-target-policy` <br>• `i367-b` in groups `ntp` and `agent-controller` <br>A snapshot of both nodes was taken before the first run, and both nodes were rolled back to it before the base `--force` run and again before the candidate `--force` run. |
| Inventory | Rendered by `pilot vm-target topology inventory`. `ansible-inventory --graph` gave `ntp: i367-a, i367-b`, `pilot-access-target-policy: i367-a`, `agent-controller: i367-b`. |
| Workspace | Only that inventory, plus `.vault/main.yaml` with random placeholder values for the two keys the deploy completeness gate asks for when these roles are assigned (`ipa_admin_password`, `agent_controller_webhook_secret`). No hosts.yml. Each binary used its own `--data-dir`. |
| Tools | ansible-core 2.19.2 on the controller. The deploys ran the real `ansible-inventory`, `ansible --list-hosts` and `ansible-playbook`. |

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
| R1 | `--preview-only` | exit 0, no list | exit 0, the list printed twice (before `deployment run:` and after the result): <br>• `i367-b` `agent-controller` → `pilot deploy --component agent-controller --show-experimental` <br>• `i367-a` `pilot-access-target-policy` → `pilot deploy --component pilot-access-target-policy` |
| R2 | `--preview-only --limit i367-a` | exit 0, no list | exit 0, lists only `i367-a` `pilot-access-target-policy` |
| R3 | `--preview-only --limit 'all:!i367-a'` | exit 0, no list | exit 0, lists only `i367-b` `agent-controller` |
| R4 | `--preview-only --limit agent-controller` (a group) | exit 0, no list | exit 0, lists only `i367-b` `agent-controller` |

In all four rows the full `ansible-playbook --check --diff playbooks/site.yml …` command line was byte-identical between base and candidate (the scratch directory name aside). That covers `--limit` (`localhost,i367-a,i367-b`, `i367-a`, `all:!i367-a` and `agent-controller` respectively), the `-e` arguments and the vault file. Every PLAY RECAP was identical too, with `failed=0` on both. A line-by-line diff of the whole output of each row, run ids aside, showed only the list block and two lines of the wizard's opening text (one line reworded and one added; together they say that only roles `site.yml` imports are applied and that the rest are listed), apart from blank lines and, in R1, the order of the host output lines.

**R5: `--force`, base and candidate from the same pre-run snapshot.** A real apply; sandbox, so no confirmation is needed.
- Both nodes were rolled back to the snapshot before each build's run.
- Base and candidate: exit 0, and the same three PLAY RECAPs in order (a preflight check run, the `--check --diff` preview, then the apply). The apply recap was `changed=3` on each host with `failed=0` on both builds.
- The full `ansible-playbook playbooks/site.yml …` apply command line was byte-identical between base and candidate.
- A second candidate `--force` run on the applied hosts: exit 0, `changed=0` on every host.

**R6: run records.** From `pilot runs show` on the two candidate `--force` runs and on the base run:
- Both candidate runs: `components: ntp`, `hosts: i367-a,i367-b`, and `metadata.site_roles_not_run` = `["i367-a:pilot-access-target-policy:pilot-access-target-policy", "i367-b:agent-controller:agent-controller"]`, with no `site_roles_not_run_error`.
- The base run: `components: ntp`, `hosts: i367-a,i367-b`, and no `site_roles_not_run` key.
- `pilot runs affected --component pilot-access-target-policy` and `--component agent-controller` returned no run on the candidate's data directory.

**R7 (G1): a host that carries only a role site.yml does not run, with `--limit`.** A second workspace had one host `i367-c` (no VM; the address is a documentation address that is never contacted) in group `pilot-access-target-policy` only. Run: `--preview-only --limit i367-c`.
- Base and candidate: both stop before any `ansible-playbook` call with `selected deployment resolves no active component hosts`, exit 1. The text and exit code are the same.
- The candidate printed the list for `i367-c` twice, both times before the error text; base printed none.

## Failure paths and arms

- **Not run on VMs.** Two cases are covered only by the CLI tests:
  - a failure to compute the list: `TestDeploySiteWideReportFailureDoesNotStopTheRun_CLI`. The test's failing fake `ansible` also breaks the run's own selection, so no test shows a run that completes despite a failed list. An independent reviewer checked that with a scratch wrapper that fails only the first `ansible` call; that was a fault shim, not a natural failure, and it is not VM evidence;
  - a site-wide run with `--tags` naming a component site.yml does not run (the `--tags` prompt of the wizard), which is covered at unit level by `componentsForPlaybook`. It was not driven on the VMs.
- The existing "selected deployment resolves no active component hosts" error is unchanged (R7).

## Not covered / limits

- The listed apply commands (`pilot deploy --component …`) were not run against the VMs. The CLI test `TestSiteRolesNotRun_HasOneSource` checks that the deploy and reconcile selectors accept each command.
- Only the two roles that are inventory roles today (`agent-controller`, `pilot-access-target-policy`) were assigned. `freeipa-realm-replacement` and `pilot-gateway-scope` are listed only when a hand-written inventory defines those groups; that case is covered by the unit test only.
- The wizard's topology graph, printed before the list, still counts the unrun components as `已部署元件`. Tracked in #417.
- No dependency expansion was exercised on the VMs: ntp has no providers. The two-hop `--limit` case is covered by `TestSiteRolesNotRun_LimitIsTheOperatorsNotTheDependencyExpandedScope`.
- The base and candidate `--force` apply outputs were compared by PLAY RECAP and the apply command line, not line by line.

# Console observations for the #488 run (candidate `881443a4`)

This file is **not** a pilot evidence record. It quotes console output that the operator saw while running the arms listed in
[issue-488.md](issue-488.md) ("Failure paths and arms") and that was not kept as a separate file. The machine-recorded
artifact of the run is `issue-488.md`. Host names are the disposable vm-target VMs; nothing here is a secret.

Treat each block as the operator's copy of what the terminal printed, not as a recording: it carries the same weight as a sentence
written by the operator, and the limits in `issue-488.md` still apply.

## After the chain's upgrade: native versions and the agents' view (topology `wazuh-version-topology`, manager upgraded to 4.14.11)

Commands: `wazuh-control info`, the dashboard plugin `package.json`, and `agent_control -i <id>` for ids 001 to 003, run on the manager host.

```
WAZUH_VERSION="v4.14.11"
"version": "4.14.11"
 Agent Name: wf244-manager; Status: Active; Client version: Wazuh v4.14.1;
 Agent Name: wf244-deb; Status: Active; Client version: Wazuh v4.14.1;
 Agent Name: wf244-el; Status: Active; Client version: Wazuh v4.14.1;
```

## Legacy forwarding, single-node manager (the state of an environment deployed by the older playbook)

Before the upgrade (after adding the managed `<syslog_output>` block to the mounted manager configuration and recreating the container):

```
wazuh-remoted is running...
wazuh-authd is running...
wazuh-csyslogd is running...
1          <- "<syslog_output>" occurrences in the live ossec.conf
2          <- "ANSIBLE MANAGED BLOCK" marker lines
single-node-wazuh.manager-1 wazuh/wazuh-manager:4.14.1 Up About a minute
single-node-wazuh.dashboard-1 wazuh/wazuh-dashboard:4.14.1 Up 4 minutes
single-node-wazuh.indexer-1 wazuh/wazuh-indexer:4.14.1 Up 4 minutes
```

The rsyslog pid at that point was 930.

After the real CLI upgrade (`--force`, exit 0, 7m38s):

```
single-node-wazuh.dashboard-1 wazuh/wazuh-dashboard:4.14.11
single-node-wazuh.indexer-1 wazuh/wazuh-indexer:4.14.11
single-node-wazuh.manager-1 wazuh/wazuh-manager:4.14.11
WAZUH_VERSION="v4.14.11"
wazuh-csyslogd is running...
1
2
rsyslog pid: 930
/etc/rsyslog.d: 20-ufw.conf 21-cloudinit.conf 50-default.conf pilot-wazuh
/var/backups/pilot/wazuh: central-<owner> central.lock coordinator.lock image-provenance.json
8.7G (du of the backups directory)
```

Manager spec right after the upgrade, and again after rolling the VM back to the pre-upgrade snapshot (`legacy-4141`, `wazuh-control info` printed
`WAZUH_VERSION="v4.14.1"` in the same command before verifying). Both runs gave the same result, so C10 and C11 do not apply to a manager
without a forwarding destination, upgrade or not:

```
verdict: **FAIL**  (pass=10 fail=2 skip=0)
| C10 | wf488-n | fail | ok | rc-from-stdout=2, expected 0 |
| C11 | wf488-n | fail | ok | rc-from-stdout=1, expected 0 |
```

First ordinary apply after the upgrade (`-e wazuh_docker_version=4.14.11`, no forwarding destination in the inventory):

```
rc=0 wf488-n : ok=65 changed=2 unreachable=0 failed=0 skipped=60 rescued=0 ignored=0
0          <- "<syslog_output>" occurrences afterwards
0          <- marker lines afterwards
wazuh-csyslogd not running...
```

## Interrupted upgrade: controller killed, coordinator left running

Output of the documented resume in the first run (the other runs gave the same exit code; the per-run summaries were kept, the full resume logs were overwritten by the corrected run):

```
resume rc=2 wf244-manager : ok=31 changed=0 unreachable=0 failed=1 skipped=21 rescued=1 ignored=0
Wazuh coordinator refusal: central refused: no active central transaction to recover
```

The refusal text is also the literal in `playbooks/apply/files/wazuh-transaction.py` (`Central.execute`, the `recover` branch). In the third run a 2-second monitor on
the manager recorded the central journal going `switching` (04:08:15) to `validating` (04:08:19) to absent with the manifest at `committed` (04:08:44) while the
coordinator processes kept running; that monitor log was overwritten by the corrected run.

## Size of the data set used for the timings

`du -sh /var/lib/docker/volumes` on the 4.14.1 baseline manager of the three-node topology: `8.7G` (a different machine and directory from the `8.7G` backups directory of the single-node manager above). A cold backup of one upgrade attempt: `9.1G` (the backups directory after the run).

## A real baseline that hit the #476 defect, and the repair (run on the merged HEAD `40ed1b29`)

After the topology's baseline was built on Wazuh 4.14.1 (three agents enrolled concurrently), before the chain's first attempt was refused at L3. The state and the repair (restarting only `wazuh-modulesd` inside the manager container) as printed on the console:

```
### before: agent_control -l
   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: wf244-el, IP: any, Active
   ID: 002, Name: wf244-manager, IP: any, Unknown
   ID: 003, Name: wf244-deb, IP: any, Active
### client.keys id/name
001 wf244-el
002 wf244-manager
003 wf244-deb
(agent_control -i 002 had printed Status: (undefined) and Client version: (null))
### after pkill -TERM wazuh-modulesd and wazuh-control start (authd, remoted and wazuh-db kept running)
wazuh-modulesd is running...
wazuh-remoted is running...
wazuh-db is running...
wazuh-authd is running...
   ID: 002, Name: wf244-manager, IP: any, Active
 Agent Name: wf244-manager
 Status: Active
 Client version: Wazuh v4.14.1
```

The chain's refusal text for that state was `central refused: unknown retained agent version in manager registry (agent ID 002)`.

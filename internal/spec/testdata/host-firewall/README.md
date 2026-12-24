# Real `iptables -w -S` captures for pilot-host-firewall

Both were captured on Ubuntu 24.04 with iptables v1.8.10 (nf_tables) by running `iptables -w -S`
as root; rc 0, empty stderr. The host runs Docker with a published port and a custom bridge
network, and ufw (enabled, logging on, with quoted comments). A third-party chain `OPERATOR`
holds a rule whose comment contains double quotes, `!` and `-j`, and `INPUT` holds one rule with
no match and no target (`-A INPUT`). The addresses are lab-private (RFC 1918); there are no secrets.

- `iptables-S-legit.txt`: pilot not installed.
- `iptables-S-legit-pilot.txt`: pilot installed (the empty `-A INPUT` rule was removed first), with
  `PILOT-FW-IN` hooked first in `INPUT` and `PILOT-FW-DOCKER` first in `DOCKER-USER`.

They are the "must be accepted" side of `filter_table()` (a parser that refuses a legal host is as
wrong as one that accepts a partial table). The refusal side is in `host_firewall_test.py`.

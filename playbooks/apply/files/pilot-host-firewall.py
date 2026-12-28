#!/usr/bin/env python3
"""Host side of the host-firewall component (docs/verification/host-firewall.md).

Pilot owns exactly two iptables chains. Every change arms a systemd timer that
replays the previous kernel chains verbatim, and only an SSH session opened after the change
can confirm it. Nothing is persisted for boot until it is confirmed.

State lives in one directory with one effective point (see "state" below): a
change is confirmed when the link `current` names its version directory, and
not a moment earlier or later.
"""
import base64
import collections
import errno
import fcntl
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time

STATE_DIR = os.environ.get('PILOT_HFW_STATE_DIR', '/var/lib/pilot/host-firewall')
HELPER = '/usr/local/sbin/pilot-host-firewall'
UNIT = '/etc/systemd/system/pilot-host-firewall.service'
TIMER_UNIT = 'pilot-host-firewall-rollback'
CHAINS = (('PILOT-FW-IN', 'INPUT'), ('PILOT-FW-DOCKER', 'DOCKER-USER'))
PROC = os.environ.get('PILOT_HFW_PROC', '/proc')


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


# ---- policy compilation (pure) -------------------------------------------
# The schema is the one in docs/verification/host-firewall.md: allow only,
# default deny, explicit IPv4 endpoints. Order never changes the result.

ANY = ipaddress.IPv4Network('0.0.0.0/0')
AUTO_PREFIX = 'auto-'


def load_policy(text):
    """Parse YAML, rejecting duplicate keys that YAML would silently drop."""
    try:
        import yaml
    except ImportError:
        raise Refused('python3-yaml is required on the target host')

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        seen = []
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=True)
            require(key not in seen, 'duplicate YAML key %r at line %d'
                    % (key, key_node.start_mark.line + 1))
            seen.append(key)
        return yaml.SafeLoader.construct_mapping(loader, node, deep=True)

    def integer(loader, node):
        require(re.fullmatch(r'0|[1-9][0-9]*', node.value),
                'integer %r at line %d must be plain decimal' % (node.value, node.start_mark.line + 1))
        return int(node.value)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    Loader.add_constructor('tag:yaml.org,2002:int', integer)
    try:
        return yaml.load(text, Loader=Loader)
    except (yaml.YAMLError, TypeError) as error:
        raise Refused('policy is not valid YAML: %s' % str(error).replace('\n', ' ')[:200])


def known_keys(mapping, allowed, where):
    require(isinstance(mapping, dict), where + ' must be a mapping')
    unknown = sorted(str(k) for k in mapping if k not in allowed)
    require(not unknown, '%s has unknown keys: %s' % (where, ', '.join(unknown)))


def items(value, where):
    require(isinstance(value, list) and value, where + ' must be a non-empty list')
    return value


def address(value, where):
    require(isinstance(value, str), '%s: %r is not an IPv4 address' % (where, value))
    try:
        return ipaddress.IPv4Network(str(ipaddress.IPv4Address(value)))
    except ValueError:
        raise Refused('%s: %r is not an IPv4 address' % (where, value))


def cidr(value, where):
    require(isinstance(value, str) and '/' in value, '%s: %r is not an IPv4 CIDR' % (where, value))
    try:
        return ipaddress.IPv4Network(value)
    except ValueError:
        raise Refused('%s: %r is not an IPv4 CIDR' % (where, value))


def parse_policy(policy):
    """Validate the whole policy and return [(id, sources, dests, ports)]."""
    known_keys(policy, ('schema_version', 'default_inbound', 'endpoints', 'services', 'allow'), 'policy')
    require(type(policy.get('schema_version')) is int and policy['schema_version'] == 1,
            'schema_version must be 1')
    require(policy.get('default_inbound') == 'deny', 'default_inbound must be deny')
    require(isinstance(policy.get('endpoints'), dict), 'endpoints must be a mapping')
    require(isinstance(policy.get('services'), dict), 'services must be a mapping')

    endpoints = {'any': [ANY]}
    for name, body in policy['endpoints'].items():
        where = 'endpoint %s' % name
        require(name != 'any', 'endpoint name any is reserved')
        known_keys(body, ('hosts', 'cidrs'), where)
        require(len(body) == 1, where + ' needs exactly one of hosts or cidrs')
        kind, parse = ('hosts', address) if 'hosts' in body else ('cidrs', cidr)
        endpoints[name] = [parse(v, where) for v in items(body[kind], where)]

    services = {}
    for name, body in policy['services'].items():
        where = 'service %s' % name
        known_keys(body, ('tcp', 'udp'), where)
        require(body, where + ' needs tcp or udp')
        ports = []
        for proto in sorted(body):
            for port in items(body[proto], where):
                require(type(port) is int and 0 < port < 65536, where + ': ports must be 1-65535')
                ports.append((proto, port))
        services[name] = ports

    rules, seen = [], set()
    for index, rule in enumerate(items(policy.get('allow'), 'allow')):
        known_keys(rule, ('id', 'description', 'from', 'to', 'services'), 'allow[%d]' % index)
        rule_id = rule.get('id')
        require(isinstance(rule_id, str) and rule_id, 'allow[%d]: id is required' % index)
        require(not rule_id.lower().startswith(AUTO_PREFIX),
                'rule id %s is reserved: ids starting with %s belong to the allows pilot derives '
                'from the inventory and the component contracts' % (rule_id, AUTO_PREFIX))
        require(rule_id not in seen, 'duplicate rule id %s' % rule_id)
        seen.add(rule_id)

        def refs(field, table):
            found = []
            for name in items(rule.get(field), 'rule %s %s' % (rule_id, field)):
                require(isinstance(name, str) and name in table,
                        'rule %s %s: undefined reference %r' % (rule_id, field, name))
                found += table[name]
            return found

        rules.append((rule_id, refs('from', endpoints), refs('to', endpoints),
                      refs('services', services)))
    return rules


def lint(rules):
    """Warn about rules that add nothing beyond the other rules.

    For each (proto, port) the rule's sources x destinations are address boxes;
    the rule is redundant when every box lies inside the union of the boxes the
    other rules declare for that same (proto, port). The union is not a single
    network: two /25 sources from different rules cover a /24.
    """
    def span(net):
        return int(net.network_address), int(net.broadcast_address)

    def covered(box, hits):
        """Is the box inside the union of the hit boxes (all already clipped to it)?"""
        s0, s1, d0, d1 = box
        cuts = sorted({s0, s1 + 1} | {h[0] for h in hits} | {h[1] + 1 for h in hits})
        for lo, hi in zip(cuts, cuts[1:]):
            # Destination intervals of the rules reaching every source in [lo, hi).
            reach = d0
            for start, end in sorted((h[2], h[3]) for h in hits if h[0] <= lo and h[1] >= hi - 1):
                if start > reach:
                    break
                reach = max(reach, end + 1)
            if reach <= d1:
                return False
        return True

    warnings = []
    for rule in rules:
        used, whole = set(), True
        for port in sorted(set(rule[3])):
            others = [(o[0],) + span(s) + span(d)
                      for o in rules if o is not rule and port in o[3]
                      for s in o[1] for d in o[2]]
            for src in rule[1]:
                for dst in rule[2]:
                    box = span(src) + span(dst)
                    hits = [(i, max(a, box[0]), min(b, box[1]), max(c, box[2]), min(e, box[3]))
                            for i, a, b, c, e in others
                            if a <= box[1] and b >= box[0] and c <= box[3] and e >= box[2]]
                    if not covered(box, [h[1:] for h in hits]):
                        whole = False
                        break
                    used.update(h[0] for h in hits)
                if not whole:
                    break
            if not whole:
                break
        if whole:
            warnings.append('rule %s is fully covered by: %s' % (rule[0], ', '.join(sorted(used))))
    return warnings


def compile_policy(policy, local, bridges=(), derived=()):
    """This host's inbound allows: one entry per (rule, source, declared destination, port).

    The destination is the endpoint as written, so a CIDR endpoint survives an
    address change inside it. derived are the (id, source, dest, proto, port)
    entries auto_rules made from the inventory; they join the policy's by union.
    """
    mine = [ipaddress.IPv4Address(a) for a in local]
    compiled = set(derived)
    for rule_id, sources, dests, ports in parse_policy(policy):
        for dest in {n for n in dests if any(a in n for a in mine)}:
            compiled.update((rule_id, str(src), str(dest), proto, port)
                            for src in sources for proto, port in ports)
    keys = ('id', 'source', 'dest', 'proto', 'port')
    return {'rules': [dict(zip(keys, r)) for r in sorted(compiled)], 'bridges': sorted(bridges)}


# ---- allows derived from the inventory ------------------------------------
# docs/verification/host-firewall.md section 1.8. The playbook hands over what
# only the inventory knows (which hosts hold which role, their source addresses,
# the port variables set for this host) next to the flow table generated from the
# contracts; everything is validated and computed here, before any change.

AUTO_AUDIENCES = ('peers', 'users', 'peers-and-users')
AUTO_PREFIX_RE = re.compile(r'auto-[A-Za-z0-9][A-Za-z0-9._-]*')
MAX_AUTO_LISTED = 20


def source_address(host, value):
    """The one IPv4 address other hosts reach this host from, or a refusal naming the host.

    The inventory name is never resolved: a rule that depends on DNS at apply time
    is not a rule anyone reviewed. host_firewall_source_address wins over ansible_host.
    """
    hint = ('set host_firewall_source_address to the single IPv4 address %s is reached from '
            '(it wins over ansible_host)' % host)
    require(isinstance(value, str) and value.strip(),
            'host %s has no usable source address: neither host_firewall_source_address nor ansible_host '
            'is set; %s' % (host, hint))
    try:
        found = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise Refused('host %s has no usable source address: %r is not an IPv4 address (a name, an IPv6 '
                      'address or a network is not accepted); %s' % (host, value.strip()[:80], hint))
    require(not (found.is_loopback or found.is_unspecified or found.is_multicast
                 or found == ipaddress.IPv4Address('255.255.255.255')),
            'host %s has no usable source address: %s is not an address other hosts connect from; %s'
            % (host, found, hint))
    return found


def auto_port(flow, values):
    """The port a flow listens on: the port variable when this host sets one, else the contract's."""
    var = flow.get('port_var')
    value = values.get(var) if var else None
    if value is None or value == '':
        return flow['port']
    ok = (type(value) is int and not isinstance(value, bool)) or \
        (isinstance(value, str) and re.fullmatch(r'[1-9][0-9]*', value.strip()) is not None)
    require(ok and 0 < int(value) < 65536,
            '%s: %s is %r, not a port from 1 to 65535' % (flow['id'], var, value if ok else str(value)[:40]))
    return int(value)


def check_auto(auto):
    """Validate the inventory-derived input; return it unchanged.

    hosts is [[name, address]] once per host; members maps a role to indexes into it,
    so a host that holds several roles is written down once.
    """
    known_keys(auto, ('self', 'flows', 'hosts', 'members', 'ports'), 'inventory data')
    require(isinstance(auto['self'], str) and auto['self'], 'inventory data: self must be a host name')
    require(isinstance(auto.get('hosts'), list) and all(
        isinstance(h, list) and len(h) == 2 and isinstance(h[0], str) and h[0] for h in auto['hosts']),
        'inventory data: hosts must be a list of [name, address]')
    require(isinstance(auto.get('members'), dict), 'inventory data: members must be a mapping')
    require(isinstance(auto.get('ports'), dict), 'inventory data: ports must be a mapping')
    require(isinstance(auto.get('flows'), list), 'inventory data: flows must be a list')
    for role, indexes in auto['members'].items():
        require(isinstance(indexes, list) and all(
            type(i) is int and 0 <= i < len(auto['hosts']) for i in indexes),
            'inventory data: members of %s must be indexes into hosts' % role)
    seen = set()
    for flow in auto['flows']:
        known_keys(flow, ('id', 'proto', 'port', 'port_var', 'audience', 'consumers'), 'flow')
        require(isinstance(flow.get('id'), str) and AUTO_PREFIX_RE.fullmatch(flow['id']),
                'flow id %r is not auto-<component>.<endpoint>' % flow.get('id'))
        require(flow['id'] not in seen, 'flow %s is listed twice' % flow['id'])
        seen.add(flow['id'])
        require(flow.get('proto') in ('tcp', 'udp'), 'flow %s: proto must be tcp or udp' % flow['id'])
        require(type(flow.get('port')) is int and 0 < flow['port'] < 65536,
                'flow %s: port must be 1-65535' % flow['id'])
        require(flow.get('audience') in AUTO_AUDIENCES, 'flow %s: audience must be one of %s'
                % (flow['id'], ', '.join(AUTO_AUDIENCES)))
        require(isinstance(flow.get('port_var', ''), str), 'flow %s: port_var must be a variable name' % flow['id'])
        require(isinstance(flow.get('consumers'), list), 'flow %s: consumers must be a list' % flow['id'])
        for consumer in flow['consumers']:
            known_keys(consumer, ('roles', 'first_non_empty'), 'flow %s consumer' % flow['id'])
            require(isinstance(consumer.get('roles'), list) and consumer['roles']
                    and all(isinstance(r, str) and r for r in consumer['roles']),
                    'flow %s: a consumer needs a non-empty list of roles' % flow['id'])
    return auto


def consumer_hosts(consumer, members):
    """The host indexes a consumer runs on: the union of its roles, or the first role that has hosts."""
    if consumer.get('first_non_empty') is True:
        for role in consumer['roles']:
            if members.get(role):
                return list(members[role])
        return []
    return [i for role in consumer['roles'] for i in members.get(role, [])]


def auto_rules(auto, local):
    """The derived allows for this host: ({(id, source, dest, proto, port)}, {id: port}).

    One allow per (flow, collapsed source network) with any local address as the
    destination: the contract says which port a component serves, not which of the
    host's addresses it answers on. The host never allows itself. An address two
    hosts share is one source.
    """
    auto = check_auto(auto)
    mine = {ipaddress.IPv4Address(a) for a in local}
    compiled, ports = set(), {}
    for flow in auto['flows']:
        port = ports[flow['id']] = auto_port(flow, auto['ports'])
        indexes = sorted({i for c in flow['consumers'] for i in consumer_hosts(c, auto['members'])})
        sources = set()
        for name, value in (auto['hosts'][i] for i in indexes):
            if name != auto['self']:
                sources.add(source_address(name, value))
        networks = [ipaddress.IPv4Network(str(a)) for a in sorted(sources - mine)]
        for net in ipaddress.collapse_addresses(networks):
            compiled.add((flow['id'], str(net), str(ANY), flow['proto'], port))
    return compiled, ports


def users_report(auto, ruleset):
    """(warnings, notes) about endpoints people connect to that the operator's rules open for nobody.

    audience users has no component source, so no derived allow exists for it: without an operator
    rule the endpoint is closed to everyone, a warning on every plan.

    audience peers-and-users is open for its components when a consuming host exists (the derived
    allows), which is a note, not a warning: the endpoint is reachable, and whether people connect
    as well is the operator's knowledge. It is still said in the preview, in words that cannot be
    mistaken for "nobody can reach it": only components can reach it, no operator rule allows
    users. With no consuming host in the inventory nothing opens it and it is the warning.

    Neither ever fails a run.
    """
    opened = {(r['proto'], r['port']) for r in operator_rules(ruleset)}
    derived = collections.Counter(r['id'] for r in ruleset['rules'] if r['id'].startswith(AUTO_PREFIX))
    warnings, notes = [], []
    for flow in auto['flows']:
        if flow['audience'] not in ('users', 'peers-and-users'):
            continue
        port = auto_port(flow, auto['ports'])
        if (flow['proto'], port) in opened:
            continue
        label = 'endpoint %s (%s/%d)' % (flow['id'], flow['proto'], port)
        if flow['audience'] == 'users':
            warnings.append('%s is for users, but no rule in the policy allows it from any source; '
                            'add an allow rule for the addresses people connect from' % label)
        elif derived[flow['id']]:
            notes.append('%s: only components can reach it (%d source network(s) allowed by the derived rules); '
                         'no operator rule allows users' % (label, derived[flow['id']]))
        else:
            warnings.append('%s is for components and users, but no host holds a consuming role and no rule in '
                            'the policy allows it: nobody can reach it' % label)
    return warnings, notes


def auto_diff(previous, desired):
    """What the derived allows gain and lose against the confirmed ruleset (capped; counts are exact)."""
    def keyed(ruleset):
        return {(r['id'], r['source'], r['proto'], r['port'])
                for r in (ruleset or {'rules': []})['rules'] if r['id'].startswith(AUTO_PREFIX)}
    before, after = keyed(previous), keyed(desired)

    def show(entries):
        return ['%s %s %s/%d' % (i, src, proto, port) for i, src, proto, port in sorted(entries)[:MAX_AUTO_LISTED]]
    return {'count': len(after),
            'added_count': len(after - before), 'removed_count': len(before - after),
            'added': show(after - before), 'removed': show(before - after)}


def operator_rules(ruleset):
    """The rules the operator wrote: the ones whose id does not start with auto-."""
    return [r for r in ruleset['rules'] if not r['id'].startswith(AUTO_PREFIX)]


def management_rules(ruleset, client, server, port):
    """The operator rules that allow the live SSH session, whatever the derived allows say."""
    src = ipaddress.ip_address(client)
    require(src.version == 4, 'the management SSH session is not IPv4: %s' % client)
    return [rule for rule in operator_rules(ruleset)
            if (rule['proto'], rule['port']) == ('tcp', port)
            and src in ipaddress.ip_network(rule['source'])
            and ipaddress.ip_address(server) in ipaddress.ip_network(rule['dest'])]


def check_management_path(ruleset, client, server, port):
    """An explicit allow written by the operator must cover the live SSH session.

    The allows pilot derives from the inventory never count: they are not what the
    operator reviewed, and an SSH port among them (a component that serves SSH
    to its users, say) must not make a policy without the management rule pass.
    """
    found = management_rules(ruleset, client, server, port)
    if found:
        return found[0]['id']
    raise Refused('no rule explicitly allows the management SSH session %s -> %s tcp/%d; '
                  'add an allow rule to the policy before applying' % (client, server, port))


def still_allowed(previous, desired):
    """For each removed rule id, the remaining rules that still allow its traffic."""
    if previous is None or desired is None:
        return {}
    kept = {r['id'] for r in desired['rules']}
    report = {}
    for old in previous['rules']:
        if old['id'] in kept:
            continue
        report.setdefault(old['id'], set()).update(
            new['id'] for new in desired['rules']
            if (new['proto'], new['port']) == (old['proto'], old['port'])
            and ipaddress.ip_network(old['dest']).overlaps(ipaddress.ip_network(new['dest']))
            and ipaddress.ip_network(old['source']).overlaps(ipaddress.ip_network(new['source'])))
    return {k: sorted(v) for k, v in report.items() if v}


def chain_rules(ruleset, chain):
    docker = chain == 'PILOT-FW-DOCKER'
    out = ['-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN']
    if not docker:
        out.append('-i lo -j RETURN')
    out += ['-i %s -j RETURN' % bridge for bridge in ruleset['bridges']]
    for src, dst, proto, port in sorted({(r['source'], r['dest'], r['proto'], r['port'])
                                         for r in ruleset['rules']}):
        source = '' if src == '0.0.0.0/0' else '-s %s ' % src
        # An endpoint that is any address says nothing about the destination: iptables
        # prints no -d for 0.0.0.0/0 either, so the rule is written the way it reads back.
        if docker:
            # Published ports are DNATed before FORWARD: match the original pair.
            dest = '' if dst == '0.0.0.0/0' else '--ctorigdst %s ' % dst
            out.append('%s-p %s -m conntrack --ctstate DNAT %s--ctorigdstport %d -j RETURN'
                       % (source, proto, dest, port))
        else:
            dest = '' if dst == '0.0.0.0/0' else '-d %s ' % dst
            out.append('%s%s-p %s -m %s --dport %d -j ACCEPT' % (source, dest, proto, proto, port))
    if docker:
        out.append('-m conntrack --ctstate DNAT -j DROP')
    else:
        # Only ping: ICMP errors about live connections are already RELATED.
        out += ['-p icmp -m icmp --icmp-type 8 -j ACCEPT', '-p udp -m udp --sport 67 --dport 68 -j ACCEPT', '-j DROP']
    return out


# ---- kernel ----------------------------------------------------------------

def run(*argv, **kwargs):
    result = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    require(result.returncode == 0, '%s failed: %s' % (' '.join(argv[:4]), result.stderr.strip()[:300]))
    return result.stdout


def probe(*argv):
    """Best effort for things that are not the firewall (systemd); never for iptables."""
    return subprocess.run(argv, capture_output=True, text=True).returncode == 0


def filter_table():
    """The one place pilot reads the firewall: {chain: ['-A <chain> ...', ...]}.

    The whole filter table is read at once and parsed strictly. A failed read, a
    line pilot cannot read (iptables-nft prints a comment line and an incomplete
    table when the filter table holds base chains it cannot represent) or a table
    without INPUT is refused: what exists, where it is hooked and what it holds
    are derived only from a read that succeeded, never from a failed query.
    """
    table = {}
    for line in run('iptables', '-w', '-S').splitlines():
        policy = re.fullmatch(r'-P (\S+) (?:ACCEPT|DROP)', line)
        declared = re.fullmatch(r'-N (\S+)', line)
        rule = re.fullmatch(r'-A (\S+)(?: .*)?', line)  # a rule with no match and no target is just -A CHAIN
        if policy or declared:
            table[(policy or declared).group(1)] = []
        else:
            require(rule and rule.group(1) in table,
                    'iptables printed a line pilot cannot read, so the table may be incomplete: %r'
                    % line[:100])
            table[rule.group(1)].append(line)
    require('INPUT' in table, 'iptables does not list the INPUT chain; refusing to change the firewall')
    return table


def hook_positions(table, chain, parent):
    """1-based positions among the parent's rules where it jumps to chain; [] without a parent."""
    return [n for n, rule in enumerate(table.get(parent, []), 1) if rule == '-A %s -j %s' % (parent, chain)]


def live(table=None):
    """What the kernel holds for pilot: each chain's rules and where its parent hooks it.

    positions are 1-based among the parent's rules; [] is a chain that exists but
    is not hooked (for example released from the console, or its parent is gone).
    """
    table = filter_table() if table is None else table
    return {chain: {'rules': ['-N ' + chain] + table[chain],
                    'positions': hook_positions(table, chain, parent)}
            for chain, parent in CHAINS if chain in table}


def unhook(table, chain, parent):
    for _ in hook_positions(table, chain, parent):
        run('iptables', '-w', '-D', parent, '-j', chain)


def install(ruleset):
    """Make the kernel match ruleset; None removes everything pilot owns."""
    table = filter_table()
    for chain, parent in CHAINS:
        if ruleset is None or parent not in table:
            unhook(table, chain, parent)
            if chain in table:
                run('iptables', '-w', '-F', chain)
                run('iptables', '-w', '-X', chain)
            continue
        # --noflush + declaring the chain replaces only that chain, atomically.
        body = ['*filter', ':%s - [0:0]' % chain]
        body += ['-A %s %s' % (chain, rule) for rule in chain_rules(ruleset, chain)]
        run('iptables-restore', '-w', '--noflush', input='\n'.join(body + ['COMMIT', '']))
        unhook(table, chain, parent)
        run('iptables', '-w', '-I', parent, '1', '-j', chain)


def verify_installed(ruleset):
    """Read the kernel back and require what install() was meant to leave; returns the table."""
    table = filter_table()
    for chain, parent in CHAINS:
        hooks = hook_positions(table, chain, parent)
        if ruleset is None or parent not in table:
            require(chain not in table and not hooks,
                    'chain %s is still present or hooked after removal' % chain)
            continue
        require(chain in table, 'chain %s is missing after the change' % chain)
        require(hooks == [1], 'chain %s is hooked at %s, expected once at the first position' % (chain, hooks))
        want = chain_rules(ruleset, chain)
        require(len(table[chain]) == len(want) and table[chain][-1] == '-A %s %s' % (chain, want[-1]),
                'chain %s does not hold the %d rules just installed, ending in its drop' % (chain, len(want)))
    return table


def snapshot():
    """The pilot chains the kernel holds now, as iptables prints them, and how each is hooked."""
    return live()


def verify_lines(chains):
    """Shell run last by every replay: read the table once, and say honestly if it is not as saved."""
    lines = ['table=$(iptables -w -S) || status=1',
             "printf '%s\\n' \"$table\" | grep -Eq '^-P INPUT (ACCEPT|DROP)$' || status=1",
             "if printf '%s\\n' \"$table\" | grep -qv -E '^-[PNA] '; then status=1; fi"]
    for chain, parent in CHAINS:
        saved = chains.get(chain)
        declared = "printf '%%s\\n' \"$table\" | grep -qx -- '-N %s'" % chain
        hooks = "$(printf '%%s\\n' \"$table\" | grep -c -x -- '-A %s -j %s')" % (parent, chain)
        if saved is None:
            lines += ['if %s; then status=1; fi' % declared,
                      '[ "%s" = 0 ] || status=1' % hooks]
            continue
        rules = sum(1 for r in saved['rules'] if r.startswith('-A '))
        lines += ['%s || status=1' % declared,
                  '[ "$(printf \'%%s\\n\' "$table" | grep -Ec -- \'^-A %s( |$)\')" = %d ] || status=1' % (chain, rules),
                  '[ "%s" = %d ] || status=1' % (hooks, len(saved['positions']))]
    return lines


def replay_script(chains):
    """Shell that puts back these chains, each hooked where it was (or not at all).

    Rollback and boot run this text and never recompile the policy, so a bug in
    the compiler being rolled back cannot break the way back. Every chain is
    attempted whatever happened to the others (INPUT never depends on Docker). A
    chain that was not hooked stays unhooked; one that cannot be hooked is removed
    again. Nothing here asks "does the chain exist" before acting: the script ends
    by reading the whole table once, and status is 1 unless that read succeeds and
    matches what was saved, so a failed query can never look like success.
    """
    lines = ['status=0']
    for chain, parent in CHAINS:
        unhook = 'while iptables -w -D %s -j %s 2>/dev/null; do :; done' % (parent, chain)
        lines.append(unhook)
        saved = chains.get(chain)
        if saved is None:
            lines += ['iptables -w -F %s 2>/dev/null' % chain, 'iptables -w -X %s 2>/dev/null' % chain]
            continue
        body = [':%s - [0:0]' % chain] + [r for r in saved['rules'] if r.startswith('-A ')]
        lines += ["if iptables-restore -w --noflush <<'PILOT_RULES'", '*filter'] + body
        lines += ['COMMIT', 'PILOT_RULES', 'then', '    hooked=1']
        lines += ['    iptables -w -I %s %d -j %s || iptables -w -A %s -j %s || hooked=0'
                  % (parent, position, chain, parent, chain) for position in saved['positions']]
        lines += ['    if [ "$hooked" = 0 ]; then',
                  '        status=1',
                  '        ' + unhook,
                  '        iptables -w -F %s 2>/dev/null; iptables -w -X %s 2>/dev/null' % (chain, chain),
                  '    fi', 'else', '    status=1', 'fi']
    return '\n'.join(lines + verify_lines(chains)) + '\n'


def as_script(body):
    return body + 'exit $status\n'


# ---- state -----------------------------------------------------------------
# STATE/v.<id>/ holds everything about one change: rollback.sh and pending.json
# (written by apply, never changed), boot.sh and committed.json (written by
# confirm before the switch). STATE/current names the confirmed version and is
# the only thing boot and plan believe; STATE/pending names a change waiting for
# confirmation (a pending that names the current version is not pending).
# Everything reaches disk through the few primitives below, each of which makes
# what it did durable before returning, so a crash or a full disk at any point
# leaves either the old version or the new one, never a mixture.

VERSION = re.compile(r'v\.[0-9a-f]{16}')


def path(*names):
    return os.path.join(STATE_DIR, *names)


def version(change_id):
    return 'v.' + change_id


def fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_state_dir():
    """The state directory exists, and so does every directory entry leading to it, durably."""
    top = os.path.abspath(STATE_DIR)
    missing = []
    while not os.path.isdir(top):
        missing.append(top)
        top = os.path.dirname(top)
    for directory in reversed(missing):
        os.mkdir(directory, 0o700 if directory == os.path.abspath(STATE_DIR) else 0o755)
    top = os.path.abspath(STATE_DIR)
    while True:
        parent = os.path.dirname(top)
        fsync_dir(parent)
        if parent == top:
            return
        top = parent


def make_version(change_id):
    directory = path(version(change_id))
    os.mkdir(directory, 0o700)
    fsync_dir(STATE_DIR)
    return directory


def put(directory, name, text):
    """The file under its final name complete and durable, or not at all."""
    temporary = os.path.join(directory, name + '.tmp')
    with open(temporary, 'w') as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, os.path.join(directory, name))
    fsync_dir(directory)


def pointed(name):
    """The change id a state link names; None when there is no link."""
    try:
        target = os.readlink(path(name))
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        target = '(not a link)'
    require(VERSION.fullmatch(target), 'state link %s points to %r' % (name, target[:40]))
    return target[2:]


def point(name, change_id):
    """Atomically make the link name an existing version's, durably."""
    link = path(name + '.new')
    try:
        os.unlink(link)
    except FileNotFoundError:
        pass
    os.symlink(version(change_id), link)
    os.replace(link, path(name))
    fsync_dir(STATE_DIR)


def unpoint(name):
    try:
        os.unlink(path(name))
    except FileNotFoundError:
        return
    fsync_dir(STATE_DIR)


def gc():
    """Delete what no link names: old versions and half-made links. Runs under the lock."""
    keep = {version(c) for c in (pointed('current'), pointed('pending')) if c}
    removed = False
    for name in sorted(os.listdir(STATE_DIR)):
        if name in ('current.new', 'pending.new') or (VERSION.fullmatch(name) and name not in keep):
            target = path(name)
            if os.path.isdir(target) and not os.path.islink(target):
                shutil.rmtree(target)
            else:
                os.unlink(target)
            removed = True
    if removed:
        fsync_dir(STATE_DIR)


def read(change_id, name):
    with open(path(version(change_id), name)) as handle:
        return handle.read()


def confirmed():
    """(change id, committed data) of the confirmed version; data is None for nothing or absent."""
    change = pointed('current')
    if change is None:
        return None, None
    data = json.loads(read(change, 'committed.json'))
    return change, (None if data['ruleset'] is None else data)


def pending():
    """The change waiting for confirmation, or None."""
    change = pointed('pending')
    if change is None or change == pointed('current'):
        return None
    return dict(json.loads(read(change, 'pending.json')), change_id=change)


def converged(ruleset, committed, table, change=None):
    """True when the confirmed ruleset equals the desired one and is still live.

    committed and change come from one read of `current`, so boot.sh is the file
    that belongs to committed.
    """
    if ruleset is None:
        return committed is None and not live(table)
    if committed is None or committed['ruleset'] != ruleset:
        return False
    try:
        if read(change, 'boot.sh') != as_script(replay_script(committed['live'])):
            return False
    except FileNotFoundError:
        return False
    # A chain whose parent is gone is not expected (install drops it); one the
    # confirmed state still lists is stale, and applying again rewrites boot.sh.
    expected = {c for c, parent in CHAINS if parent in table}
    now = live(table)
    return set(now) == expected and set(committed['live']) == expected and all(
        now[c]['positions'] == [1] and now[c]['rules'] == committed['live'][c]['rules']
        for c in expected)


# ---- session identity ------------------------------------------------------

def proc_stat(pid):
    with open('%s/%d/stat' % (PROC, pid)) as handle:
        data = handle.read()
    fields = data[data.rindex(')') + 2:].split()
    comm = data[data.index('(') + 1:data.rindex(')')]
    return comm, int(fields[1]), int(fields[19])


def ssh_session():
    """(client ip, server ip, server port, sshd start tick of this session)."""
    pid, connection, started = os.getpid(), None, None
    while pid > 1:
        comm, parent, start = proc_stat(pid)
        if connection is None:
            try:
                with open('%s/%d/environ' % (PROC, pid), 'rb') as handle:
                    for entry in handle.read().split(b'\0'):
                        if entry.startswith(b'SSH_CONNECTION='):
                            connection = entry.split(b'=', 1)[1].decode().split()
            except OSError:
                pass
        if started is None and comm.startswith('sshd'):
            started = start
        pid = parent
    require(connection and len(connection) == 4 and started is not None,
            'not running inside an SSH session; refusing to change the firewall')
    return connection[0], connection[2], int(connection[3]), started


def now_ticks():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf('SC_CLK_TCK'))


# ---- actions ---------------------------------------------------------------

def address_table():
    """[(interface, address, dynamic)] for every non-loopback IPv4 address."""
    return [(link.get('ifname'), info['local'], bool(info.get('dynamic')))
            for link in json.loads(run('ip', '-j', '-4', 'address', 'show'))
            for info in link.get('addr_info', []) if info.get('local') and link.get('ifname') != 'lo']


def local_addresses():
    return [address for _, address, _ in address_table()]


def docker_bridges():
    """Only Docker's own naming: a physical br-lan or br-ex must stay filtered."""
    return [link['ifname'] for link in json.loads(run('ip', '-j', 'link', 'show', 'type', 'bridge'))
            if re.fullmatch(r'docker0|br-[0-9a-f]{12}', link.get('ifname', ''))]


def ufw_active():
    if not shutil.which('ufw'):
        return False
    lines = run('ufw', 'status', env=dict(os.environ, LC_ALL='C')).splitlines()
    first = lines[0] if lines else ''
    require(first in ('Status: active', 'Status: inactive'),
            'ufw status did not start with Status: active or Status: inactive: %r' % first[:80])
    return first == 'Status: active'


def check_ufw(request):
    """Pilot's chain drops before ufw's allows are reached: make that a decision."""
    if request['state'] == 'present' and request.get('allow_ufw') is not True and ufw_active():
        raise Refused('ufw is active: its allow rules would stop taking effect while ufw status '
                      'still lists them; disable ufw, or set host_firewall_allow_ufw=true '
                      'after putting every needed service in the policy')


def desired(request):
    """(ruleset or None when absent, warnings).

    The allows derived from the inventory (request['auto']) are computed before the
    policy is compiled and joined to it by union; the warnings about what the
    operator's own rules leave closed look at the policy's rules alone.
    """
    if request['state'] == 'absent':
        return None, []
    policy = load_policy(base64.b64decode(request['policy_b64']).decode('utf-8'))
    local = local_addresses()
    auto = request.get('auto')
    derived = auto_rules(auto, local)[0] if auto is not None else set()
    ruleset = compile_policy(policy, local, docker_bridges(), derived)
    warnings = lint(parse_policy(policy))
    if auto is not None:
        warnings = warnings + users_report(auto, ruleset)[0]
    return ruleset, warnings


def check_change_allowed(request):
    """Every refusal `apply` used to make by itself, so a preview and every host's plan make it too.

    Read-only, and the same code `apply` runs (through `plan`, under the state lock, before
    anything is touched): a value or a state that would stop the change is found by the plan of
    the first play, not when the host's turn comes. What stays out of plan, and why:
    - confirm: a pending change with this id and a session opened after it exist only once apply
      has run, and the new session is what proves the policy still lets SSH in (the plan checked
      the old one); confirm re-checks the management path with it
    - apply's own checks after the install (verify_installed): they read what the kernel holds
      after the change, which does not exist before it
    - restore (boot): the management address still being local is a fact about the next boot
    """
    seconds = request.get('rollback_seconds')
    require(type(seconds) is int and 30 <= seconds <= 900, 'rollback_seconds must be 30-900')
    require(pending() is None, 'an unconfirmed change is pending; wait for it to be rolled back')


def plan(request):
    client, server, port, _ = ssh_session()
    check_change_allowed(request)
    check_ufw(request)
    table = filter_table()  # a firewall that cannot be read is not "converged"
    ruleset, warnings = desired(request)
    if ruleset is not None:
        check_management_path(ruleset, client, server, port)
    notes = []
    if ruleset is not None and request.get('auto') is not None:
        notes = users_report(request['auto'], ruleset)[1]
    change, committed = confirmed()
    if ruleset is not None and any(a == server and dynamic for _, a, dynamic in address_table()):
        warnings = warnings + [
            'management address %s is dynamic (DHCP): if it changes, rules naming it no longer match; '
            'use a cidrs endpoint or a static address' % server]
    return {'changed': not converged(ruleset, committed, table, change),
            'management': '%s -> %s tcp/%d' % (client, server, port),
            'rules': [] if ruleset is None else chain_rules(ruleset, 'PILOT-FW-IN'),
            'auto_rules': auto_diff(committed and committed['ruleset'], ruleset),
            'warnings': warnings,
            'notes': notes,
            'removed_but_still_allowed': still_allowed(committed and committed['ruleset'], ruleset)}


def apply(request):
    # plan() makes every refusal that does not need a change to have happened (check_change_allowed
    # included), here under the state lock: apply refuses nothing of its own before it touches anything.
    result = plan(request)
    if not result['changed']:
        return result
    seconds = request['rollback_seconds']
    ruleset = desired(request)[0]
    gc()
    change_id = os.urandom(8).hex()
    way_back = replay_script(snapshot())
    directory = make_version(change_id)
    mine = version(change_id)
    put(directory, 'rollback.sh', "\n".join([
        '#!/bin/sh',
        'exec 9>%s' % path('lock'),
        'flock 9',
        # Confirmed: the one effective point names this change; never undo it.
        '[ "$(readlink %s 2>/dev/null)" = %s ] && exit 0' % (path('current'), mine),
        # Gone or another change: rolled back or superseded. Unreadable proves nothing: roll back.
        'if [ -L %s ] || [ -e %s ]; then' % (path('pending'), path('pending')),
        '    waiting=$(readlink %s 2>/dev/null) || waiting=unreadable' % path('pending'),
        '    [ "$waiting" = unreadable ] || [ "$waiting" = %s ] || exit 0' % mine,
        'else exit 0; fi',
        way_back + 'rm -f %s' % path('pending'),
        'exit $status', '']))
    put(directory, 'pending.json', json.dumps({'ruleset': ruleset, 'applied': now_ticks()}, sort_keys=True))
    # A stale unit from an earlier rollback would make systemd-run refuse.
    probe('systemctl', 'reset-failed', TIMER_UNIT + '.service')
    try:
        point('pending', change_id)
        # Armed before the first change: recovery does not need the controller.
        run('systemd-run', '--unit=' + TIMER_UNIT, '--on-active=%d' % seconds,
            '--timer-property=AccuracySec=1s', '/bin/sh', os.path.join(directory, 'rollback.sh'))
    except BaseException:
        unpoint('pending')
        raise
    try:
        install(ruleset)
        verify_installed(ruleset)
    except Refused:
        run('/bin/sh', '-c', as_script(way_back))
        disarm()
        unpoint('pending')
        raise
    result.update(change_id=change_id)
    return result


def disarm():
    """Stop the timer. Best effort: a timer that still fires finds `current` on its change and does nothing."""
    probe('systemctl', 'stop', TIMER_UNIT + '.timer')


def confirm(change_id):
    waiting = pending()
    require(waiting is not None and waiting['change_id'] == change_id,
            'there is no pending change to confirm: it was already rolled back')
    client, server, port, started = ssh_session()
    require(started > waiting['applied'],
            'this SSH session was opened before the change; only a new connection proves access')
    ruleset = waiting['ruleset']
    if ruleset is not None:
        check_management_path(ruleset, client, server, port)
    table = verify_installed(ruleset)  # a refusal leaves the change pending for the timer
    directory = path(version(change_id))
    chains = {}
    if ruleset is not None:
        chains = live(table)
        put(directory, 'boot.sh', as_script(replay_script(chains)))
    put(directory, 'committed.json',
        json.dumps({'ruleset': ruleset, 'live': chains, 'server': server}, sort_keys=True))
    point('current', change_id)  # confirmed: boot and the timer now see the new version
    result = {'changed': True, 'confirmed': True}
    # From here on nothing may report the change as unconfirmed; what fails now is only housekeeping,
    # each part on its own, and the answer says what was left undone.
    left = []
    for cleanup, arguments in ((unpoint, ('pending',)), (gc, ()), (disarm, ())):
        try:
            cleanup(*arguments)
        except (OSError, Refused) as error:
            left.append('%s: %s' % (cleanup.__name__, str(error)[:100]))
    if left:
        result['cleanup_error'] = '; '.join(left)
    return result


def restore():
    """Boot: only the confirmed version comes back; an unconfirmed change is dropped."""
    unpoint('pending')
    change, committed = confirmed()
    if committed is None:
        return {'changed': False}
    # Fail open: rules written for an address this host no longer has would
    # lock everyone out with no timer to undo it.
    require(committed['server'] in local_addresses(),
            'management address %s is gone; confirmed rules were not restored' % committed['server'])
    run('/bin/sh', path(version(change), 'boot.sh'))
    return {'changed': True}


def locked(function, *args):
    """Run a state-changing action under the state lock, with the state directory durably in place."""
    ensure_state_dir()
    with open(path('lock'), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return function(*args)


def main(argv):
    action = argv[1]
    if action == 'plan':
        # Read only, and usable before the helper or its state exists.
        result = plan(json.loads(base64.b64decode(argv[2])))
    elif action == 'apply':
        result = locked(apply, json.load(sys.stdin))
    elif action == 'confirm':
        result = locked(confirm, sys.stdin.read().strip())
    elif action == 'restore':
        result = locked(restore)
    else:
        raise Refused('unknown action: ' + action)
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        main(sys.argv)
    except Refused as error:
        print(json.dumps({'error': str(error)}))
        sys.exit(2)

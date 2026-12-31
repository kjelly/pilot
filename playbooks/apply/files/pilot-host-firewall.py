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
AUTO_SCOPES = ('role', 'operator', 'group-input', 'login-probe-targets')
AUTO_PREFIX_RE = re.compile(r'auto-[A-Za-z0-9][A-Za-z0-9._-]*')
MAX_AUTO_LISTED = 20

# docs/verification/host-firewall.md section 1.8, "an explicit value is not unset": of every
# inventory value the helper reads, only an absent key, null and "" mean "unset" (a condition
# declared unsetWhen undefined: only an absent key). Anything else of the wrong type or form is
# refused by name before any change; nothing here coerces a value the way a consumer playbook's
# `default(x, true) | int` or `| bool` would, because that is how false, 0 or [] became "unset".


def shown(value):
    return repr(value)[:60]


def is_unset(present, value, mode='empty'):
    """mode empty: absent, null or ''; mode undefined: only an absent key."""
    if not present:
        return True
    return mode == 'empty' and (value is None or (isinstance(value, str) and value == ''))


def strict_int(value, what, low, high):
    """An integer from low to high: a JSON/YAML number, an integer-valued float, or plain decimal text."""
    number = None
    if isinstance(value, bool):
        pass
    elif isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():  # ansible-inventory --list writes 22.0
        number = int(value)
    elif isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]*', value):  # no strip: ' 22 ' is refused
        number = int(value)
    require(number is not None, '%s is %s %s, not an integer from %d to %d'
            % (what, type(value).__name__, shown(value), low, high))
    require(low <= number <= high, '%s is %d, not an integer from %d to %d' % (what, number, low, high))
    return number


BOOL_TRUE, BOOL_FALSE = ('true', 'yes', 'on', '1'), ('false', 'no', 'off', '0')


def strict_bool(value, what):
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in BOOL_TRUE + BOOL_FALSE:
        return value.lower() in BOOL_TRUE
    raise Refused('%s is %s %s, not a boolean (true/false/yes/no/on/off/1/0)'
                  % (what, type(value).__name__, shown(value)))


def source_address(host, given):
    """The one IPv4 address other hosts reach this host from, or a refusal naming the host.

    given is what the inventory defines of the host's host_firewall_source_address and ansible_host.
    The inventory name is never resolved: a rule that depends on DNS at apply time is not a rule
    anyone reviewed. host_firewall_source_address wins over ansible_host, but only while it is
    unset ("" or null mean unset): an override that is set and unusable (false, 0, a list,
    whitespace, a number) is refused, never replaced by ansible_host.
    """
    hint = ('set host_firewall_source_address to the single IPv4 address %s is reached from '
            '(it wins over ansible_host)' % host)
    key = None
    for candidate in ('host_firewall_source_address', 'ansible_host'):
        if not is_unset(candidate in given, given.get(candidate)):
            key = candidate
            break
    require(key is not None, 'host %s has no usable source address: neither host_firewall_source_address '
            'nor ansible_host is set; %s' % (host, hint))
    value = given[key]
    require(isinstance(value, str),
            'host %s has no usable source address: %s is %s %s, not an IPv4 address; leave '
            'host_firewall_source_address unset or "" to use ansible_host; %s'
            % (host, key, type(value).__name__, shown(value), hint))
    try:
        found = ipaddress.IPv4Address(value)  # no strip: surrounding whitespace is refused
    except ValueError:
        raise Refused('host %s has no usable source address: %s %r is not an IPv4 address (a name, an IPv6 '
                      'address or a network is not accepted); %s' % (host, key, value[:80], hint))
    require(not (found.is_loopback or found.is_unspecified or found.is_multicast
                 or found == ipaddress.IPv4Address('255.255.255.255')),
            'host %s has no usable source address: %s %s is not an address other hosts connect from; %s'
            % (host, key, found, hint))
    return found


def auto_port(flow, values):
    """The port a flow listens on: the port variable when this host sets one, else the contract's."""
    var = flow.get('port_var')
    if not var or is_unset(var in values, values.get(var)):
        return flow['port']
    return strict_int(values[var], '%s: %s' % (flow['id'], var), 1, 65535)


CONDITION_OPS = ('equals', 'notEquals', 'empty', 'nonEmpty')
CONDITION_TYPES = ('boolean', 'string', 'stringList', 'integer')
UNSET_MODES = ('undefined', 'empty')


def check_condition(condition, where):
    known_keys(condition, ('input', 'op', 'type', 'value', 'allowed', 'unset_when', 'unset', 'otherwise'), where)
    require(isinstance(condition.get('input'), str) and condition['input'], where + ': input must be a variable name')
    require(condition.get('op') in CONDITION_OPS, where + ': op must be one of ' + ', '.join(CONDITION_OPS))
    require(condition.get('type') in CONDITION_TYPES, where + ': type must be one of ' + ', '.join(CONDITION_TYPES))
    require(condition.get('unset_when') in UNSET_MODES, where + ': unset_when must be undefined or empty')
    require('unset' in condition, where + ': unset is required')
    require(condition.get('otherwise', 'silent') in ('silent', 'warn'), where + ': otherwise must be silent or warn')
    allowed = condition.get('allowed', [])
    require(isinstance(allowed, list) and all(isinstance(a, str) for a in allowed), where + ': allowed must be a list of strings')


def check_conditions(conditions, where):
    require(isinstance(conditions, list), where + ': when must be a list')
    for index, condition in enumerate(conditions):
        check_condition(condition, '%s when[%d]' % (where, index))


def check_auto(auto):
    """Validate the inventory-derived input; return it unchanged.

    hosts is [[name, {inventory key: raw value}]] once per host; members maps a role to indexes
    into it, so a host that holds several roles is written down once. vars holds this host's own
    inputs the flows read; groups the member lists of the groups a selector names; probes, names
    and login_probe_hosts the login-probe selection data.
    """
    known_keys(auto, ('self', 'flows', 'hosts', 'members', 'vars', 'groups', 'probes', 'names',
                      'login_probe_hosts'), 'inventory data')
    for key in ('self', 'flows', 'hosts', 'members', 'vars', 'groups', 'probes', 'names', 'login_probe_hosts'):
        require(key in auto, 'inventory data: %s is missing' % key)
    require(isinstance(auto['self'], str) and auto['self'], 'inventory data: self must be a host name')
    require(isinstance(auto['hosts'], list) and all(
        isinstance(h, list) and len(h) == 2 and isinstance(h[0], str) and h[0]
        and isinstance(h[1], dict) and all(isinstance(k, str) for k in h[1]) for h in auto['hosts']),
        'inventory data: hosts must be a list of [name, {inventory key: value}]')
    require(isinstance(auto['members'], dict), 'inventory data: members must be a mapping')
    require(isinstance(auto['vars'], dict), 'inventory data: vars must be a mapping')
    require(isinstance(auto['flows'], list), 'inventory data: flows must be a list')
    require(isinstance(auto['groups'], dict) and all(
        isinstance(g, str) and isinstance(m, list) and all(isinstance(n, str) for n in m)
        for g, m in auto['groups'].items()), 'inventory data: groups must map a group name to a list of host names')
    require(isinstance(auto['names'], list) and all(isinstance(n, str) for n in auto['names']),
            'inventory data: names must be a list of host names')
    require(isinstance(auto['probes'], list) and all(
        isinstance(p, dict) and isinstance(p.get('name'), str) and p['name'] for p in auto['probes']),
        'inventory data: probes must be a list of login-probe hosts')
    require(isinstance(auto['login_probe_hosts'], dict) and all(isinstance(k, str) for k in auto['login_probe_hosts']),
            'inventory data: login_probe_hosts must be a mapping')
    for role, indexes in auto['members'].items():
        require(isinstance(indexes, list) and all(
            type(i) is int and 0 <= i < len(auto['hosts']) for i in indexes),
            'inventory data: members of %s must be indexes into hosts' % role)
    seen = set()
    for flow in auto['flows']:
        known_keys(flow, ('id', 'proto', 'port', 'port_var', 'audience', 'provider', 'when', 'consumers'), 'flow')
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
        require(isinstance(flow.get('provider'), bool), 'flow %s: provider must be true or false' % flow['id'])
        check_conditions(flow.get('when', []), 'flow %s' % flow['id'])
        require(isinstance(flow.get('consumers'), list), 'flow %s: consumers must be a list' % flow['id'])
        for consumer in flow['consumers']:
            where = 'flow %s consumer' % flow['id']
            known_keys(consumer, ('component', 'roles', 'first_non_empty', 'scope', 'input', 'unset_when',
                                  'unset_value', 'why', 'when', 'selector'), where)
            require(isinstance(consumer.get('component'), str) and consumer['component'], where + ' needs a component')
            require(isinstance(consumer.get('roles'), list) and consumer['roles']
                    and all(isinstance(r, str) and r for r in consumer['roles']),
                    'flow %s: a consumer needs a non-empty list of roles' % flow['id'])
            require(consumer.get('scope') in AUTO_SCOPES, '%s: scope must be one of %s' % (where, ', '.join(AUTO_SCOPES)))
            check_conditions(consumer.get('when', []), where)
            if consumer['scope'] == 'group-input':
                require(isinstance(consumer.get('input'), str) and consumer['input']
                        and consumer.get('unset_when') in UNSET_MODES and isinstance(consumer.get('unset_value'), str)
                        and consumer['unset_value'], where + ': a group-input scope needs input, unset_when and unset_value')
            if consumer['scope'] == 'operator':
                require(isinstance(consumer.get('why'), str) and consumer['why'], where + ': an operator scope needs why')
            if consumer['scope'] == 'login-probe-targets':
                selector = consumer.get('selector')
                known_keys(selector, ('target_group_unset', 'ssh_port_unset', 'domain_unset'), where + ' selector')
                require(isinstance(selector.get('target_group_unset'), str) and selector['target_group_unset']
                        and type(selector.get('ssh_port_unset')) is int and 0 < selector['ssh_port_unset'] < 65536
                        and isinstance(selector.get('domain_unset'), str) and selector['domain_unset'],
                        where + ': the selector needs target_group_unset, ssh_port_unset and domain_unset')
    return auto


def consumer_hosts(consumer, members):
    """The host indexes a consumer runs on: the union of its roles, or the first role that has hosts."""
    if consumer.get('first_non_empty') is True:
        for role in consumer['roles']:
            if members.get(role):
                return list(members[role])
        return []
    return [i for role in consumer['roles'] for i in members.get(role, [])]


def condition_holds(condition, given, where):
    """Does the condition hold for the inputs in given (a host's inventory values)?

    An unset input reads the condition's declared unset value; any other value must be of the
    input's type or the run is refused, so a false or a 0 is never read as "unset".
    """
    present, raw = condition['input'] in given, given.get(condition['input'])
    what = '%s: %s' % (where, condition['input'])
    if is_unset(present, raw, condition['unset_when']):
        value = condition.get('unset')
    elif condition['type'] == 'boolean':
        value = strict_bool(raw, what)
    elif condition['type'] == 'integer':
        value = strict_int(raw, what, -(2 ** 63), 2 ** 63 - 1)
    elif condition['type'] == 'string':
        require(isinstance(raw, str), '%s is %s %s, not a string' % (what, type(raw).__name__, shown(raw)))
        allowed = condition.get('allowed') or []
        require(not allowed or raw in allowed, '%s is %r, not one of %s' % (what, raw[:40], ', '.join(allowed)))
        value = raw
    else:
        require(isinstance(raw, list) and all(isinstance(x, str) for x in raw),
                '%s is %s %s, not a list of strings' % (what, type(raw).__name__, shown(raw)))
        value = raw
    if condition['op'] == 'equals':
        return value == condition['value']
    if condition['op'] == 'notEquals':
        return value != condition['value']
    empty = value is None or value == '' or value == []
    return empty if condition['op'] == 'empty' else not empty


def group_input_value(consumer, name, given):
    """The group a group-input consumer host names: its string input, or the declared unset group."""
    key = consumer['input']
    if is_unset(key in given, given.get(key), consumer['unset_when']):
        return consumer['unset_value']
    raw = given[key]
    require(isinstance(raw, str), 'host %s: %s is %s %s, not a group name' % (name, key, type(raw).__name__, shown(raw)))
    return raw


# ---- login-probe's target selection ----------------------------------------
# login-probe-apply.yml decides which hosts a probe host logs in to ("Compute the probe targets",
# and the two gates before it). The firewall derives the allow from the same inputs, so the
# patterns below are written as the playbook writes them and
# internal/spec TestRegression_FirewallLoginProbeSelectionMatchesTheProbe compares them with the
# playbook's text and runs the real playbook tasks and this code on the same inventories.

PROBE_ENTRY_PATTERN = '^[a-z0-9][a-z0-9._-]*=[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?$'
PROBE_NAME_PATTERN = '^[a-z0-9][a-z0-9._-]*$'

T_UNMAPPED = ("login-probe host {probe}: login_probe_targets entry {entry!r} ({proto}/{port}) names no inventory host "
              "(compared with every inventory name, <name>.{domain} and login_probe_host); no allow is derived for it on any "
              "host. An IP address is never matched against ansible_host: write the host's FQDN, or add an operator rule on "
              "the host it names")
T_AMBIGUOUS = ("login-probe host {probe}: login_probe_targets entry {entry!r} matches more than one inventory host "
               "({hosts}); no allow is derived for it; make the entry or login_probe_host unique")
T_PORT = "login-probe host {probe}: login_probe_targets entry {entry!r} has port {port}, not 1-65535; no allow is derived for it"
T_BADENTRY = ("login-probe host {probe}: login_probe_targets entry {entry!r} is not name=host[:port]; login-probe-apply.yml "
              "refuses the run, so {probe} probes nothing and no allow is derived from it")
T_BADNAMES = ("login-probe host {probe}: login_probe_target_group {group} has inventory names that are not lower-case host "
              "names ({names}); login-probe-apply.yml refuses the run, so no allow is derived from {probe}")
T_EMPTYGROUP = "login-probe host {probe}: login_probe_target_group {group} has no hosts in the inventory; no allow is derived from {probe}"
T_OPERATOR = ("{flow} ({proto}/{port}): {component} host {host} ({addr}) connects to this host {why}, and no rule in the "
              "policy allows {addr} on {proto}/{port}. This allow is not derived from the inventory; add it to the policy: an "
              "endpoint with hosts: [{addr}], a service with {proto}: [{port}], and an allow rule from that endpoint to any "
              "with that service")
T_EXPLICIT = ("{flow} ({proto}/{port}): {component} host {host} ({addr}) sets {input} (an explicit list pilot does not map "
              "to inventory hosts), so whether it connects to this host is not derived; if it does, add an operator rule "
              "allowing {addr} on {proto}/{port}")
T_USERS_NOT_SELECTED = ("{label} is for components and users; no component in this inventory is configured to connect to "
                        "this host on it and no rule in the policy allows it: nobody can reach it")


def probe_targets(probe, auto, selector):
    """The (inventory host, port) pairs one login-probe host really logs in to, and the warnings.

    Mirrors login-probe-apply.yml. A value the consumer playbook would silently coerce is refused;
    one the playbook itself refuses (a bad entry, a group with upper-case names) gives a warning and
    nothing derived from that probe host. An explicit entry maps to the one inventory host whose
    name, <name>.<domain> or login_probe_host it names; none or several map nothing and warn.
    """
    name = probe['name']
    where = 'login-probe host %s' % name

    def unset(key):
        return is_unset(key in probe, probe.get(key))

    def listing(key):
        value = probe[key]
        if isinstance(value, str):
            return [value]
        require(isinstance(value, list) and all(isinstance(x, str) for x in value),
                '%s: %s is %s %s, not a list of names' % (where, key, type(value).__name__, shown(value)))
        return value

    if unset('login_probe_targets'):
        targets = []
    else:
        value = probe['login_probe_targets']
        require(isinstance(value, list) and all(isinstance(x, str) for x in value),
                '%s: login_probe_targets is %s %s, not a list of name=host[:port] strings'
                % (where, type(value).__name__, shown(value)))
        targets = value
    if unset('login_probe_target_group'):
        group = selector['target_group_unset']
    else:
        group = probe['login_probe_target_group']
        require(isinstance(group, str) and group,
                '%s: login_probe_target_group is %s %s, not a group name' % (where, type(group).__name__, shown(group)))
    if unset('login_probe_ssh_port'):
        port = selector['ssh_port_unset']
    else:
        port = strict_int(probe['login_probe_ssh_port'], where + ': login_probe_ssh_port', 1, 65535)
    if unset('freeipa_domain'):
        domain = selector['domain_unset']
    else:
        domain = probe['freeipa_domain']
        require(isinstance(domain, str),
                '%s: freeipa_domain is %s %s, not a domain name' % (where, type(domain).__name__, shown(domain)))
    domain = domain.lower()
    exclude = [] if unset('login_probe_exclude_targets') else [x.lower() for x in listing('login_probe_exclude_targets')]

    def probe_host(host):
        """login_probe_host of an inventory host, lower case; None while unset."""
        hosts = auto['login_probe_hosts']
        if is_unset(host in hosts, hosts.get(host)):
            return None
        value = hosts[host]
        require(isinstance(value, str), 'host %s: login_probe_host is %s %s, not a host name'
                % (host, type(value).__name__, shown(value)))
        return value.lower()

    def fqdn(host):
        low = host.lower()
        return low if low.endswith('.' + domain) else low + '.' + domain

    warnings, mapped = [], []
    if targets:
        bad = [entry for entry in targets if not re.match(PROBE_ENTRY_PATTERN, entry)]
        if bad:
            return [], [T_BADENTRY.format(probe=name, entry=entry) for entry in bad]
        for entry in targets:
            entry_name, rest = entry.split('=', 1)
            host_part, _, port_part = rest.partition(':')
            if entry_name.lower() in exclude or host_part.lower() in exclude:
                continue
            entry_port = int(port_part) if port_part else port
            if not 1 <= entry_port <= 65535:
                warnings.append(T_PORT.format(probe=name, entry=entry, port=entry_port))
                continue
            wanted = host_part.lower()
            found = sorted({h for h in auto['names']
                            if wanted in {h.lower(), fqdn(h)} | ({probe_host(h)} - {None})})
            if len(found) == 1:
                mapped.append((found[0], entry_port))
            elif found:
                warnings.append(T_AMBIGUOUS.format(probe=name, entry=entry, hosts=', '.join(found)))
            else:
                warnings.append(T_UNMAPPED.format(probe=name, entry=entry, proto='tcp', port=entry_port, domain=domain))
        return mapped, warnings
    members = sorted(auto['groups'].get(group, []))
    if not members:
        return [], [T_EMPTYGROUP.format(probe=name, group=group)]
    badnames = [h for h in members if not re.match(PROBE_NAME_PATTERN, h)]
    if badnames:
        return [], [T_BADNAMES.format(probe=name, group=group, names=', '.join(badnames))]
    for h in members:
        low = h.lower()
        host = probe_host(h) or fqdn(h)
        if low not in exclude and host not in exclude:
            mapped.append((h, port))
    return mapped, warnings


def auto_derive(auto, local):
    """(compiled rules, {id: [ports]}, warnings, operator needs) for this host.

    compiled is {(id, source, dest, proto, port)}: one allow per (flow, port, collapsed source
    network) with any local address as the destination (the contract says which port a component
    serves, not which of the host's addresses it answers on). The host never allows itself, and an
    address two hosts share is one source. operator needs are the connections the inventory cannot
    decide (scope operator): (flow, consumer, host, address, port), for auto_report to check against
    the policy.
    """
    auto = check_auto(auto)
    mine = {ipaddress.IPv4Address(a) for a in local}
    self_name = auto['self']
    by_name = {name: given for name, given in auto['hosts']}
    compiled, ports, warnings, needs = set(), {}, [], []
    for flow in auto['flows']:
        default_port = auto_port(flow, auto['vars'])
        ports[flow['id']] = set()
        if not all(condition_holds(c, auto['vars'], 'this host (%s)' % self_name) for c in flow.get('when', [])):
            continue  # the provider is not listening for its peers: silent
        pairs = set()  # (IPv4Address, port)
        for consumer in flow['consumers']:
            scope = consumer['scope']
            if scope == 'login-probe-targets':
                for probe in auto['probes']:
                    mapped, notes = probe_targets(probe, auto, consumer['selector'])
                    warnings.extend(notes)
                    for target, port in mapped:
                        if target == self_name and probe['name'] != self_name:
                            pairs.add((source_address(probe['name'], by_name[probe['name']]), port))
                continue
            if scope in ('role', 'operator') and not flow['provider']:
                continue
            for i in consumer_hosts(consumer, auto['members']):
                name, given = auto['hosts'][i]
                if name == self_name:
                    continue
                failed = [c for c in consumer.get('when', []) if not condition_holds(c, given, 'host %s' % name)]
                if failed:
                    for condition in failed:
                        if flow['provider'] and condition.get('otherwise') == 'warn':
                            warnings.append(T_EXPLICIT.format(
                                flow=flow['id'], proto=flow['proto'], port=default_port, component=consumer['component'],
                                host=name, addr=source_address(name, given), input=condition['input']))
                    continue
                if scope == 'operator':
                    needs.append((flow, consumer, name, source_address(name, given), default_port))
                    continue
                if scope == 'group-input':
                    group = group_input_value(consumer, name, given)
                    if self_name not in auto['groups'].get(group, []):
                        continue
                pairs.add((source_address(name, given), default_port))
        for port in sorted({p for _, p in pairs}):
            nets = [ipaddress.IPv4Network(str(a)) for a in sorted({a for a, p in pairs if p == port} - mine)]
            for net in ipaddress.collapse_addresses(nets):
                compiled.add((flow['id'], str(net), str(ANY), flow['proto'], port))
                ports[flow['id']].add(port)
    return compiled, {k: sorted(v) for k, v in ports.items()}, sorted(set(warnings)), needs


def auto_rules(auto, local):
    """The derived allows for this host: ({(id, source, dest, proto, port)}, {id: [ports]})."""
    compiled, ports, _, _ = auto_derive(auto, local)
    return compiled, ports


def auto_report(auto, ruleset, local):
    """(warnings, notes) about the derived allows and the endpoints the policy leaves closed.

    warnings: what the selection could not map (login-probe entries, explicit lists), the
    connections only the operator can allow (scope operator) that no rule in the policy allows,
    and the endpoints people connect to that no rule opens. audience users has no component
    source, so no derived allow exists for it: without an operator rule it is closed to everyone.
    audience peers-and-users is open for its components when a consuming host is selected, which
    is a note, not a warning: the endpoint is reachable, and whether people connect as well is the
    operator's knowledge. It is still said in the preview, in words that cannot be mistaken for
    "nobody can reach it": only components can reach it, no operator rule allows users.

    Neither ever fails a run.
    """
    _, ports, warnings, needs = auto_derive(auto, local)
    auto = check_auto(auto)
    operator = operator_rules(ruleset)
    warnings = list(warnings)
    for flow, consumer, host, addr, port in needs:
        covered = any(r['proto'] == flow['proto'] and r['port'] == port and addr in ipaddress.ip_network(r['source'])
                      for r in operator)
        if not covered:
            warnings.append(T_OPERATOR.format(flow=flow['id'], proto=flow['proto'], port=port, component=consumer['component'],
                                              host=host, addr=addr, why=consumer['why']))
    derived = collections.Counter((r['id'], r['port']) for r in ruleset['rules'] if r['id'].startswith(AUTO_PREFIX))
    opened = {(r['proto'], r['port']) for r in operator}
    notes = []
    for flow in auto['flows']:
        if not flow['provider'] or flow['audience'] not in ('users', 'peers-and-users'):
            continue
        if not all(condition_holds(c, auto['vars'], 'this host (%s)' % auto['self']) for c in flow.get('when', [])):
            continue
        if any(need[0]['id'] == flow['id'] for need in needs):
            continue  # the operator-rule warning above already says what is missing
        for port in ports[flow['id']] or [auto_port(flow, auto['vars'])]:
            if (flow['proto'], port) in opened:
                continue
            label = 'endpoint %s (%s/%d)' % (flow['id'], flow['proto'], port)
            if flow['audience'] == 'users':
                warnings.append('%s is for users, but no rule in the policy allows it from any source; '
                                'add an allow rule for the addresses people connect from' % label)
            elif derived[(flow['id'], port)]:
                notes.append('%s: only components can reach it (%d source network(s) allowed by the derived rules); '
                             'no operator rule allows users' % (label, derived[(flow['id'], port)]))
            elif any(auto['hosts'][i][0] != auto['self'] for c in flow['consumers']
                     for i in consumer_hosts(c, auto['members'])):
                warnings.append(T_USERS_NOT_SELECTED.format(label=label))
            else:
                warnings.append('%s is for components and users, but no host holds a consuming role and no rule in '
                                'the policy allows it: nobody can reach it' % label)
    return sorted(set(warnings)), notes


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
    """(ruleset or None when absent, warnings, notes).

    The allows derived from the inventory (request['auto']) are computed before the
    policy is compiled and joined to it by union; what the selection could not map and
    what the operator's own rules leave closed (auto_report) look at the policy's rules
    alone.
    """
    if request['state'] == 'absent':
        return None, [], []
    policy = load_policy(base64.b64decode(request['policy_b64']).decode('utf-8'))
    local = local_addresses()
    auto = request.get('auto')
    derived = auto_rules(auto, local)[0] if auto is not None else set()
    ruleset = compile_policy(policy, local, docker_bridges(), derived)
    warnings, notes = lint(parse_policy(policy)), []
    if auto is not None:
        report = auto_report(auto, ruleset, local)
        warnings, notes = warnings + report[0], report[1]
    return ruleset, warnings, notes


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
    unset = is_unset('rollback_seconds' in request, request.get('rollback_seconds'))
    request['rollback_seconds'] = 120 if unset else strict_int(
        request['rollback_seconds'], 'host_firewall_rollback_seconds', 30, 900)
    unset = is_unset('allow_ufw' in request, request.get('allow_ufw'))
    request['allow_ufw'] = False if unset else strict_bool(request['allow_ufw'], 'host_firewall_allow_ufw')
    require(pending() is None, 'an unconfirmed change is pending; wait for it to be rolled back')


def plan(request):
    client, server, port, _ = ssh_session()
    check_change_allowed(request)
    check_ufw(request)
    table = filter_table()  # a firewall that cannot be read is not "converged"
    ruleset, warnings, notes = desired(request)
    if ruleset is not None:
        check_management_path(ruleset, client, server, port)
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

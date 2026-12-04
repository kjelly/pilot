"""Real rsyslog/dpkg captures, shaped as the facts and observations the coordinator judges.

Every value comes from internal/spec/testdata/native-captures (Ubuntu 24.04 disposable VMs, phase 1 of
issue 491, AGENTS.md section 5.6); nothing here is a hand-written substitute. The adapters only
rename fields: a capture row becomes one entry of PackageIntegrity.collect's facts, a capture bundle
becomes RsyslogProbe.observe's observation. The judging code under test is the production code.
"""
import copy
import json
import wazuh_models
import wazuh_transaction_test as existing

w = existing.w

# The three Ubuntu builds the probe was captured on and the Adiscon 8.2610 build it must refuse.
UBUNTU = ('ubuntu2404-8.2312.0-3ubuntu9', 'ubuntu2404-8.2312.0-3ubuntu9.2', 'ubuntu2404-8.2312.0-3ubuntu9.5')
ADISCON = 'adiscon-noble-8.2610.0-0adiscon1noble1'
BUILDS = UBUNTU + (ADISCON,)


def qualification(build):
    return json.loads(wazuh_models.capture('rsyslog-qualification.%s.json' % build))


def controls():
    return json.loads(wazuh_models.capture('rsyslog-probe-controls.ubuntu2404.json'))


def conffiles():
    """The dpkg Conffiles/md5sums captures: raw `dpkg-query -W -f=${Conffiles}\\n` per package and build, the real
    md5sums lists (the conffile /etc/apparmor/parser.conf is NOT in apparmor.md5sums), the stock parser.conf bytes,
    the real lines that carry a third token, and a real obsolete conffile (dpkg-conffiles.ubuntu2404.json)."""
    return json.loads(wazuh_models.capture('dpkg-conffiles.ubuntu2404.json'))


def packages(q):
    return {name: {'version': value['fields']['Version'], 'arch': value['fields']['Architecture'],
                   'status': value['fields']['db:Status-Abbrev']}
            for name, value in q['packages'].items() if value['fields']}


def integrity_facts(q, governed):
    """PackageIntegrity.collect facts for ``governed`` (path -> package) from the capture's per-file rows."""
    facts = {'packages': packages(q), 'owners': {}, 'truename': {}, 'nodes': {}, 'md5': {},
             'verify': [line for item in q['dpkg_verify'].values() for line in item['stdout'].splitlines()]}
    for path in governed:
        row = q['integrity'][path]
        facts['owners'][path] = [item['stdout'] for item in row['dpkg_query_S'].values() if item['rc'] == 0]
        facts['truename'][path] = row['divert_truename']
        facts['nodes'][path] = {'regular': not row['islink'], 'uid': row['uid'], 'mode': int(row['mode'], 8),
                                'nlink': row['nlink']}
        facts['md5'][path] = {'actual': row['md5'], 'expected': row['expected_md5']}
    return facts


def build_facts(q):
    """The facts RsyslogBuild.judge judges, for the capture."""
    return {'banner': q['rsyslogd_v'].splitlines()[0],
            'integrity': integrity_facts(q, w.RsyslogBuild.GOVERNED)}


def prestart_facts(q):
    return integrity_facts(q, w.ReaderPrestart.GOVERNED)


def queue(family):
    return {name: {'kind': row['kind'], 'head': row.get('text', '')[:16]} for name, row in family.items()}


def probe_observation(q):
    """RsyslogProbe.observe's observation for the capture's probe bundle."""
    p = q['probe']
    first, second = p['first_start'], p['second_start']
    stopped = p['cursor_after_first_sigterm'][0]
    drained = p['replay']['cursor_after_drain'][0]
    value, error = None, ''
    try:
        value = w.NativeCursor.json(stopped['text'].encode())
    except w.Refused as exc:
        error = str(exc)
    # The capture keeps the nonce count and the distinct per-nonce receive counts, not the random
    # nonces: a single distinct count means every nonce was received exactly that often.
    counts = p['replay']['received_counts_per_nonce']
    assert len(counts) == 1, 'a captured probe with unequal per-nonce counts needs its own expansion'
    nonces = ['captured-nonce-%d' % index for index in range(p['replay']['nonces'])]
    inode = stopped['name'].split(':')[1]
    expected = p['method']['cursor_name_expected_from_coordinator_imfile_id'].replace('<inode>', inode)
    return {
        'schema': 1, 'config_rc': p['config_check']['rc'],
        'nonces': nonces,
        'starts': [{'exe': first['exe'], 'mac': first['attr_current'], 'modules': list(first['maps_rsyslog_so'])},
                   {'exe': second['exe'], 'mac': second['attr_current'], 'modules': list(p['maps_rsyslog_so_after_connect'])}],
        'cursor': {'reached': p['cursor_reached_eof'], 'names': [row['name'] for row in p['cursor_after_first_sigterm']],
                   'value': value, 'error': error,
                   'eof': value is not None and w.NativeCursor.at_eof(value, p['method']['source_size']),
                   'expected': expected, 'digests': {'stopped': stopped['sha256'], 'drained': drained['sha256']}},
        'queue': {'stopped': queue(p['queue_after_first_sigterm']),
                  'drained': queue(p['replay']['queue_after_second_sigterm'])},
        'received': {nonce: counts[0] for nonce in nonces},
        'received_lines': p['replay']['received_total_lines'],
        # The captured probe kept its configuration inside the probe directory, so one captured fact answers both
        # questions the teardown now asks (the spool directory and the configuration directory).
        'residue': {'directory': p['teardown']['probe_dir_exists'], 'config': p['teardown']['probe_dir_exists'],
                    'units': p['teardown']['units_after'].strip()},
    }


def observation_of(bundle):
    """The observation for a bundle that is itself a probe (the saveOnShutdown-off control)."""
    return probe_observation({'probe': bundle})


def mutated(obs, change):
    """A deep copy of ``obs`` with one change applied (a function that edits the copy in place)."""
    value = copy.deepcopy(obs)
    change(value)
    return value

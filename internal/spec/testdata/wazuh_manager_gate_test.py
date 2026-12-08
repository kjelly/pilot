"""Real Ansible run of the production manager version gate.

The production tasks (input gates, defaulting, docker pre-flight, the owner-held
central inspect/execute entry point, the selection facts) are extracted by name from
wherever the play nests them and run unchanged under real Ansible; the coordinator's
`central` action runs for real over the modeled docker/Wazuh commands, after the
host-wide writer is claimed for the play's owner. A sentinel task after the gate stands for "the
stack would now be touched". Not native VM evidence.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import yaml

REPO = Path(__file__).resolve().parents[3]
# The one typed refusal of a central release change the coordinator's transition table does not authorize
# (Issue #488); wazuh_transaction_test.py keeps it equal to the table.
TRANSITION_REFUSAL = 'only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported'
SOURCE = REPO / 'playbooks/apply'
BACKEND = REPO / 'internal/spec/testdata/wazuh_manager_gate_backend.py'
UPGRADE_ONLY_GATE = 'Gate: a version-only source is an exact release and comes with the upgrade authorization and no recovery'
OUTCOME_GATE = 'Gate: a version-only run needs a coordinator outcome it can name'
OUTCOME_MARKER = 'Disclose the version-only outcome for the hotfix'
FINISH = 'Finish the version-only transaction after verified upgrade or recovery'
NAMES = ('Gate: common and legacy Wazuh release inputs agree',
         UPGRADE_ONLY_GATE,
         'Resolve inventory-overridable defaults without shadowing group_vars/host_vars',
         'Gate: the effective Wazuh release is an exact stable 4.14.x',
         'Pre-flight: docker engine is up (spec docs/verification/docker.md)',
         # Production order: the selected-installation facts are settled before the central call reads them
         # (`--upgrade` is passed only for a run that selected the container installation tasks).
         "Reset this play's selected manager replacement plan",
         "Mark this run's selected Wazuh manager installation plan",
         'Inspect compatibility or execute the explicitly authorized central upgrade',
         'Record whether the central runtime probe was legitimately deferred',
         'Gate: a fresh central stack requires selected container installation tasks',
         OUTCOME_GATE, OUTCOME_MARKER, FINISH)


def walk(items):
    for task in items:
        yield task
        for section in ('block', 'rescue', 'always'):
            yield from walk(task.get(section, []))


def picked(play, name):
    # The production play nests its tasks under the host-writer block: find them wherever they are.
    for task in walk(play.get('pre_tasks', []) + play.get('tasks', [])):
        if task.get('name') == name:
            return task
    raise AssertionError('missing production task: ' + name)


class ManagerGateTests(unittest.TestCase):
    def run_gate(self, stack='present', stack_release='4.14.1', docker_up=True, inputs=None, flags=(), agents=None, stopped_daemon='', dashboard_release=None, indexer_release=None):
        with tempfile.TemporaryDirectory(prefix='wazuh-manager-gate-') as temporary:
            root = Path(temporary)
            play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
            events = root / 'events.jsonl'
            settings = root / 'settings.json'
            settings.write_text(json.dumps({'library': str(SOURCE / 'files/wazuh-transaction.py'), 'events': str(events),
                                            'stack': stack, 'stack_release': stack_release, 'docker_up': docker_up,
                                            'agents': agents, 'stopped_daemon': stopped_daemon,
                                            'dashboard_release': dashboard_release, 'indexer_release': indexer_release}))
            (root / 'files').mkdir()
            (root / 'files/wazuh-transaction.py').write_text(
                'import os, sys\nos.execv(sys.executable, [sys.executable, %r, %r, *sys.argv[1:]])\n' % (str(BACKEND), str(settings)))
            tasks = []
            for name in NAMES:
                task = picked(play, name)
                if 'ansible.builtin.script' in task:
                    # Runs through the REAL ScriptModule; the shipped file is a forwarder to the backend.
                    self.assertIn('files/wazuh-transaction.py central', ' '.join(task['ansible.builtin.script']['cmd'].split()))
                elif task.get('register') == 'docker_pre':
                    del task['ansible.builtin.command']
                    task['ansible.builtin.command'] = {'argv': ['python3', str(BACKEND), str(settings), 'docker-info']}
                tasks.append(task)
            # The ordinary tasks of the real play sit in a block `when: not wazuh_finish_host`; the sentinel stands for it.
            tasks.append({'name': 'a stack mutation would be reached here', 'ansible.builtin.command': {'argv': ['python3', str(BACKEND), str(settings), 'mutation']},
                          'changed_when': False, 'when': 'not wazuh_finish_host', 'tags': ['always']})
            tasks.append({'name': 'record whether the host was finished', 'check_mode': False, 'tags': ['always'], 'ansible.builtin.copy': {
                'dest': str(root / 'finish.json'), 'mode': '0600', 'content': "{{ wazuh_finish_host | bool | to_json }}"}})
            tasks.append({'name': 'record the effective facts', 'check_mode': False, 'tags': ['always'], 'ansible.builtin.copy': {
                'dest': str(root / 'facts.json'), 'mode': '0600',
                'content': "{{ {'docker_version': wazuh_docker_version, 'planned': pilot_wazuh_manager_install_planned, 'preview_fresh': pilot_wazuh_manager_preview_fresh} | to_json }}"}})
            values = {'stage': 'sandbox',
                      # Inputs the owner-held central entry point consumes; the real plays derive them earlier
                      # (writer claim, reader request, preview staging), which other harnesses cover.
                      'wazuh_writer_owner': 'd' * 32, 'wazuh_reader_checker_hash': '',
                      'wazuh_reader_request': {'selected': False, 'enabled': False, 'host': '', 'address': '', 'transport': 'tcp',
                                               'port': '514', 'peer': '', 'tls': {}, 'tools': {}},
                      'wazuh_reader_operation': {'stdout': 'e' * 32}, 'wazuh_preview_assets': {},
                      # The play resets it in its pre_tasks ("Reset this play's writer ownership and completion state").
                      'wazuh_finish_host': False}
            values.update(inputs or {})
            playbook = root / 'play.yml'
            playbook.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
                                                'vars': values, 'tasks': tasks}], sort_keys=False))
            config = root / 'ansible.cfg'
            config.write_text('[defaults]\nfact_caching=memory\nretry_files_enabled=false\n')
            env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(root / 'local'),
                       ANSIBLE_REMOTE_TEMP=str(root / 'remote'), ANSIBLE_CACHE_PLUGIN='memory', ANSIBLE_NOCOLOR='1',
                       PYTHONDONTWRITEBYTECODE='1', PILOT_WAZUH_HERMETIC='enforce')
            run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(playbook), *flags], cwd=root, env=env,
                                 capture_output=True, text=True, timeout=180)
            log = [json.loads(line) for line in events.read_text().splitlines()] if events.exists() else []
            facts = json.loads((root / 'facts.json').read_text()) if (root / 'facts.json').exists() else None
            self.finished = json.loads((root / 'finish.json').read_text()) if (root / 'finish.json').exists() else None
            return run, [e['action'] for e in log], [e['argv'] for e in log if e['action'] == 'docker'], facts

    def test_a_fresh_host_passes_and_pins_the_requested_release(self):
        run, actions, docker, facts = self.run_gate('absent', inputs={'wazuh_version': '4.14.6'})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts, {'docker_version': '4.14.6', 'planned': True, 'preview_fresh': False})
        self.assertIn('mutation', actions)

    def test_the_default_release_and_the_legacy_variable_are_unchanged(self):
        run, actions, docker, facts = self.run_gate('absent')
        self.assertEqual((run.returncode, facts['docker_version']), (0, '4.14.1'), run.stdout)
        run, actions, docker, facts = self.run_gate('absent', inputs={'wazuh_docker_version': '4.14.6'})
        self.assertEqual((run.returncode, facts['docker_version']), (0, '4.14.6'), run.stdout)
        run, actions, docker, facts = self.run_gate('absent', inputs={'wazuh_docker_version': '4.14.6', 'wazuh_version': '4.14.6'})
        self.assertEqual((run.returncode, facts['docker_version']), (0, '4.14.6'), run.stdout)

    def test_an_existing_stack_at_the_requested_release_is_left_to_the_ordinary_apply(self):
        for inputs in ({}, {'wazuh_version': '4.14.1'}, {'wazuh_docker_version': '4.14.1'}):
            run, actions, docker, facts = self.run_gate('present', '4.14.1', inputs=inputs)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn('mutation', actions)
            self.assertEqual(facts['planned'], True)

    def test_any_release_change_of_an_existing_stack_is_a_visible_typed_refusal_before_anything_else(self):
        # Agents are consistent with the requested release so the refusal under test is the release change itself
        # (a registered agent newer than the target is the separate, earlier typed refusal tested below).
        cases = ((('present', '4.14.1'), {'wazuh_version': '4.14.9'}, None),
                 (('present', '4.14.9'), {}, {'001': '4.14.1'}),
                 (('present', '4.14.1'), {'wazuh_docker_version': '4.14.9'}, None),
                 (('present', '4.14.6'), {'wazuh_version': '4.14.9'}, None),
                 # Issue #488: the new target is refused just as visibly without the single-use authorization,
                 # whether it comes from the common or the legacy variable.
                 (('present', '4.14.1'), {'wazuh_docker_version': '4.14.11'}, None),
                 (('present', '4.14.1'), {'wazuh_version': '4.14.11'}, None))
        for (stack, release), inputs, agents in cases:
            for flags in ((), ('--check',)):
                with self.subTest(release=release, inputs=inputs, flags=flags):
                    run, actions, docker, facts = self.run_gate(stack, release, inputs=inputs, flags=flags, agents=agents)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn(TRANSITION_REFUSAL, run.stdout)
                    self.assertIn('error_kind', run.stdout)
                    self.assertNotIn('mutation', actions, 'no stack task may follow a refused gate')
                    self.assertIsNone(facts)
                    self.assertFalse([a for a in docker if a[1] in ('compose', 'pull', 'stop', 'rm', 'up')], docker)

    def test_upgrade_authorization_never_widens_the_supported_pair_or_allows_a_downgrade(self):
        # B contract: an explicit wazuh_upgrade authorizes only the pairs of the coordinator's transition table
        # (4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11) of an existing stack; the hotfix's input shape (the legacy
        # variable plus the rsyslog acknowledgement) does not widen it either.
        hotfix = {'wazuh_upgrade': 'true', 'wazuh_ack_rsyslog_downtime_and_replay': 'true', 'wazuh_docker_version': '4.14.11'}
        for (stack, release), inputs, agents in ((('present', '4.14.6'), {'wazuh_version': '4.14.9'}, None),
                                                 (('present', '4.14.9'), {'wazuh_version': '4.14.1'}, {'001': '4.14.1'}),
                                                 (('present', '4.14.1'), {'wazuh_version': '4.14.6'}, None),
                                                 (('present', '4.14.1'), {'wazuh_docker_version': '4.14.10'}, None),
                                                 (('present', '4.14.6'), {'wazuh_docker_version': '4.14.11'}, None),
                                                 (('present', '4.14.9'), {'wazuh_docker_version': '4.14.11'}, {'001': '4.14.1'}),
                                                 (('present', '4.14.10'), hotfix, {'001': '4.14.1'}),
                                                 (('present', '4.14.11'), {'wazuh_docker_version': '4.14.1'}, {'001': '4.14.1'})):
            with self.subTest(release=release, inputs=inputs):
                run, actions, docker, facts = self.run_gate(stack, release, inputs=dict(inputs, wazuh_upgrade=True),
                                                            flags=('--tags', 'C1'), agents=agents)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(TRANSITION_REFUSAL, run.stdout)
                self.assertNotIn('mutation', actions)
                self.assertFalse([a for a in docker if a[1] in ('compose', 'pull', 'stop', 'rm', 'up')], docker)
        # A fresh host has nothing to upgrade: the authorization is simply unused.
        run, actions, docker, facts = self.run_gate('absent', inputs={'wazuh_version': '4.14.9', 'wazuh_upgrade': True},
                                                    flags=('--tags', 'C1'))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts['docker_version'], '4.14.9')
        run, actions, docker, facts = self.run_gate('absent', inputs=hotfix)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts['docker_version'], '4.14.11')

    def test_the_hotfix_inputs_without_the_authorization_leave_a_listed_source_refused_and_unchanged(self):
        # The same target with the acknowledgement alone is not an authorization: the source stack stays untouched.
        for inputs in ({'wazuh_docker_version': '4.14.11', 'wazuh_ack_rsyslog_downtime_and_replay': 'true'},
                       {'wazuh_docker_version': '4.14.11', 'wazuh_upgrade': 'false'}):
            for flags in ((), ('--check',)):
                with self.subTest(inputs=inputs, flags=flags):
                    run, actions, docker, facts = self.run_gate('present', '4.14.1', inputs=inputs, flags=flags)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn(TRANSITION_REFUSAL, run.stdout)
                    self.assertNotIn('mutation', actions)
                    self.assertFalse([a for a in docker if a[1] in ('compose', 'pull', 'stop', 'rm', 'up')], docker)

    def test_a_non_boolean_upgrade_authorization_is_refused_before_any_docker_command(self):
        for value in ('yes', '1', 'maybe'):
            with self.subTest(wazuh_upgrade=value):
                run, actions, docker, facts = self.run_gate('present', '4.14.1', inputs={'wazuh_upgrade': value})
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn('docker-info', actions)
                self.assertEqual(docker, [])
                self.assertNotIn('mutation', actions)

    def test_conflicting_or_invalid_release_inputs_are_refused_before_any_docker_command(self):
        for inputs in ({'wazuh_version': '4.14.9', 'wazuh_docker_version': '4.14.1'}, {'wazuh_version': '5.0.0'},
                       {'wazuh_version': '4.14'}, {'wazuh_docker_version': 'latest'}, {'wazuh_version': '4.14.01'}):
            with self.subTest(inputs=inputs):
                run, actions, docker, facts = self.run_gate('absent', inputs=inputs)
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn('docker-info', actions)
                self.assertEqual(docker, [])
                self.assertNotIn('mutation', actions)

    def test_a_registered_agent_newer_than_the_manager_is_refused_before_the_stack_is_touched(self):
        run, actions, docker, facts = self.run_gate('present', '4.14.1', agents={'001': '4.14.1', '002': '4.14.9'})
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('a registered agent is newer than the central release', run.stdout)
        self.assertNotIn('mutation', actions)

    def test_a_downgrade_request_over_a_newer_registered_agent_is_a_visible_typed_refusal(self):
        for flags in ((), ('--check',)):
            run, actions, docker, facts = self.run_gate('present', '4.14.9', flags=flags)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn('a registered agent is newer than the central release', run.stdout)
            self.assertIn('error_kind', run.stdout)
            self.assertNotIn('mutation', actions)

    def test_an_unhealthy_or_unidentifiable_stack_is_never_treated_as_absent(self):
        run, actions, docker, facts = self.run_gate('present', '4.14.1', stopped_daemon='remoted')
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('required manager native daemons are not healthy', run.stdout)
        self.assertNotIn('mutation', actions)

    def test_a_dashboard_or_indexer_on_another_release_refuses_the_gate_before_the_stack_is_touched(self):
        for knob, reason in (('dashboard_release', 'dashboard Wazuh plugin version probe failed'),
                             ('indexer_release', 'indexer effective Wazuh version probe failed')):
            run, actions, docker, facts = self.run_gate('present', '4.14.1', **{knob: '4.14.9'})
            self.assertNotEqual(run.returncode, 0, knob)
            self.assertIn(reason, run.stdout)
            self.assertNotIn('mutation', actions)
        # Accept case: the same stack with both components agreeing with the manager passes.
        run, actions, docker, facts = self.run_gate('present', '4.14.1', dashboard_release='4.14.1', indexer_release='4.14.1')
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('mutation', actions)

    def test_a_missing_engine_fails_a_real_run_but_a_check_preview_defers_to_a_fresh_install(self):
        run, actions, docker, facts = self.run_gate('absent', docker_up=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertNotIn('mutation', actions)
        run, actions, docker, facts = self.run_gate('absent', docker_up=False, flags=('--check',))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts['preview_fresh'], True, 'the check-mode preview of a fresh host must be visible to the agents play')
        self.assertEqual([a for a in docker], [], 'no docker command runs without an engine')

    def test_the_gate_runs_under_every_tag_selection_and_a_fresh_stack_needs_its_install_tasks_selected(self):
        run, actions, docker, facts = self.run_gate('present', '4.14.1', flags=('--tags', 'C12'))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('central', actions, 'the always-tagged gate runs even for a verification-only selection')
        self.assertEqual(facts['planned'], False, 'C12 alone selects no installation')
        run, actions, docker, facts = self.run_gate('present', '4.14.1', inputs={'wazuh_version': '4.14.9'}, flags=('--tags', 'C12'))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(TRANSITION_REFUSAL, run.stdout)
        run, actions, docker, facts = self.run_gate('absent', flags=('--tags', 'C12'))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('Fresh Wazuh central tasks require C1/C2/C3 container installation to be selected', run.stdout)
        for tag in ('C1', 'C2', 'C3'):
            run, actions, docker, facts = self.run_gate('absent', flags=('--tags', tag))
            self.assertEqual(run.returncode, 0, (tag, run.stdout))
            self.assertEqual(facts['planned'], True)

    # --- wazuh_upgrade_only_from (PR 498 round 2): the hotfix's version-only input -------------------------------
    HOTFIX = {'wazuh_upgrade': 'true', 'wazuh_ack_rsyslog_downtime_and_replay': 'true', 'wazuh_docker_version': '4.14.11'}
    MARKER = re.compile(r'PILOT_WAZUH_CENTRAL outcome=([a-z-]+) source=([0-9.]+) target=([0-9.]+)')

    def test_G1_a_manager_already_at_the_target_ends_the_host_before_every_ordinary_task(self):
        # The race: the hotfix confirmed 4.14.1, somebody else moved the manager to 4.14.11 meanwhile.
        for flags in ((), ('--check',)):
            with self.subTest(flags=flags):
                inputs = dict(self.HOTFIX, wazuh_upgrade_only_from='4.14.1')
                run, actions, docker, facts = self.run_gate('present', '4.14.11', inputs=inputs, flags=flags, agents={'001': '4.14.1'})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertNotIn('mutation', actions, 'the ordinary tasks must not run for a version-only run')
                self.assertTrue(self.finished)
                self.assertEqual(self.MARKER.findall(run.stdout), [('already-target', '4.14.11', '4.14.11')])
                self.assertFalse([a for a in docker if a[1] in ('compose', 'pull', 'stop', 'rm', 'up')], docker)

    def test_G3_the_same_hotfix_input_without_the_version_only_source_still_runs_the_ordinary_tasks(self):
        # The contract of an ordinary deploy (and the defect this round fixes for the hotfix): at the target, the
        # authorization alone does not end the host, it converges the ordinary tasks.
        for flags in ((), ('--check',)):
            with self.subTest(flags=flags):
                run, actions, docker, facts = self.run_gate('present', '4.14.11', inputs=dict(self.HOTFIX), flags=flags, agents={'001': '4.14.1'})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                if not flags:  # the stand-in command is skipped by --check; the finish fact below is not
                    self.assertIn('mutation', actions)
                self.assertIs(self.finished, False)
                self.assertEqual(self.MARKER.findall(run.stdout), [])

    def test_G4_a_malformed_or_incomplete_version_only_input_is_refused_before_any_docker_command(self):
        cases = (('malformed', dict(wazuh_upgrade_only_from='4.14')),
                 ('not stable', dict(wazuh_upgrade_only_from='4.14.1-1')),
                 ('leading zero', dict(wazuh_upgrade_only_from='4.14.01')),
                 ('another series', dict(wazuh_upgrade_only_from='5.0.0')),
                 ('without the authorization', dict(wazuh_upgrade_only_from='4.14.1', wazuh_upgrade='false')),
                 ('with recovery', dict(wazuh_upgrade_only_from='4.14.1', wazuh_recover='true')))
        for name, overrides in cases:
            with self.subTest(name):
                inputs = dict(self.HOTFIX, **overrides)
                run, actions, docker, facts = self.run_gate('present', '4.14.1', inputs=inputs)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn('wazuh_upgrade_only_from must be empty or one exact 4.14.x release', run.stdout)
                self.assertNotIn('docker-info', actions)
                self.assertEqual(docker, [])
                self.assertNotIn('mutation', actions)

    def test_G5_a_manager_that_moved_to_another_release_is_refused_with_no_ordinary_task_and_no_change(self):
        for release, agents in (('4.14.9', {'001': '4.14.1'}), ('4.14.6', None)):
            for flags in ((), ('--check',)):
                with self.subTest(release=release, flags=flags):
                    inputs = dict(self.HOTFIX, wazuh_upgrade_only_from='4.14.1')
                    run, actions, docker, facts = self.run_gate('present', release, inputs=inputs, flags=flags, agents=agents)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn('manager release changed since it was confirmed', run.stdout)
                    self.assertNotIn('mutation', actions)
                    self.assertEqual(self.MARKER.findall(run.stdout), [])
                    self.assertFalse([a for a in docker if a[1] in ('compose', 'pull', 'stop', 'rm', 'up')], docker)

    def test_G6_an_absent_stack_is_refused_not_installed_and_a_deferred_preview_never_falls_through(self):
        inputs = dict(self.HOTFIX, wazuh_upgrade_only_from='4.14.1')
        run, actions, docker, facts = self.run_gate('absent', inputs=inputs)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('found no central stack', run.stdout)
        self.assertNotIn('mutation', actions)
        # No engine in a --check: the central call is skipped; an ordinary preview defers to a fresh install, a
        # version-only one has no outcome to name and is refused instead of previewing the ordinary tasks.
        run, actions, docker, facts = self.run_gate('absent', docker_up=False, inputs=inputs, flags=('--check',))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('did not report a version-only outcome', run.stdout)
        self.assertNotIn('mutation', actions)

    def run_outcome(self, central_stdout, check, only_from='4.14.1'):
        """The production outcome gate, marker and finish tasks over a stand-in for the central call's result
        (a real coordinator upgrade is outside the modeled Docker): what the play does with each outcome."""
        play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
        with tempfile.TemporaryDirectory(prefix='wazuh-manager-outcome-') as temporary:
            root = Path(temporary)
            tasks = [{'name': 'stand in for the central call', 'ansible.builtin.command': {'argv': ['printf', '%s', central_stdout]},
                      'register': 'wazuh_central_transaction', 'changed_when': False, 'check_mode': False}]
            tasks += [picked(play, name) for name in (OUTCOME_GATE, OUTCOME_MARKER, FINISH)]
            tasks.append({'name': 'the ordinary tasks', 'ansible.builtin.debug': {'msg': 'ORDINARY-TASKS-RAN'}, 'when': 'not wazuh_finish_host'})
            variables = {'wazuh_finish_host': False, 'wazuh_recover': False}
            if only_from is not None:
                variables['wazuh_upgrade_only_from'] = only_from
            playbook = root / 'play.yml'
            playbook.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False, 'vars': variables, 'tasks': tasks}], sort_keys=False))
            env = dict(os.environ, ANSIBLE_LOCAL_TEMP=str(root / 'local'), ANSIBLE_REMOTE_TEMP=str(root / 'remote'), ANSIBLE_NOCOLOR='1')
            run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(playbook), *(['--check'] if check else [])],
                                 cwd=root, env=env, capture_output=True, text=True, timeout=120)
            return run, 'ORDINARY-TASKS-RAN' in run.stdout, self.MARKER.findall(run.stdout)

    def test_G7_the_play_ends_the_host_and_names_each_outcome_the_coordinator_can_report(self):
        upgraded = json.dumps({'changed': True, 'version': '4.14.11', 'directory': '/d', 'backup': '/b', 'version_only': True, 'outcome': 'upgraded', 'source': '4.14.1'})
        planned = json.dumps({'changed': False, 'planned_upgrade': True, 'directory': '/d', 'version': '4.14.11', 'version_only': True, 'outcome': 'planned-upgrade', 'source': '4.14.1'})
        already = json.dumps({'changed': False, 'fresh': False, 'version': '4.14.11', 'directory': '/d', 'version_only': True, 'outcome': 'already-target', 'source': '4.14.11'})
        accepted = ((upgraded, False, ('upgraded', '4.14.1', '4.14.11')), (planned, True, ('planned-upgrade', '4.14.1', '4.14.11')),
                    (already, False, ('already-target', '4.14.11', '4.14.11')), (already, True, ('already-target', '4.14.11', '4.14.11')))
        for stdout, check, marker in accepted:
            with self.subTest(outcome=marker[0], check=check):
                run, ordinary, markers = self.run_outcome(stdout, check)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertFalse(ordinary, 'a finished version-only host never runs the ordinary tasks')
                self.assertEqual(markers, [marker])

    def test_G8_a_version_only_run_never_falls_through_when_the_outcome_is_missing_wrong_or_not_this_mode(self):
        base = {'changed': False, 'fresh': False, 'version': '4.14.11', 'directory': '/d'}
        refused = (
            ('an old coordinator that ignores the argument', json.dumps(base), False),
            ('a real run reporting a plan', json.dumps(dict(base, version_only=True, outcome='planned-upgrade', source='4.14.1')), False),
            ('a preview reporting an upgrade', json.dumps(dict(base, version_only=True, outcome='upgraded', source='4.14.1')), True),
            ('an unknown outcome', json.dumps(dict(base, version_only=True, outcome='converged', source='4.14.1')), False),
            ('a hostile source', json.dumps(dict(base, version_only=True, outcome='already-target', source='4.14.1\nEXTRA')), False),
            ('a missing source', json.dumps(dict(base, version_only=True, outcome='already-target')), False),
            ('a valid outcome that is not flagged version_only', json.dumps(dict(base, outcome='already-target', source='4.14.11')), False),
            ('a version_only flag that is false', json.dumps(dict(base, version_only=False, outcome='already-target', source='4.14.11')), False),
            ('a fresh install', json.dumps({'changed': False, 'fresh': True, 'version': '4.14.11'}), False),
        )
        for name, stdout, check in refused:
            with self.subTest(name):
                run, ordinary, markers = self.run_outcome(stdout, check)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                self.assertIn('did not report a version-only outcome', run.stdout)
                self.assertFalse(ordinary)
                self.assertEqual(markers, [])

    def test_G9_without_the_version_only_source_the_finish_condition_is_the_unchanged_ordinary_one(self):
        changed = json.dumps({'changed': True, 'version': '4.14.9', 'directory': '/d', 'backup': '/b'})
        unchanged = json.dumps({'changed': False, 'fresh': False, 'version': '4.14.1', 'directory': '/d'})
        for stdout, check, ends in ((changed, False, True), (changed, True, False), (unchanged, False, False), (unchanged, True, False)):
            with self.subTest(changed=json.loads(stdout)['changed'], check=check):
                run, ordinary, markers = self.run_outcome(stdout, check, only_from=None)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(ordinary, not ends)
                self.assertEqual(markers, [], 'no marker without the version-only source')


class ForwardingScopeTests(unittest.TestCase):
    """Issue #529: real Ansible selection/request tasks over one legacy-only baseline.

    The request enters the real Central.execute/Reader.admit through the existing
    semantic transaction fixture. Docker, native reader observations and health
    are modeled; admission, transaction policy, backups and file data are real.
    """
    TASKS = (UPGRADE_ONLY_GATE,
             'Resolve inventory-overridable defaults without shadowing group_vars/host_vars',
             'Resolve forwarding transport defaults under the Wazuh writer',
             "Auto-detect SIEM forward host from this inventory's log-server group",
             "Reset this play's actual forwarding selection",
             'Mark selected forwarding intent without granting container authority',
             'Settle the selected-forwarding fact for always-tagged consumers',
             "Reset this invocation's bound receiver transport",
             'Bind selected forwarding transport independently from TLS identity',
             'Retain the receiver address before version and receipt admission',
             'Build the secret-free selected reader request')

    def request(self, only_from='4.14.1', check=False, auto_detect=False, flags=()):
        play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
        with tempfile.TemporaryDirectory(prefix='wazuh-forwarding-scope-') as temporary:
            root = Path(temporary)
            # Includes and scripts remain the production sources, including both endpoint tasks.
            shutil.copytree(SOURCE / 'tasks', root / 'tasks')
            shutil.copytree(SOURCE / 'files', root / 'files')
            facts = root / 'request.json'
            tasks = [picked(play, name) for name in self.TASKS]
            tasks.append({'name': 'record request and endpoint execution', 'tags': ['always'], 'check_mode': False,
                          'ansible.builtin.copy': {'dest': str(facts), 'mode': '0600', 'content':
                              "{{ {'request': wazuh_reader_request, 'resolved': wazuh_endpoint_address is defined} | to_json }}"}})
            values = dict(play['vars'], wazuh_upgrade=True, wazuh_docker_version='4.14.11',
                          wazuh_reader_tools={})
            if only_from is not None:
                values['wazuh_upgrade_only_from'] = only_from
            if not auto_detect:
                values['siem_forward_host'] = '192.0.2.20'
            inventory = root / 'inventory.yml'
            inventory.write_text(yaml.safe_dump({'all': {'hosts': {'manager': {'ansible_connection': 'local'}},
                'children': {'log-server': {'hosts': {'receiver': {'ansible_host': '192.0.2.20'}}}}}}))
            playbook = root / 'play.yml'
            playbook.write_text(yaml.safe_dump([{'hosts': 'manager', 'gather_facts': False,
                                                 'vars': values, 'tasks': tasks}], sort_keys=False))
            env = dict(os.environ, ANSIBLE_LOCAL_TEMP=str(root / 'local'), ANSIBLE_REMOTE_TEMP=str(root / 'remote'),
                       ANSIBLE_NOCOLOR='1', PYTHONDONTWRITEBYTECODE='1')
            run = subprocess.run(['ansible-playbook', '-i', str(inventory), str(playbook),
                                  *(['--check'] if check else []), *flags], cwd=root, env=env,
                                 capture_output=True, text=True, timeout=120)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            return json.loads(facts.read_text()), run.stdout

    def central(self, request, check=False, only_from='4.14.1', source='4.14.1'):
        # Reuse the hermetic transaction model, whose reader uses the real inspect/admit.
        import wazuh_transaction_test as existing
        w = existing.w
        with tempfile.TemporaryDirectory(prefix='wazuh-forwarding-central-') as temporary:
            root = Path(temporary)
            central = existing.FakeCentral(root, source=source, migrate=False)
            # Keep same-version directory admission real as well.
            central.managed_root = root
            project = root / ('wazuh-docker-' + source) / 'single-node'
            project.parent.mkdir()
            central.project.rename(project)
            central.project, central.compose = project, project / 'docker-compose.yml'
            before = central.compose.read_bytes()
            owner = '5' * 32
            writer = w.HostWriter(central.root)
            writer.claim(owner, 'central')
            try:
                result = w.Central.execute(central, '4.14.11', upgrade=True, preview=check, owner=owner,
                                           reader_request=request, reader_ack=True,
                                           upgrade_only_from=only_from or '')
            except w.Refused:
                self.assertEqual(central.compose.read_bytes(), before)
                self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
                self.assertEqual(central.calls, [], 'mixed-change admission must refuse before touching the stack')
                self.assertFalse(central.active())
                raise
            finally:
                if not central.active():
                    writer.release(owner)
            self.assertFalse(central.active(), 'successful execution must settle its transaction')
            self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
            if check or source == '4.14.11':
                self.assertEqual(central.compose.read_bytes(), before)
                self.assertEqual(central.calls, [], 'preview/same-version must not touch the stack')
            else:
                self.assertNotEqual(central.compose.read_bytes(), before)
                self.assertIn('wazuh/wazuh-manager:4.14.11', central.compose.read_text())
                self.assertTrue(central.calls, 'apply must execute the transaction')
            return result

    def test_version_only_preview_and_apply_preserve_the_legacy_reader_with_inventory_forwarding(self):
        for check in (False, True):
            for auto_detect in (False, True):
                with self.subTest(check=check, auto_detect=auto_detect):
                    facts, output = self.request(check=check, auto_detect=auto_detect)
                    request = facts['request']
                    self.assertTrue(request['enabled'], 'the same inventory still desires forwarding')
                    # Run admission before inspecting selection, so BASE reproduces the actual
                    # mixed-change refusal rather than failing only an internal-fact assertion.
                    result = self.central(request, check=check)
                    self.assertEqual(result['outcome'], 'planned-upgrade' if check else 'upgraded')
                    self.assertFalse(request['selected'], 'a version-only operation must not select forwarding')
                    self.assertEqual(request['host'], '192.0.2.20')
                    self.assertEqual(request['address'], '')
                    self.assertFalse(facts['resolved'])
                    self.assertNotIn('TASK [Associate the raw Wazuh endpoint', output)

    def test_ordinary_upgrade_with_identical_forwarding_inputs_keeps_the_mixed_change_refusal(self):
        import wazuh_transaction_test as existing
        for check in (False, True):
            for auto_detect in (False, True):
                with self.subTest(check=check, auto_detect=auto_detect):
                    facts, _ = self.request(only_from=None, check=check, auto_detect=auto_detect)
                    self.assertTrue(facts['request']['selected'])
                    self.assertTrue(facts['resolved'])
                    self.assertEqual(facts['request']['address'], '192.0.2.20')
                    with self.assertRaisesRegex(existing.w.Refused, 'mixed forwarding/profile and version transition refused'):
                        self.central(facts['request'], check=check, only_from=None)

    def test_ordinary_same_version_keeps_forwarding_selected_for_reconciliation(self):
        for check in (False, True):
            with self.subTest(check=check):
                facts, _ = self.request(only_from=None, check=check)
                self.assertTrue(facts['request']['selected'])
                result = self.central(facts['request'], check=check, only_from=None, source='4.14.11')
                self.assertFalse(result['changed'])
                self.assertNotIn('version_only', result, 'ordinary apply must continue into reconciliation')

    def test_ordinary_container_only_tags_do_not_select_forwarding(self):
        facts, _ = self.request(only_from=None, flags=('--tags', 'C1'))
        self.assertFalse(facts['request']['selected'])
        self.assertFalse(facts['resolved'])


class TopologyReceiverTests(unittest.TestCase):
    """The chain topology must make the manager's forwarding rows (C10/C11) applicable.

    Native finding D2: with no log receiver in the inventory the manager does not forward, so C10
    (siem-log-server pin) and C11 (host imfile reader) fail as not-applicable and `topology test --verify`
    has no row filter. The real manager tasks that decide this run over the inventory the topology renders.
    """
    TASKS = ('Gate: siem_forward_port is a TCP port number',
             'Resolve inventory-overridable defaults without shadowing group_vars/host_vars',
             'Resolve forwarding transport defaults under the Wazuh writer',
             "Auto-detect SIEM forward host from this inventory's log-server group",
             "Gate: siem_forward_port matches the inventory log-server's siem_receiver_tcp_port")

    def run_over(self, topology_text):
        topology = yaml.safe_load(topology_text)
        with tempfile.TemporaryDirectory(prefix='wazuh-topology-receiver-') as temporary:
            root = Path(temporary)
            hosts, children = {}, {}
            for number, node in enumerate(topology['nodes'], start=10):
                hosts[node['name']] = {'ansible_connection': 'local', 'ansible_host': '192.0.2.%d' % number}
                for group in node['groups']:
                    children.setdefault(group, {'hosts': {}})['hosts'][node['name']] = {}
            inventory = root / 'inventory.yml'
            inventory.write_text(yaml.safe_dump({'all': {'hosts': hosts, 'children': children}}))
            play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
            facts = root / 'facts.json'
            tasks = [dict(picked(play, name)) for name in self.TASKS]
            tasks.append({'name': 'record', 'check_mode': False, 'ansible.builtin.copy': {'dest': str(facts), 'mode': '0600',
                'content': "{{ {'host': siem_forward_host | default(''), 'enabled': siem_forwarding_enabled | bool} | to_json }}"}})
            values = dict(play['vars'], stage='sandbox', ansible_distribution='Ubuntu')
            playbook = root / 'play.yml'
            playbook.write_text(yaml.safe_dump([{'hosts': 'wazuh-manager', 'gather_facts': False, 'vars': values, 'tasks': tasks}], sort_keys=False))
            config = root / 'ansible.cfg'
            config.write_text('[defaults]\nfact_caching=memory\nretry_files_enabled=false\n')
            run = subprocess.run(['ansible-playbook', '-i', str(inventory), str(playbook)], cwd=root, capture_output=True, text=True, timeout=180,
                                 env=dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_LOCAL_TEMP=str(root / 'local'),
                                          ANSIBLE_REMOTE_TEMP=str(root / 'remote'), ANSIBLE_CACHE_PLUGIN='memory', ANSIBLE_NOCOLOR='1'))
            return run, json.loads(facts.read_text()) if facts.exists() else None, hosts

    def test_the_receiver_node_is_the_managers_forward_target_so_c10_and_c11_apply(self):
        text = (REPO / 'docs/topologies/wazuh-version-topology.yaml').read_text()
        run, facts, hosts = self.run_over(text)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts, {'host': hosts['wf244-deb']['ansible_host'], 'enabled': True})
        # The rows the receiver makes applicable are the manager's own forwarding rows: C10 pins this alias.
        play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
        spec = (REPO / 'docs/verification/wazuh-manager.md').read_text()
        rows = {line.split('|')[1].strip(): line for line in spec.splitlines() if re.match(r'\| C1[01] \|', line)}
        self.assertEqual(sorted(rows), ['C10', 'C11'])
        self.assertIn(play['vars']['siem_forward_alias'], rows['C10'])
        self.assertIn('pilot-wazuh-delivery local', rows['C11'])

    def test_a_topology_without_a_receiver_leaves_forwarding_off_which_is_why_the_chain_failed_natively(self):
        text = (REPO / 'docs/topologies/wazuh-version-topology.yaml').read_text()
        without = text.replace('groups: [sandbox, log-server, audit-log-forwarding, wazuh-fim]', 'groups: [sandbox, wazuh-fim]')
        self.assertNotEqual(without, text)
        run, facts, hosts = self.run_over(without)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(facts, {'host': '', 'enabled': False})


class BundleDownloadTests(unittest.TestCase):
    """D2 (native run 19cfe69b): the official bundle is fetched only when the ACTIVE project needs it.

    The production "check the active project" and "download" tasks run unchanged under real Ansible; the only
    substitution is the bundle URL, a file:// URL (the network leaf), so a download is observable on disk."""
    def run_steps(self, project_present, requested='4.14.9', check_mode=False):
        play = yaml.safe_load((SOURCE / 'wazuh-manager-apply.yml').read_text())[0]
        tasks = [picked(play, 'Step 3: Check whether the active project already exists (spec C1-C3)'),
                 picked(play, 'Step 3: Download the official wazuh-docker release bundle (spec C1-C3)')]
        with tempfile.TemporaryDirectory(prefix='wazuh-bundle-') as temporary:
            root = Path(temporary)
            # A controlled upgrade keeps the project directory of the OLD release (4.14.1) while the requested
            # release is the new one: the case that downloaded an unused second bundle.
            project = root / 'wazuh-docker-4.14.1/single-node'
            if project_present:
                project.mkdir(parents=True)
                (project / 'docker-compose.yml').write_text('services: {}\n')
            bundle = root / 'official-bundle.tar.gz'
            bundle.write_bytes(b'official bundle bytes')
            tasks[1] = dict(tasks[1])
            tasks[1]['ansible.builtin.get_url'] = dict(tasks[1]['ansible.builtin.get_url'], url='file://' + str(bundle))
            tarball = root / ('wazuh-docker-v' + requested + '.tar.gz')
            playbook = root / 'play.yml'
            playbook.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
                'vars': {'wazuh_single_node_dir': str(project), 'wazuh_docker_tarball': str(tarball),
                         'wazuh_docker_version': requested}, 'tasks': tasks}], sort_keys=False))
            env = dict(os.environ, ANSIBLE_LOCAL_TEMP=str(root / 'local'), ANSIBLE_REMOTE_TEMP=str(root / 'remote'),
                       ANSIBLE_NOCOLOR='1', PYTHONDONTWRITEBYTECODE='1')
            run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(playbook), *(['--check'] if check_mode else [])],
                                 cwd=root, env=env, capture_output=True, text=True, timeout=120)
            recap = re.search(r'localhost\s*: ok=(\d+)\s+changed=(\d+)', run.stdout)
            return run, int(recap.group(2)) if recap else None, tarball.exists()

    def test_an_existing_active_project_means_no_download_and_no_change(self):
        run, changed, downloaded = self.run_steps(project_present=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual((changed, downloaded), (0, False), 'the identical rerun after an upgrade must not fetch a bundle')

    def test_a_missing_active_project_downloads_the_bundle(self):
        run, changed, downloaded = self.run_steps(project_present=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual((changed, downloaded), (1, True), 'a fresh host still needs the bundle for its project')

    def test_check_mode_never_downloads(self):
        for present in (True, False):
            with self.subTest(project_present=present):
                run, changed, downloaded = self.run_steps(project_present=present, check_mode=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual((changed, downloaded), (0, False))


if __name__ == '__main__':
    unittest.main(verbosity=2)

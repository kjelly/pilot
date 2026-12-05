"""The settle of a pane of the real tmux (kjelly/pilot#460): the unit test of the wait in `pr_loop_fakes.settle_pane`, and the guard
that keeps a test of the real tmux from reading a pane before its process has started what it was told to run.

tmux answers new-session, new-window, split-window and respawn-pane as soon as it has forked. Until the child has exec'd, a read
of the pane can give the tmux server's own directory for `#{pane_current_path}` (tmux 3.6a built with systemd moves the child into
a systemd scope before it changes directory). `settle_pane` waits for the pane's process to be another executable than the
server's: an exec comes after the chdir. See the comment above it in pr_loop_fakes.py for what was and was not observed.

The guard reads, as syntax trees, the modules that drive a real tmux (every module of this directory that mentions `real_tmux` or a
`RealTmux*` name) and fails on a use of a verb that makes or restarts a pane (`new-session`, `new-window`, `split-window`,
`respawn-pane`, or `pr_loop.Agent(...)`, which runs the first two) in a function that does not call `settle_pane` after it, unless
the use is on ALLOWLIST with its reason. An entry that matches no unsettled use fails too (the use is gone or settled now): the list
cannot go stale. A grouped twin (`new-session -t`) makes no pane and is not a use. The guard is shown to fire on the tree itself
(`test_without_its_settles_the_tree_is_flagged_at_the_sites_that_have_one`) and on small sources of each shape.
"""
import ast
import os
import shutil
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pr_loop_fakes import (SETTLE_BOUND, SETTLE_POLL, FakeTime, Settled, process_image, require_proc_images,  # noqa: E402
                           settle_pane)

TMUX, SHELL, SERVER = "/usr/bin/tmux", "/bin/sh", "10"


class World:
    """A pane, its process and the tmux server as `settle_pane` reads them, scripted by how many sleeps have passed: `panes(n)` is
    what the pane read says, `images(n)` the executables by process ID (a process that is not in it is gone). Time is fake."""

    def __init__(self, panes, images):
        self.time, self.panes, self.images, self.asked = FakeTime(), panes, images, []

    @property
    def sleeps(self):
        return self.time.sleeps

    def read(self, pane):
        self.asked.append(("read", pane))
        return self.panes(len(self.sleeps))

    def image(self, pid):
        self.asked.append(("image", pid))
        return self.images(len(self.sleeps)).get(pid)

    def settle(self, pane="%5"):
        return settle_pane(pane, read=self.read, image=self.image, version=lambda: "tmux 9.9", clock=self.time.monotonic,
                           sleep=self.time.sleep)


class SettleWaitTests(unittest.TestCase):
    def refused(self, made):
        """The message of the failure of `made.settle()`."""
        with self.assertRaises(AssertionError) as caught:
            made.settle()
        return str(caught.exception)

    def test_a_process_that_is_still_the_servers_executable_is_waited_for_until_it_execs(self):
        # (the 3 sleeps: the same image on the first three reads, another on the fourth)
        made = World(lambda n: ("0", "11", SERVER), lambda n: {SERVER: TMUX, "11": TMUX if n < 3 else SHELL})
        self.assertEqual(Settled("0", "11", SHELL), made.settle())
        self.assertEqual([SETTLE_POLL] * 3, made.sleeps, "it read again every poll, always after the same wait")
        self.assertEqual(("read", "%5"), made.asked[0])

    def test_a_process_that_has_exec_d_settles_the_pane_at_once(self):
        made = World(lambda n: ("0", "11", SERVER), lambda n: {SERVER: TMUX, "11": SHELL})
        self.assertEqual(Settled("0", "11", SHELL), made.settle())
        self.assertEqual([], made.sleeps, "the control of the test above: nothing is waited for when there is nothing to wait for")

    def test_the_process_is_read_again_every_time_so_that_a_pane_started_again_settles_on_its_new_process(self):
        # `respawn-pane` gives the pane another process while the old one may still run the server's image: the old one never
        # execs here, so a wait that kept its first process ID would never end
        made = World(lambda n: ("0", "11" if n == 0 else "12", SERVER),
                     lambda n: {SERVER: TMUX, "11": TMUX, "12": TMUX if n < 1 else SHELL})
        self.assertEqual(Settled("0", "12", SHELL), made.settle())
        self.assertIn(("image", "12"), made.asked)

    def test_a_process_that_is_gone_while_the_pane_is_not_dead_is_waited_for_until_the_bound_and_the_failure_says_what_was_seen(self):
        made = World(lambda n: ("0", "11", SERVER), lambda n: {SERVER: TMUX})
        message = self.refused(made)
        for part in ("pane %5", f"within {SETTLE_BOUND:g}s", "process 11", "gone, though tmux does not say the pane is dead", "(tmux 9.9)"):
            self.assertIn(part, message)
        self.assertEqual({SETTLE_POLL}, set(made.sleeps), "one fixed wait between reads: no growing sleeps")
        self.assertLessEqual(abs(len(made.sleeps) - SETTLE_BOUND / SETTLE_POLL), 1, "and it stops at the bound")

    def test_a_process_that_still_runs_the_servers_executable_at_the_bound_fails_naming_it(self):
        made = World(lambda n: ("0", "11", SERVER), lambda n: {SERVER: TMUX, "11": TMUX})
        message = self.refused(made)
        self.assertIn(f"pane %5 did not settle within {SETTLE_BOUND:g}s: its process 11 was still {TMUX}, the tmux server's own executable "
                      "(tmux 9.9)", message)

    def test_a_pane_for_which_tmux_reports_no_process_is_waited_for_unless_it_is_dead(self):
        made = World(lambda n: ("0", "", SERVER), lambda n: {SERVER: TMUX})
        self.assertIn("process (none) was not reported by tmux, though the pane is not dead", self.refused(made))
        self.assertGreater(len(made.sleeps), 0)

    def test_a_process_that_is_gone_settles_the_pane_only_when_tmux_says_the_pane_is_dead(self):
        # first two reads: the process is gone and the pane is alive (it is being started again): wait; then the pane is dead
        made = World(lambda n: ("0", "11", SERVER) if n < 2 else ("1", "11", SERVER), lambda n: {SERVER: TMUX})
        self.assertEqual(Settled("1", "11", None), made.settle())
        self.assertEqual([SETTLE_POLL] * 2, made.sleeps)

    def test_a_dead_pane_settles_at_once_with_the_process_tmux_3_8_does_not_report_for_it_and_with_the_one_3_4_does(self):
        for pid in ("", "11"):
            with self.subTest(pid=pid):
                made = World(lambda n: ("1", pid, SERVER), lambda n: {SERVER: TMUX})
                self.assertEqual(Settled("1", pid, None), made.settle())
                self.assertEqual([], made.sleeps)

    def test_a_pane_the_server_does_not_have_fails_at_once(self):
        made = World(lambda n: ("", "", SERVER), lambda n: {SERVER: TMUX})
        self.assertEqual(f"the tmux server {SERVER} has no pane %5", self.refused(made))
        self.assertEqual([], made.sleeps, "no wait: nothing is going to change")

    def test_a_server_that_is_gone_fails_at_once(self):
        made = World(lambda n: ("0", "11", SERVER), lambda n: {"11": SHELL})
        self.assertIn(f"/proc/{SERVER}/exe", self.refused(made))
        self.assertEqual([], made.sleeps)


class ProcessImageTests(unittest.TestCase):
    """`process_image` against real processes: what the wait rests on is that an exec changes `/proc/<pid>/exe`, and that a process
    that has exited has none."""

    def setUp(self):
        require_proc_images(self)

    def child(self, *argv, **kwargs):
        child = subprocess.Popen([sys.executable, "-c", *argv], **kwargs)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        if child.stdin:
            self.addCleanup(child.stdin.close)
        return child

    def test_an_exec_changes_the_image_and_it_is_known_when_it_has_happened(self):
        sleeper = shutil.which("sleep")
        # The child closes its end of a pipe by exec (close-on-exec): the parent reads end of file exactly when the exec has
        # happened, so nothing is polled.
        code = ("import os, sys\nos.set_inheritable(int(sys.argv[1]), False)\nsys.stdin.readline()\n"
                "os.execv(sys.argv[2], ['sleep', '30'])\n")
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        child = self.child(code, str(writer), sleeper, stdin=subprocess.PIPE, pass_fds=(writer,))
        os.close(writer)
        self.assertEqual(os.path.realpath(sys.executable), os.path.realpath(process_image(child.pid)))
        child.stdin.write(b"go\n")
        child.stdin.flush()
        self.assertEqual(b"", os.read(reader, 1), "end of file: the child has exec'd")
        self.assertEqual(os.path.realpath(sleeper), os.path.realpath(process_image(child.pid)))

    def test_a_process_that_has_exited_has_no_image_whether_or_not_it_was_waited_for(self):
        child = self.child("import sys; sys.stdin.readline()", stdin=subprocess.PIPE)
        self.assertIsNotNone(process_image(child.pid))
        child.stdin.close()
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)  # exited, and still there for `wait` to collect
        self.assertIsNone(process_image(child.pid), "an exited process that is not yet collected")
        child.wait()
        self.assertIsNone(process_image(child.pid), "and one that is collected")


# ---- the guard ----------------------------------------------------------------------------------------------------------
VERBS = ("new-session", "new-window", "split-window", "respawn-pane")
SETTLE = "settle_pane"
TESTS, FAKES = "test_pr_loop_tmux.py", "pr_loop_fakes.py"

# Every use of a verb that is NOT followed by a settle in its function, with the reason it needs none (a use that is settled has
# no entry: an entry that matches no unsettled use fails). A pane's directory and foreground command are the facts that can
# be read too early; the start path, start command, window and session names, dead flag and process ID are kept by the server.
SERVER_SIDE = ("reads only what the server itself keeps of the pane (window and session names, ID, dead flag, process ID, start "
               "path and start command), never its current path or foreground command")
REFUSED = "tmux refuses it (`duplicate session`, `can't find session`) and the test asserts that: no pane is made"
SCRIPT_WRITES = ("the asserted value is a file that the pane's own script writes, which the test waits for (`recorded`): only a "
                 "process that has exec'd can have written it")
ALLOWLIST = {
    (TESTS, "RealTmuxCase.start_keeper", "new-session"):
        "the keeper only holds the server open: nothing asserts anything of its current path or command",
    (TESTS, "RealTmuxSessionTests.test_closing_an_agent_removes_its_window_only_and_a_pane_the_operator_split_off_survives",
     "split-window"): SERVER_SIDE,
    (TESTS, "RealTmuxServerIdentityTests.test_the_old_id_that_is_now_a_pane_of_the_operators_survives_and_nothing_is_pasted_into_it",
     "new-session"): SERVER_SIDE + "; the runner's reads of it stop at the identity of the server",
    (TESTS, "RealTmuxAnswerTests.test_a_session_name_in_use_is_a_duplicate_and_a_missing_one_cannot_be_found", "new-session"): REFUSED,
    (TESTS, "RealTmuxAnswerTests.test_a_session_name_in_use_is_a_duplicate_and_a_missing_one_cannot_be_found", "new-window"): REFUSED,
    (TESTS, "RealTmuxAnswerTests.test_an_exact_target_never_reaches_a_session_whose_name_merely_starts_with_it", "new-session"):
        SERVER_SIDE,
    (TESTS, "RealTmuxAnswerTests.test_an_exact_target_never_reaches_a_session_whose_name_merely_starts_with_it", "new-window"):
        "one is refused (`can't find session`), the other makes a window that is only counted and whose session tmux names: "
        "window counts and names are the server's",
    (TESTS, "RealTmuxEnvironmentTests.test_a_later_agent_sees_the_runners_value_not_the_one_the_session_was_made_with",
     "new-window"): SCRIPT_WRITES,
    (TESTS, "RealTmuxEnvironmentTests.test_a_pattern_of_update_environment_is_matched_the_way_tmux_matches_it", "new-window"):
        SCRIPT_WRITES,
    (TESTS, "RealTmuxListingTests.test_a_pane_that_is_started_again_has_another_process_and_is_the_same_pane_in_every_other_way",
     "respawn-pane"): "waits for a new process ID and compares only what the server keeps from the start (start command and path, "
                      "window, session, server) and the dead flag",
    (TESTS, "RealTmuxListingTests.test_a_dead_pane_that_is_started_again_is_alive_with_a_process", "respawn-pane"):
        "waits for the dead flag and a process ID, which tmux sets when it forks, and asserts nothing else",
    (TESTS, "RealTmuxListingTests.test_where_a_pane_is_now_is_not_where_it_was_started", "new-window"):
        "waits for `pane_current_path` to be the directory the pane's own `cd` moves it to: the value asserted is one only a "
        "process that has exec'd can have",
    (TESTS, "RealTmuxListingTests.test_a_window_knows_its_panes_so_that_the_last_one_of_it_can_be_told", "split-window"):
        "asserts window IDs only: " + SERVER_SIDE,
    (TESTS, "RealTmuxListingTests.test_q_quotes_what_a_shell_needs_quoted_and_every_value_is_read_back_whatever_this_tmux_quotes_"
            "besides", "new-window"): "reads the window name and its `q:` quoting: " + SERVER_SIDE,
    (TESTS, "RealTmuxListingTests.test_q_quotes_what_a_shell_needs_quoted_and_every_value_is_read_back_whatever_this_tmux_quotes_"
            "besides", "new-session"): "reads `q:pane_start_path`: " + SERVER_SIDE,
    (TESTS, "RealTmuxListingTests.test_the_start_command_is_shown_as_the_fake_shows_it", "new-window"):
        "reads `pane_start_command` only: " + SERVER_SIDE,
    (TESTS, "RealTmuxGateCase.agent", "Agent"):
        "waits for the pane's foreground command to be the program the agent script `exec`s (`sleep`, `python3`): the value "
        "asserted is one only a process that has exec'd can show",
    (TESTS, "RealTmuxCloseGateTests.test_an_idle_pane_that_is_started_again_before_the_kill_is_left_open_when_only_its_process_is_"
            "another", "respawn-pane"):
        "waits for another process ID and a foreground command of `sleep`, which only the process that has run the agent "
        "script to its `exec` shows",
    (TESTS, "RealTmuxReuseGateTests.test_a_pane_started_again_before_the_paste_gets_nothing_when_only_its_process_is_another",
     "respawn-pane"):
        "waits for another process ID and a foreground command of `sleep`, which only the process that has run the agent "
        "script to its `exec` shows",
    (FAKES, "FakeEnv.start_real_tmux", "new-session"):
        "the keeper only holds the server open: nothing asserts anything of its current path or command",
}


def scan(tree):
    """`[(qualified function name, token, line, settled)]` for every use in the syntax tree of a verb that makes or restarts a
    pane: a string that is exactly one of VERBS (a call's argument, an element of a list or tuple that is a command) or a call of
    `Agent`. A grouped twin (`new-session` beside `-t`) makes no pane. `settled`: a call of `settle_pane` in the same function
    ends after the use starts (a settle that wraps the use counts: it runs after it)."""
    twins = set()
    for node in ast.walk(tree):
        elements = node.args if isinstance(node, ast.Call) else node.elts if isinstance(node, (ast.Tuple, ast.List)) else ()
        if any(isinstance(item, ast.Constant) and item.value == "-t" for item in elements):
            twins.update(id(item) for item in elements if isinstance(item, ast.Constant) and item.value == "new-session")
    made, settles = [], []

    def walk(node, scope):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, scope + (child.name,))
                continue
            token = None
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and child.value in VERBS and id(child) not in twins:
                token = child.value
            elif isinstance(child, ast.Call):
                callee = child.func
                name = callee.attr if isinstance(callee, ast.Attribute) else callee.id if isinstance(callee, ast.Name) else None
                if name == "Agent":
                    token = name
                elif name == SETTLE:
                    settles.append((scope, (child.end_lineno, child.end_col_offset)))
            if token is not None:
                made.append((scope, token, child.lineno, (child.lineno, child.col_offset)))
            walk(child, scope)
    walk(tree, ())
    return [(".".join(scope), token, line, any(where == scope and end > start for where, end in settles))
            for scope, token, line, start in made]


def judge(trees, allowlist):
    """`(unsettled, stale)` for `trees`, file name -> syntax tree: the `(file, function, token, line)` of each use that is neither
    settled nor on `allowlist`, and the `(file, function, token)` of each entry that no unsettled use matches."""
    unsettled, matched = [], set()
    for name, tree in trees.items():
        for function, token, line, settled in scan(tree):
            if settled:
                continue
            if (name, function, token) in allowlist:
                matched.add((name, function, token))
            else:
                unsettled.append((name, function, token, line))
    return unsettled, sorted(set(allowlist) - matched)


def drives_real_tmux(tree):
    """Whether a module mentions `real_tmux` (the way `FakeEnv` is told to leave tmux real) or a `RealTmux*` name."""
    for node in ast.walk(tree):
        name = getattr(node, "id", None) or getattr(node, "attr", None) or getattr(node, "arg", None) or getattr(node, "name", None)
        if isinstance(name, str) and (name == "real_tmux" or name.startswith("RealTmux")):
            return True
    return False


def real_tmux_trees(directory=HERE):
    """The syntax trees of the modules of `directory` that drive a real tmux, by file name (this module is not one of them: it holds
    the verbs as data)."""
    trees = {}
    for path in sorted(directory.glob("*.py")):
        if path.name != Path(__file__).name:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            if drives_real_tmux(tree):
                trees[path.name] = tree
    return trees


class Unsettle(ast.NodeTransformer):
    """The same tree with every call of `settle_pane` renamed, so that nothing settles: what the tree would be without them."""

    def visit_Call(self, node):
        self.generic_visit(node)
        callee = node.func
        if isinstance(callee, ast.Name) and callee.id == SETTLE:
            node.func = ast.copy_location(ast.Name("no_such_settle", ast.Load()), callee)
        elif isinstance(callee, ast.Attribute) and callee.attr == SETTLE:
            callee.attr = "no_such_settle"
        return node


class SettleGuardTests(unittest.TestCase):
    def test_every_pane_the_real_tmux_modules_make_is_settled_or_on_the_allowlist_with_its_reason(self):
        trees = real_tmux_trees()
        self.assertTrue({TESTS, FAKES} <= set(trees), f"the modules that drive a real tmux are found: {sorted(trees)}")
        unsettled, stale = judge(trees, ALLOWLIST)
        self.assertEqual([], unsettled, "a pane is made or restarted here and never settled after (settle_pane) in the same function: "
                                        "a read of its path or foreground command can see the server's directory")
        self.assertEqual([], stale, "allowlist entries that match no unsettled use (the use is gone, settled, or renamed): remove them")

    def test_every_allowlist_entry_has_a_reason(self):
        for key, reason in ALLOWLIST.items():
            with self.subTest(key=key):
                self.assertIn(key[2], VERBS + ("Agent",))
                self.assertGreaterEqual(len(str(reason).split()), 6, "a reason is a sentence")

    def test_without_its_settles_the_tree_is_flagged_at_the_sites_that_have_one(self):
        # The tree as it was before the settles were added: every call of `settle_pane` renamed. The guard must name the sites
        # that have one (the ones this change added), and every other use is still on the allowlist.
        trees = {name: Unsettle().visit(tree) for name, tree in real_tmux_trees().items()}
        unsettled, stale = judge(trees, ALLOWLIST)
        self.assertEqual([], stale)
        flagged = {(name, function, token) for name, function, token, _ in unsettled}
        expected = {
            (TESTS, "RealTmuxCase.agent", "Agent"),
            (TESTS, "RealTmuxListingTests.test_a_value_the_format_quotes_comes_back_as_it_was_whatever_it_holds", "new-session"),
            (TESTS, "RealTmuxListingTests.test_a_split_of_yours_is_not_started_with_exec_whatever_its_directory_and_window_are",
             "split-window"),
            (TESTS, "RealTmuxScenarioTests.test_a_pane_you_opened_in_the_runners_window_is_listed_as_in_the_way_and_never_closed",
             "split-window"),
            (TESTS, "RealTmuxCloseGateTests.test_a_dead_pane_that_is_started_again_before_the_kill_is_left_open_and_one_that_is_not_"
                    "is_closed", "respawn-pane"),
        }
        self.assertEqual(set(), expected - flagged)

    # ---- the shapes the guard must tell apart, on small sources -------------------------------------------------------
    def judged(self, source, allowlist=None):
        return judge({"m.py": ast.parse(textwrap.dedent(source))}, allowlist or {})

    def test_each_verb_and_an_agent_that_nothing_settles_is_flagged(self):
        for token, use in [(verb, f'self.tmux_ok("{verb}", "-d")') for verb in VERBS] + [("Agent", "pr_loop.Agent(a, b, 7, 'draft')"),
                                                                                         ("Agent", "Agent(a, b, 7, 'draft')")]:
            with self.subTest(use=use):
                unsettled, _ = self.judged(f"class T:\n    def test_x(self):\n        pane = {use}\n        self.assertTrue(pane)\n")
                self.assertEqual([("m.py", "T.test_x", token, 3)], unsettled)

    def test_a_settle_after_the_use_in_the_same_function_passes_in_every_spelling(self):
        for settle in ("settle_pane(pane)", "pr_loop_fakes.settle_pane(pane)", "self.settle_pane(pane)"):
            with self.subTest(settle=settle):
                self.assertEqual(([], []), self.judged(f'def test_x(self):\n    pane = self.tmux_ok("split-window")\n    {settle}\n'))

    def test_a_settle_that_wraps_the_use_or_sits_in_a_later_lambda_counts(self):
        self.assertEqual(([], []), self.judged('def test_x(self):\n    settle_pane(self.tmux_ok("new-session", "-d",\n'
                                               '                              "-P"))\n'))
        self.assertEqual(([], []), self.judged('def test_x(self, pane):\n    self.left_open(pane, lambda: self.tmux_ok("respawn-pane"),\n'
                                               '                   lambda: self.field(pane) == "0" and settle_pane(pane))\n'))

    def test_a_settle_that_comes_before_the_use_or_is_in_another_function_does_not_count(self):
        unsettled, _ = self.judged('def test_x(self, pane):\n    settle_pane(pane)\n    self.tmux_ok("new-window")\n')
        self.assertEqual([("m.py", "test_x", "new-window", 3)], unsettled)
        unsettled, _ = self.judged('class T:\n    def a(self):\n        self.tmux_ok("new-window")\n'
                                   '    def b(self, pane):\n        settle_pane(pane)\n')
        self.assertEqual([("m.py", "T.a", "new-window", 3)], unsettled)
        unsettled, _ = self.judged('def test_x(self, pane):\n    def make():\n        return self.tmux_ok("split-window")\n'
                                   '    make()\n    settle_pane(pane)\n')
        self.assertEqual([("m.py", "test_x.make", "split-window", 3)], unsettled, "a use in a nested function is that function's")

    def test_a_grouped_twin_makes_no_pane_but_the_same_verb_without_a_group_does(self):
        self.assertEqual(([], []), self.judged('def t(self):\n    self.tmux_ok("new-session", "-d", "-t", s, "-s", twin)\n'
                                               '    cmd = ("new-session", "-d", "-t", s)\n'))
        unsettled, _ = self.judged('def t(self):\n    self.tmux_ok("new-session", "-d", "-s", twin)\n'
                                   '    self.tmux_ok("new-window", "-d", "-t", s)\n')
        self.assertEqual(["new-session", "new-window"], [token for _, _, token, _ in unsettled],
                         "`-t` of new-window names the session it adds a window to, and the window is a pane")

    def test_a_verb_that_is_only_part_of_a_longer_text_is_not_a_use(self):
        self.assertEqual(([], []), self.judged('def t(self):\n    """new-session, new-window, split-window and respawn-pane"""\n'
                                               '    return "tmux new-window"\n'))

    def test_the_allowlist_passes_a_use_it_names_and_goes_stale_when_the_use_is_gone_settled_or_another(self):
        use = 'def t(self):\n    self.tmux_ok("new-window")\n'
        entry = {("m.py", "t", "new-window"): "reads only what the server itself keeps of it"}
        self.assertEqual(([], []), self.judged(use, entry))
        self.assertEqual(([], [("m.py", "t", "new-window")]), self.judged("def t(self):\n    pass\n", entry), "the use is gone")
        self.assertEqual(([], [("m.py", "t", "new-window")]),
                         self.judged(use + "    settle_pane(self.pane)\n", entry), "the use is settled: no entry is needed")
        unsettled, stale = self.judged(use.replace("new-window", "split-window"), entry)
        self.assertEqual(([("m.py", "t", "split-window", 2)], [("m.py", "t", "new-window")]), (unsettled, stale), "another verb")
        unsettled, stale = self.judged(use.replace("def t", "def u"), entry)
        self.assertEqual(([("m.py", "u", "new-window", 2)], [("m.py", "t", "new-window")]), (unsettled, stale), "another function")

    def test_the_modules_that_drive_a_real_tmux_are_found_by_what_they_mention(self):
        for source, found in [("FakeEnv(self, real_tmux=True)\n", True), ("class RealTmuxFoo(unittest.TestCase): pass\n", True),
                              ("class Foo(RealTmuxCase): pass\n", True), ("def f(real_tmux=False): pass\n", True),
                              ("tmux('new-session')\n", False)]:
            with self.subTest(source=source):
                self.assertEqual(found, drives_real_tmux(ast.parse(source)))


if __name__ == "__main__":
    unittest.main()

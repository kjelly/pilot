"""`local_test_plan.py` finds the Go tests that read a changed file (kjelly/pilot#348 D, class `planner-misses-data-readers`).

A PR that rewrites a line of `internal/delivery/transaction.go` broke a lint test (`terminal_sinks_test.go`) that anchored on
that line by its path. The plan selected the package but, for a large package, only said NEEDS_SELECTION: nothing named the test
that mattered, so the regex the Coder chose did not run it and only CI's full suite caught it.

Real captures: the three lines the scan must classify are the lines `git grep -n -F transaction.go` printed on the repository
(061711a2: `cmd/pilot/cmd/terminal_sinks_test.go` lines 43 and 243 and `cmd/pilot/cmd/outbound_workflow_test.go` line 175). The
entry-point tests run the real script on a real git repository and a real `go list`; the regex judge is checked against the
real `go test -run`.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gitrepo import Repo  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name + "_readers_under_test", SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


planner = load("local_test_plan")
CMD = "github.com/kjelly/pilot/cmd/pilot/cmd"
SPEC = "github.com/kjelly/pilot/internal/spec"
X = "github.com/kjelly/pilot/internal/x"
HAVE_GO = shutil.which("go") is not None

# Captured from the repository (see the module docstring).
TABLE_LINE = '\t{"internal/delivery/transaction.go", "Transaction.runStep", "AppendEvent", "T2", "P2-6",'
CONST_LINE = '\t\t\tmovedFile   = "internal/delivery/transaction.go"'
JOIN_LINE = ('\tfile, err := parser.ParseFile(fset, filepath.Join("..", "..", "..", "internal", "delivery", "transaction.go"), '
             'nil, 0)')
DELIVERY = "internal/delivery/transaction.go"


class ClassifyTests(unittest.TestCase):
    """How one test line names a changed path: the pass cases are real captures, the refused ones are their near misses."""

    def test_the_whole_path_as_one_literal(self):
        self.assertEqual("path", planner.classify(TABLE_LINE, "cmd/pilot/cmd", DELIVERY, False))
        self.assertEqual("path", planner.classify(CONST_LINE, "cmd/pilot/cmd", DELIVERY, False))

    def test_the_components_of_a_join_with_dot_dot_steps(self):
        self.assertEqual("components", planner.classify(JOIN_LINE, "cmd/pilot/cmd", DELIVERY, False))

    def test_a_join_that_leaves_the_repository_is_not_this_file(self):
        # one step too few: from cmd/pilot/cmd it names cmd/internal/delivery/transaction.go, which is another path
        line = 'filepath.Join("..", "..", "internal", "delivery", "transaction.go")'
        self.assertIsNone(planner.classify(line, "cmd/pilot/cmd", DELIVERY, False))

    def test_a_test_reading_its_own_testdata_names_it_relative_to_its_directory(self):
        line = 'data, err := os.ReadFile(filepath.Join("testdata", "freeipa-cli-options.txt"))'
        path = "internal/spec/testdata/freeipa-cli-options.txt"
        self.assertEqual("components", planner.classify(line, "internal/spec", path, False))
        self.assertIsNone(planner.classify(line, "internal/other", path, False))

    def test_the_basename_counts_only_when_no_other_tracked_file_has_it(self):
        line = '\t_ = "transaction.go"'
        self.assertEqual("basename", planner.classify(line, "cmd/pilot/cmd", DELIVERY, True))
        self.assertIsNone(planner.classify(line, "cmd/pilot/cmd", DELIVERY, False))

    def test_a_longer_name_or_another_directory_is_not_a_hit(self):
        for line in ('"internal/delivery/transaction.go.bak"', '"internal/delivery/transaction.gone"',
                     '"xinternal/delivery/transaction.go"', '"transaction.go"', '"internal/other/transaction.go"'):
            with self.subTest(line=line):
                self.assertIsNone(planner.classify(line, "cmd/pilot/cmd", DELIVERY, False))

    def test_a_comment_only_line_is_never_a_hit(self):
        self.assertIsNone(planner.classify('\t// see "internal/delivery/transaction.go"', "cmd/pilot/cmd", DELIVERY, True))

    def test_a_top_level_file_is_named_by_a_whole_literal_not_by_a_longer_path(self):
        self.assertEqual("path", planner.classify('data, _ := os.ReadFile("go.mod")', "cmd/pilot", "go.mod", False))
        self.assertEqual("components", planner.classify('filepath.Join("..", "..", "Makefile")', "cmd/pilot", "Makefile", False))
        self.assertIsNone(planner.classify('os.ReadFile("tmp/go.mod")', "cmd/pilot", "go.mod", False))

    def test_a_directory_is_named_as_a_literal_or_as_a_join(self):
        self.assertTrue(planner.names_directory('filepath.Glob("playbooks/apply/*.yml")', "internal/spec", "playbooks/apply"))
        self.assertTrue(planner.names_directory('filepath.Join(root, "playbooks", "apply")', "internal/spec", "playbooks/apply"))
        self.assertFalse(planner.names_directory('filepath.Join(root, "playbooks", "check")', "internal/spec", "playbooks/apply"))


class FunctionMappingTests(unittest.TestCase):
    SOURCE = "\n".join([
        "package cmd",                                   # 1
        "",                                              # 2
        "var table = []string{",                         # 3
        '\t"internal/x/y.go",',                          # 4
        "}",                                             # 5
        "",                                              # 6
        "func TestOne(t *testing.T) {",                  # 7
        '\t_ = "inside"',                                # 8
        "}",                                             # 9
        "",                                              # 10
        "func helper() string {",                        # 11
        '\treturn "in a helper"',                        # 12
        "}",                                             # 13
        "",                                              # 14
        "func TestTwo(t *testing.T) { _ = table }",      # 15
        "",                                              # 16
        "func (s suite) TestMethod(t *testing.T) {",     # 17
        "}",                                             # 18
        "",                                              # 19
        "func TestMain(m *testing.M) {",                 # 20
        "}",                                             # 21
        "",                                              # 22
        "func Testlower(t *testing.T) {",                # 23
        "}",                                             # 24
        "",                                              # 25
        "func TestThree(t *testing.T) {",                # 26
        "\tt.Run(\"sub\", func(t *testing.T) {",         # 27
        '\t\t_ = "in a subtest"',                        # 28
        "\t})",                                          # 29
        "}",                                             # 30
    ])

    def functions(self):
        return planner.go_functions(self.SOURCE)

    def test_only_top_level_test_functions_are_tests(self):
        names = [(name, is_test) for _a, _b, name, is_test in self.functions()]
        self.assertEqual([("TestOne", True), ("helper", False), ("TestTwo", True), ("TestMethod", False), ("TestMain", False),
                          ("Testlower", False), ("TestThree", True)], names)

    def test_a_hit_inside_a_test_belongs_to_that_test_only(self):
        self.assertEqual((["TestOne"], False), planner.tests_for_line(self.functions(), 8))
        self.assertEqual((["TestThree"], False), planner.tests_for_line(self.functions(), 28))
        self.assertEqual((["TestTwo"], False), planner.tests_for_line(self.functions(), 15))

    def test_go_source_embedded_in_a_raw_string_has_no_functions_of_its_own(self):
        source = "\n".join(["package cmd", "", "const fixture = `", "func TestPhantom(t *testing.T) {", "}", "`", "",
                            "// func TestInAComment(t *testing.T) {", "/*", "func TestInABlock(t *testing.T) {", "}", "*/", "",
                            "func TestReal(t *testing.T) {", "\t_ = '`'", "\t_ = \"}\"", "}"])
        functions = planner.go_functions(source)
        self.assertEqual([("TestReal", True)], [(name, is_test) for _a, _b, name, is_test in functions])
        self.assertEqual((14, 17), functions[0][:2])               # the rune '`' and the string "}" do not end it early

    def test_a_hit_in_a_table_or_a_helper_belongs_to_every_test_of_the_file(self):
        every = ["TestOne", "TestTwo", "TestThree"]
        self.assertEqual((every, True), planner.tests_for_line(self.functions(), 4))
        self.assertEqual((every, True), planner.tests_for_line(self.functions(), 12))


class RunPatternTests(unittest.TestCase):
    """`go test -run` splits a pattern at `/` and `|` outside brackets and parentheses; only the first element names a test."""

    def test_split(self):
        for pattern, expected in (("TestA", ["TestA"]), ("TestA/sub/more", ["TestA"]), ("TestA|TestB/x", ["TestA", "TestB"]),
                                  ("^(TestA|TestB)$", ["^(TestA|TestB)$"]), ("^(TestA/x|TestB)$", ["^(TestA/x|TestB)$"]),
                                  ("[a/b]Test/x", ["[a/b]Test"]), (r"Test\/A/x", [r"Test\/A"])):
            with self.subTest(pattern=pattern):
                self.assertEqual(expected, planner.split_run_pattern(pattern))

    def test_a_regex_python_cannot_read_is_an_error_not_a_pass(self):
        with self.assertRaises(ValueError):
            planner.regex_runs("(unclosed", "TestA")


@unittest.skipUnless(HAVE_GO, "needs the go toolchain")
class RunPatternAgainstGoTests(unittest.TestCase):
    """The judge `regex_runs` agrees with the real `go test -run` on a table of patterns."""

    NAMES = ["TestAlpha", "TestAlphaBeta", "TestBeta", "TestGamma"]

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="run-pattern-")
        root = Path(cls.tmp.name)
        (root / "go.mod").write_text("module example.invalid/p\n\ngo 1.21\n")
        (root / "p.go").write_text("package p\n")
        body = "package p\n\nimport \"testing\"\n" + "".join(
            f"\nfunc {name}(t *testing.T) {{ t.Run(\"x\", func(t *testing.T) {{}}) }}\n" for name in cls.NAMES)
        (root / "p_test.go").write_text(body)
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def real(self, pattern):
        out = subprocess.run(["go", "test", "-count=1", "-v", "-run", pattern, "./..."], cwd=self.root, capture_output=True,
                             text=True, check=True).stdout
        return {line.split()[2] for line in out.splitlines() if line.startswith("--- PASS: ")}

    def test_the_judge_runs_exactly_what_go_runs(self):
        for pattern in ("TestAlpha", "^TestAlpha$", "TestAlpha|TestBeta", "TestAlpha/x", "^(TestAlpha|TestBeta)$",
                        "Test(Alpha|Beta)/x", "[A]lpha", "TestA.*|TestG", "TestBeta/x|TestGamma", "TestGamma/nothing", "Zeta"):
            with self.subTest(pattern=pattern):
                ran = {name for name in self.NAMES if planner.regex_runs(pattern, name)}
                self.assertEqual(self.real(pattern), ran)


def go_list_line(name, directory, tests=(), xtests=()):
    return f"{name}|{directory}||{' '.join(tests)} {' '.join(xtests)}"


class PlanCoverageTests(unittest.TestCase):
    """`plan` with a scan: a regex that does not run a reader test is NEEDS_SELECTION, and the missed tests are named."""

    PACKAGES = [{"name": X, "dir": "internal/x", "imports": [], "tests": []},
                {"name": CMD, "dir": "cmd/pilot/cmd", "imports": [], "tests": []},
                {"name": SPEC, "dir": "internal/spec", "imports": [], "tests": []},
                {"name": "small", "dir": "internal/small", "imports": [], "tests": []}]

    def reader(self, package, tests, match="path", path="internal/x/y.go", file="t_test.go"):
        return {"path": path, "file": file, "package": package, "match": match, "tests": tests, "lines": [1],
                "maps_to_every_test_of_the_file": False, "in_go_list": True}

    def scan(self, *readers, walkers=()):
        return {"complete": False, "limits": ["x"], "unmatched": [], "readers": list(readers), "possible_walkers": list(walkers)}

    def test_a_regex_that_misses_a_reader_test_is_needs_selection_and_names_it(self):
        scan = self.scan(self.reader(CMD, ["TestReads", "TestAlsoReads"]))
        result = planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "^TestOther$"}, None, scan)
        self.assertEqual("NEEDS_SELECTION", result["status"])
        self.assertEqual([{"package": CMD, "path": "internal/x/y.go", "file": "t_test.go", "match": "path",
                           "tests": ["TestReads", "TestAlsoReads"], "regression": "^TestOther$"}], result["uncovered_readers"])
        self.assertEqual([], result["missing_regression_selectors"])

    def test_a_regex_that_runs_them_all_is_planned(self):
        scan = self.scan(self.reader(CMD, ["TestReads", "TestAlsoReads"]))
        result = planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "^(TestReads|TestAlsoReads)$"}, None, scan)
        self.assertEqual(("PLANNED", []), (result["status"], result["uncovered_readers"]))
        self.assertIn(["go", "test", "-count=1", "-timeout", "10m", "-run", "^(TestReads|TestAlsoReads)$", CMD], result["commands"])

    def test_one_missed_test_of_several_is_enough(self):
        scan = self.scan(self.reader(CMD, ["TestReads", "TestAlsoReads"]))
        result = planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "TestReads$"}, None, scan)
        self.assertEqual("NEEDS_SELECTION", result["status"])
        self.assertEqual(["TestAlsoReads"], result["uncovered_readers"][0]["tests"])

    def test_without_a_scan_the_plan_is_the_two_dot_selection(self):
        result = planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "^TestOther$"})
        self.assertEqual(("PLANNED", [X]), (result["status"], result["packages"]))
        for key in ("reader_scan", "uncovered_readers", "reader_packages"):
            self.assertNotIn(key, result)

    def test_the_package_of_a_reader_joins_the_plan(self):
        scan = self.scan(self.reader("small", ["TestReads"]))
        result = planner.plan(["docs/x.md"], self.PACKAGES, {}, None, scan)
        self.assertEqual(["small"], result["packages"])
        self.assertEqual(["small"], result["reader_packages"])
        self.assertEqual([["go", "test", "-count=1", "-timeout", "10m", "small"]], result["commands"])

    def test_a_large_reader_package_without_a_regex_needs_one(self):
        scan = self.scan(self.reader(SPEC, ["TestReads"], path="docs/x.md"))
        result = planner.plan(["docs/x.md"], self.PACKAGES, {}, None, scan)
        self.assertEqual(("NEEDS_SELECTION", [SPEC]), (result["status"], result["missing_regression_selectors"]))
        self.assertEqual("TestReads", result["reader_tests"][SPEC][0]["tests"][0])

    def test_a_possible_walker_is_advice_and_never_blocks(self):
        walker = {"file": "w_test.go", "package": CMD, "match": "possible_walker", "tests": ["TestWalks"], "lines": [3],
                  "paths": ["internal/x/y.go"], "maps_to_every_test_of_the_file": False, "in_go_list": True}
        result = planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "^TestOther$"}, None, self.scan(walkers=[walker]))
        self.assertEqual(("PLANNED", []), (result["status"], result["uncovered_readers"]))
        self.assertEqual([walker], result["reader_scan"]["possible_walkers"])
        self.assertEqual([X], result["packages"])
        # and a match that is not a definite one never counts, wherever the scan put it
        advice = self.reader(CMD, ["TestWalks"], match="possible_walker")
        self.assertEqual("PLANNED", planner.plan(["internal/x/y.go"], self.PACKAGES, {CMD: "^TestOther$"}, None,
                                                  self.scan(advice))["status"])

    def test_a_narrowed_small_package_must_run_its_readers_too(self):
        scan = self.scan(self.reader("small", ["TestReads"]))
        self.assertEqual("NEEDS_SELECTION", planner.plan(["docs/x.md"], self.PACKAGES, {"small": "^TestOther$"}, None, scan)["status"])
        self.assertEqual("PLANNED", planner.plan(["docs/x.md"], self.PACKAGES, {"small": "^TestReads$"}, None, scan)["status"])

    def test_a_changed_testdata_file_selects_its_package_but_not_the_module_root(self):
        packages = [{"name": "root", "dir": ".", "imports": [], "tests": []}] + self.PACKAGES
        self.assertEqual([SPEC], planner.testdata_packages(["internal/spec/testdata/a/b.txt"], packages))
        self.assertEqual([], planner.testdata_packages(["internal/spec/notes.txt", "testdata/x.txt", "docs/testdata/y.txt"], packages))
        result = planner.plan(["internal/spec/testdata/a/b.txt"], self.PACKAGES, {SPEC: "TestReads"}, None, self.scan())
        self.assertEqual([SPEC], result["packages"])
        self.assertEqual([SPEC], result["reader_packages"])
        self.assertEqual([], planner.plan(["internal/spec/testdata/a/b.txt"], self.PACKAGES, {})["packages"])


@unittest.skipUnless(HAVE_GO, "needs the go toolchain")
class ReaderScanEntryPointTests(unittest.TestCase):
    """`local_test_plan.py --repo DIR --base B --head H` on a real git repository holding a real Go module (the large packages
    carry the module's real import paths, so the planner's LARGE set applies)."""

    FILES = {
        "go.mod": "module github.com/kjelly/pilot\n\ngo 1.21\n",
        "internal/x/y.go": "package x\n\nvar Y = 1\n",
        "internal/x/comp.go": "package x\n\nvar Comp = 1\n",
        "internal/x/unique_name.go": "package x\n\nvar U = 1\n",
        "internal/x/dup.go": "package x\n\nvar D = 1\n",
        "internal/z/dup.go": "package z\n\nvar D = 1\n",
        "internal/x/testdata/golden.txt": "one\n",
        "internal/x/x_test.go": "package x\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n",
        "internal/x/ext_test.go": ("package x_test\n\nimport \"testing\"\n\n"
                                  "func TestExternal(t *testing.T) { _ = \"internal/x/y.go\" }\n"),
        "cmd/pilot/cmd/cmd.go": "package cmd\n",
        "cmd/pilot/cmd/table_test.go": ("package cmd\n\nimport \"testing\"\n\nvar watched = []string{\"internal/x/y.go\"}\n\n"
                                       "func TestTableOne(t *testing.T) { _ = watched }\n\nfunc TestTableTwo(t *testing.T) {}\n"),
        "cmd/pilot/cmd/precise_test.go": (
            "package cmd\n\nimport (\n\t\"path/filepath\"\n\t\"testing\"\n)\n\n"
            "func TestPrecise(t *testing.T) {\n\t_ = filepath.Join(\"..\", \"..\", \"..\", \"internal\", \"x\", \"comp.go\")\n}\n\n"
            "func TestMentionsBasename(t *testing.T) {\n\t_ = \"unique_name.go\"\n}\n\n"
            "func TestNotAReader(t *testing.T) {\n\t_ = \"dup.go\"\n\t// internal/x/y.go\n}\n"),
        "internal/spec/spec.go": "package spec\n",
        "internal/spec/walker_test.go": (
            "package spec\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\t\"testing\"\n)\n\n"
            "func TestGlobsTheDirectory(t *testing.T) {\n\t_, _ = filepath.Glob(filepath.Join(\"..\", \"..\", \"internal\", \"x\", \"*.go\"))\n}\n\n"
            "func TestComputedGlob(t *testing.T) {\n\tdir := os.Getenv(\"D\")\n\t_, _ = filepath.Glob(dir + \"/*.go\")\n}\n"),
    }

    def repo(self):
        r = Repo(self)
        for name, text in self.FILES.items():
            r.write(name, text)
        base = r.commit("base")
        r.branch_from_main("pr")
        return r, base

    def scan_of(self, result):
        self.assertIn("reader_scan", result, "the plan prints no reader_scan")
        return result["reader_scan"]

    def run_plan(self, r, base, *extra):
        out = io.StringIO()
        with patch.object(sys, "argv", ["local_test_plan.py", "--repo", str(r.path), "--base", base, *extra]), \
                contextlib.redirect_stdout(out):
            code = planner.main()
        return code, json.loads(out.getvalue())

    def change(self, r, *names):
        for name in names:
            r.write(name, self.FILES[name] + "// changed\n")
        return r.commit("the PR changes " + ", ".join(names))

    def test_the_readers_of_a_changed_file_are_listed_with_their_tests_and_how_they_name_it(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go", "internal/x/comp.go", "internal/x/unique_name.go", "internal/x/dup.go")
        code, result = self.run_plan(r, base, "--regression", f"{CMD}=.")
        found = {(x["path"], x["file"]): x for x in self.scan_of(result)["readers"]}
        self.assertEqual({("internal/x/y.go", "cmd/pilot/cmd/table_test.go"), ("internal/x/y.go", "internal/x/ext_test.go"),
                          ("internal/x/comp.go", "cmd/pilot/cmd/precise_test.go"),
                          ("internal/x/unique_name.go", "cmd/pilot/cmd/precise_test.go")}, set(found))
        table = found[("internal/x/y.go", "cmd/pilot/cmd/table_test.go")]
        self.assertEqual((["TestTableOne", "TestTableTwo"], True, "path", CMD),
                         (table["tests"], table["maps_to_every_test_of_the_file"], table["match"], table["package"]))
        external = found[("internal/x/y.go", "internal/x/ext_test.go")]
        self.assertEqual((["TestExternal"], False, X), (external["tests"], external["maps_to_every_test_of_the_file"],
                                                        external["package"]))
        comp = found[("internal/x/comp.go", "cmd/pilot/cmd/precise_test.go")]
        self.assertEqual((["TestPrecise"], "components"), (comp["tests"], comp["match"]))
        unique = found[("internal/x/unique_name.go", "cmd/pilot/cmd/precise_test.go")]
        self.assertEqual((["TestMentionsBasename"], "basename"), (unique["tests"], unique["match"]))
        # dup.go has a namesake in internal/z: a basename mention proves nothing; the comment line is not a read
        self.assertIn("internal/x/dup.go", self.scan_of(result)["unmatched"])

    def test_a_large_package_regex_that_misses_a_reader_is_needs_selection_naming_it(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go", "internal/x/comp.go", "internal/x/unique_name.go")
        code, result = self.run_plan(r, base, "--regression", f"{CMD}=^TestPrecise$")
        self.assertEqual((2, "NEEDS_SELECTION"), (code, result["status"]))
        missed = {(m["path"], t) for m in result["uncovered_readers"] for t in m["tests"]}
        self.assertEqual({("internal/x/y.go", "TestTableOne"), ("internal/x/y.go", "TestTableTwo"),
                          ("internal/x/unique_name.go", "TestMentionsBasename")}, missed)
        self.assertEqual([], result["missing_regression_selectors"])

    def test_a_regex_that_runs_every_reader_is_planned(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go", "internal/x/comp.go", "internal/x/unique_name.go")
        code, result = self.run_plan(r, base, "--regression",
                                     f"{CMD}=^(TestPrecise|TestMentionsBasename|TestTableOne|TestTableTwo)$")
        self.assertEqual((0, "PLANNED", []), (code, result["status"], result.get("uncovered_readers")))
        self.assertIn(X, result["packages"])           # the external test of internal/x is in its own package's run
        self.assertTrue(any(c[-1] == CMD and "-run" in c for c in result["commands"]))

    def test_a_glob_reader_is_advice_not_a_found_reader(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go")
        code, result = self.run_plan(r, base, "--regression", f"{CMD}=^(TestTableOne|TestTableTwo)$")
        scan = self.scan_of(result)
        self.assertEqual((0, "PLANNED"), (code, result["status"]))
        self.assertFalse(scan["complete"])
        self.assertTrue(any("Glob" in limit and "not seen" in limit for limit in scan["limits"]))
        # the test that names the directory is a possible walker; the one that computes its pattern is not seen at all
        self.assertEqual(["internal/spec/walker_test.go"], [w["file"] for w in scan["possible_walkers"]])
        self.assertEqual(["TestGlobsTheDirectory"], scan["possible_walkers"][0]["tests"])   # TestComputedGlob is not seen
        self.assertNotIn("internal/spec/walker_test.go", [x["file"] for x in scan["readers"]])
        self.assertNotIn(SPEC, result["packages"])                 # advice never adds a package or demands a regex

    def test_the_scan_is_always_printed_and_never_claims_to_be_complete(self):
        r, base = self.repo()
        self.change(r, "internal/x/dup.go")
        code, result = self.run_plan(r, base)
        scan = self.scan_of(result)
        self.assertEqual((0, False, ["internal/x/dup.go"], []), (code, scan["complete"], scan["unmatched"], scan["readers"]))
        self.assertGreaterEqual(len(scan["limits"]), 5)
        self.assertTrue(any("CI" in limit for limit in scan["limits"]))
        self.assertNotIn("base_readers_not_in_head", scan)

    def test_a_deleted_path_is_still_read_by_its_tests(self):
        r, base = self.repo()
        r.git("rm", "-q", "internal/x/y.go")
        r.commit("delete y.go")
        code, result = self.run_plan(r, base, "--regression", f"{CMD}=.")
        self.assertIn("internal/x/y.go", {x["path"] for x in self.scan_of(result)["readers"]})

    def test_a_changed_testdata_file_selects_the_package_that_owns_it(self):
        r, base = self.repo()
        self.change(r, "internal/x/testdata/golden.txt")
        code, result = self.run_plan(r, base)
        self.assertEqual([X], result["packages"])
        self.assertEqual([X], result.get("reader_packages"))
        self.assertIn(["go", "test", "-count=1", "-timeout", "10m", X], result["commands"])

    def test_live_base_lists_the_readers_the_branch_does_not_have_yet(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go")
        r.git("switch", "-q", "main")
        r.write("cmd/pilot/cmd/lint_test.go", ("package cmd\n\nimport \"testing\"\n\n"
                                               "func TestLint(t *testing.T) {\n\t_ = \"internal/x/y.go\"\n}\n"))
        r.write("cmd/pilot/cmd/table_test.go", self.FILES["cmd/pilot/cmd/table_test.go"] + "\nfunc TestTableThree(t *testing.T) {}\n")
        r.commit("main: a new lint and a third test in the table file")
        r.git("switch", "-q", "pr")
        flags = ("--regression", f"{CMD}=^(TestTableOne|TestTableTwo)$")
        _, plain = self.run_plan(r, base, *flags)
        self.assertNotIn("base_readers_not_in_head", self.scan_of(plain))
        self.assertNotIn("cmd/pilot/cmd/lint_test.go", [x["file"] for x in self.scan_of(plain)["readers"]])
        code, result = self.run_plan(r, base, *flags, "--live-base", "main")
        scan = self.scan_of(result)
        self.assertEqual(plain["status"], result["status"])        # advice about a base HEAD does not contain: it never decides
        self.assertEqual(r.out("rev-parse", "main"), scan["live_base_sha"])
        later = {(x["file"], t, x["file_in_head"]) for x in scan["base_readers_not_in_head"] for t in x["tests"]}
        self.assertEqual({("cmd/pilot/cmd/lint_test.go", "TestLint", False), ("cmd/pilot/cmd/table_test.go", "TestTableThree", True)},
                         later)

    def test_a_live_base_that_is_not_a_commit_is_a_stop(self):
        r, base = self.repo()
        self.change(r, "internal/x/y.go")
        code, result = self.run_plan(r, base, "--live-base", "no-such-ref")
        self.assertEqual((1, "STOP"), (code, result["status"]))

    def test_the_go_list_format_names_the_test_files_of_a_real_package(self):
        r, base = self.repo()
        out = subprocess.check_output(["go", "list", "-f", planner.GO_LIST_FORMAT, "./internal/x"], cwd=r.path).decode()
        (package,) = planner.parse_go_list(out, r.path)
        self.assertEqual(("internal/x", ["internal/x/ext_test.go", "internal/x/x_test.go"]),
                         (package["dir"], sorted(package["tests"])))


if __name__ == "__main__":
    unittest.main()

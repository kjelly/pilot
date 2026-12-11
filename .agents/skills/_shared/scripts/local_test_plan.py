#!/usr/bin/env python3
"""Compute local test scope; large cmd/spec packages require explicit regressions.

This is a plan, not a coverage verdict. Full normal/race suites belong in CI. Every non-empty change plans `make skill-test`:
for the suites the change can reach (skill_suites.py derives them, with the reason for each), or for all of them when a changed
path is unknown (read by no suite: a Go-only, playbook-only or docs-only change has one, so it plans the plain `make
skill-test`), deleted, renamed or type-changed, or the derivation fails. Only an empty diff plans no skill command. CI runs the
whole `make skill-test` either way, when a changed path is one a skill suite can read (`scripts/ci-impact.py` keeps that trigger
list, checked against skill_suites.py's derivation), and skips it otherwise.

A plan also lists the Go tests that read a changed file (`reader_scan`, kjelly/pilot#348): a test that names a changed path as a
literal (whole, as the components of a `filepath.Join`, or by a basename no other tracked file has) is a reader, and a large
package's `--regression PACKAGE=REGEX` that does not run it is NEEDS_SELECTION, with the reader tests named. The scan is text
search over `*_test.go` files: it is never complete, and says what it cannot see.
"""
import argparse
import collections
import json
import posixpath
from pathlib import Path
import re
import subprocess
import sys

# Run from a skill snapshot, this script must not add `__pycache__` there, and under `python3 -I` its own directory is not on
# sys.path: no bytecode, and the directory is added (last) before the import.
sys.dont_write_bytecode = True
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.append(_HERE)
import skill_suites  # noqa: E402  (a pure module: it starts no process)

LARGE = {"github.com/kjelly/pilot/cmd/pilot/cmd", "github.com/kjelly/pilot/internal/spec"}

# `go list` also names each package's test files: the reader scan maps a hit in a `*_test.go` file to its package with them.
GO_LIST_FORMAT = ('{{.ImportPath}}|{{.Dir}}|{{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}'
                  '|{{join .TestGoFiles " "}} {{join .XTestGoFiles " "}}')
# The matches a `--regression` regex must run: the changed path, spelled whole or as the components of a join, or by a basename
# no other tracked file has. A `possible_walker` is advice only: it names the parent directory in a test that walks directories.
DEFINITE = ("path", "components", "basename")
STRENGTH = {name: i for i, name in enumerate(DEFINITE)}
WALKER_CALLS = ("Glob(", "WalkDir(", "ReadDir(", "Walk(")
GREP_BATCH = 120
LIMITS = [
    "a reader is found by literal text in `*_test.go` files of the scanned tree: a path computed at run time, joined from "
    "variables or built with `+`, read through a helper in a non-test file, loaded from a data file or named by a `Glob`, "
    "`WalkDir` or `ReadDir` pattern is not seen",
    "a `possible_walker` (a test that calls Glob/WalkDir/ReadDir and names the changed file's parent directory) is advice: it "
    "is printed but never makes the plan NEEDS_SELECTION, and a walker of a higher directory is not matched",
    "a hit in a package-level table or in a helper function maps to every Test function of its file (it may be read by only "
    "some of them); a test file with no Test function names no test, and a method, Example or Fuzz function is not a test here",
    "a `basename` match (a basename no other tracked file has) is the weakest form and may be a mention, not a read; a "
    "comment-only line is never a hit",
    "the regression regex is evaluated with Python's `re` against the first element of each `|` alternative split at `/`, as "
    "`go test -run` does; syntax Go's RE2 reads differently can be judged wrongly",
    "only the HEAD tree (and the --live-base tree, when given) is scanned: tests a merge train adds or edits are seen only "
    "with --live-base, and then they run locally only when that base is integrated",
    "a test file whose build constraints exclude it here is found by its text but is not in `go list`: its package is the "
    "one of its directory",
    "Python and shell suites are not scanned here (skill_suites derives them); GitHub CI's full suite is the authority",
]
_ATOM = r'"(?:\\.|[^"\\])*"|`[^`]*`'
_RUN = re.compile(r'(?:%s)(?:\s*,\s*(?:%s))*' % (_ATOM, _ATOM))
_ATOM_RE = re.compile(_ATOM)
_COMMENT = re.compile(r'\s*//')
_FUNC = re.compile(r'^func\s+(?P<recv>\([^)]*\)\s*)?(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(')
_TEST_NAME = re.compile(r'Test(?![a-z])\w*')


def scope(paths, packages):
    direct = {p["name"] for p in packages if any(
        f.endswith(".go") and str(Path(f).parent) == p["dir"] for f in paths)}
    # Test-only edits do not change the package imported by its consumers.
    # Propagating them can turn a CI consistency edit into 20+ package runs.
    propagated = {p["name"] for p in packages if any(
        f.endswith(".go") and not f.endswith("_test.go")
        and str(Path(f).parent) == p["dir"] for f in paths)}
    while True:
        expanded = propagated | {p["name"] for p in packages if set(p["imports"]) & propagated}
        if expanded == propagated:
            break
        propagated = expanded
    affected = direct | propagated
    if any(f in ("go.mod", "go.sum") for f in paths):
        affected = {p["name"] for p in packages}
    if any(f.startswith((".github/", "scripts/", ".codex/", ".claude/", ".agents/"))
           or f == "Makefile" for f in paths):
        affected.add("github.com/kjelly/pilot/cmd/pilot/cmd")
    return sorted(affected)


def testdata_packages(paths, packages):
    """The packages that own a changed file under `testdata`: `go list` ignores the directory, so `scope` never sees the file, but
    the package's tests read it. The owner is the nearest enclosing package directory (never the module root)."""
    owners = sorted(((p["dir"], p["name"]) for p in packages if p["dir"] != "."), key=lambda item: -len(item[0]))
    found = set()
    for path in paths:
        for directory, name in owners:
            if path.startswith(directory + "/"):
                if "testdata" in path[len(directory) + 1:].split("/")[:-1]:
                    found.add(name)
                break
    return sorted(found)


def parse_go_list(output, root):
    """The `GO_LIST_FORMAT` output -> [{"name", "dir" (relative to root), "imports", "tests" (the package's test files, root-relative)}]."""
    packages = []
    for line in output.splitlines():
        name, directory, imports, tests = line.split("|", 3)
        relative = str(Path(directory).relative_to(root))
        packages.append({"name": name, "dir": relative, "imports": imports.split(),
                         "tests": [relative + "/" + f if relative != "." else f for f in tests.split()]})
    return packages


def grep(git, tree, patterns, pathspec, *flags):
    """`git grep` of fixed strings in `tree` (through the caller's bounded git): no match is an empty answer (exit status 1),
    any other failure raises."""
    argv = ["grep", "--no-color", "-I", "-z", "-F", *flags]
    for pattern in patterns:
        argv += ["-e", pattern]
    try:
        return git(*argv, tree, "--", *pathspec)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1 and not exc.output:
            return b""
        raise


def parse_hits(out, tree):
    """`git grep -n -z` output -> (path, line number, text) triples."""
    prefix = tree.encode() + b":"
    for record in out.split(b"\n"):
        if not record:
            continue
        head, _, rest = record.partition(b"\0")
        number, _, text = rest.partition(b"\0")
        head = head[len(prefix):] if head.startswith(prefix) else head
        yield head.decode("utf-8", "replace"), int(number), text.decode("utf-8", "replace")


def batches(items, size):
    items = list(items)
    return [items[i:i + size] for i in range(0, len(items), size)]


def token(text):
    """A regex for `text` as a whole path: not glued to an identifier, a dot-name or a longer file name on either side."""
    return re.compile(r'(?<![\w.-])' + re.escape(text) + r'(?![\w-]|\.\w)')


def literal_runs(line):
    """The runs of Go string literals joined by commas on one line (a `filepath.Join` argument list): [[literal, ...], ...]."""
    runs = []
    for match in _RUN.finditer(line):
        runs.append([a[1:-1] if a[0] == "`" else re.sub(r'\\(.)', r'\1', a[1:-1]) for a in _ATOM_RE.findall(match.group(0))])
    return runs


def spells(joined, test_dir, path, suffix_ok):
    """Whether the joined literals name `path`: from the repository root, from the test's own directory (`..` steps and
    `testdata/...`), or (for a nested path) after a prefix this line does not spell. A path that climbs with `..` is judged
    from the test's directory only: the wrong number of steps names another file."""
    if not joined:
        return False
    norm = posixpath.normpath(joined)
    return (norm == path or posixpath.normpath(posixpath.join(test_dir, joined)) == path
            or (suffix_ok and not norm.startswith("..") and norm.endswith("/" + path)))


def classify(line, test_dir, path, basename_unique):
    """How a test line names the changed `path`: "path" (as one literal), "components" (several literals of one join),
    "basename" (a basename no other tracked file has) or None. A comment-only line is never a hit."""
    if _COMMENT.match(line):
        return None
    nested = "/" in path
    if nested and token(path).search(line):
        return "path"
    for literals in literal_runs(line):
        if spells("/".join(literals), test_dir, path, nested):
            return "path" if len(literals) == 1 else "components"
    if basename_unique and token(posixpath.basename(path)).search(line):
        return "basename"
    return None


def names_directory(line, test_dir, directory):
    """Whether a test line names `directory` (a possible walker's argument): as a literal, or as the components of a join that
    ends at the directory or under it (`playbooks/apply/*.yml`)."""
    if _COMMENT.match(line):
        return False
    if token(directory).search(line):
        return True
    for literals in literal_runs(line):
        joined = "/".join(literals)
        if joined:
            for candidate in (posixpath.normpath(joined), posixpath.normpath(posixpath.join(test_dir, joined))):
                if "/" + directory + "/" in "/" + candidate + "/":
                    return True
    return False


def blank_literals(source):
    """`source` with the inside of raw strings and block comments replaced by spaces (newlines kept): a test that embeds Go source
    in a raw string has column-0 `func Test...` and `}` lines that are not its own."""
    out, i, n = [], 0, len(source)
    while i < n:
        c = source[i]
        if c == "/" and source[i:i + 2] == "//":
            j = source.find("\n", i)
            j = n if j < 0 else j
            out.append(source[i:j])
            i = j
        elif c == "/" and source[i:i + 2] == "/*":
            j = source.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in source[i:j]))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and source[j] != c and source[j] != "\n":
                j += 2 if source[j] == "\\" else 1
            out.append(source[i:j + 1])
            i = j + 1
        elif c == "`":
            j = source.find("`", i + 1)
            j = n - 1 if j < 0 else j
            out.append("`" + "".join(ch if ch == "\n" else " " for ch in source[i + 1:j]) + "`")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def go_functions(source):
    """The top-level functions of Go source as (first line, last line, name, is a Test function), 1-based."""
    lines = blank_literals(source).split("\n")
    functions = []
    i = 0
    while i < len(lines):
        match = _FUNC.match(lines[i])
        if match is None:
            i += 1
            continue
        end = i
        if not (lines[i].rstrip().endswith("}") and "{" in lines[i]):
            end = next((j for j in range(i + 1, len(lines)) if lines[j].startswith("}")), len(lines) - 1)
        name = match.group("name")
        is_test = (match.group("recv") is None and _TEST_NAME.fullmatch(name) is not None and name != "TestMain"
                   and "testing.T" in lines[i])
        functions.append((i + 1, end + 1, name, is_test))
        i = end + 1
    return functions


def tests_for_line(functions, number):
    """(the Test functions a hit on this line belongs to, whether that is every Test function of the file): the enclosing Test
    function itself, but a hit in a table or a helper belongs to all of them."""
    everything = [name for _first, _last, name, is_test in functions if is_test]
    for first, last, name, is_test in functions:
        if first <= number <= last:
            return ([name], False) if is_test else (everything, True)
    return everything, True


def scan_tree(git, tree, paths, packages):
    """The Go tests of `tree` that read each changed path, by literal text: ({"readers": [...], "possible_walkers": [...],
    "unmatched": [changed paths no reader names]}, the set of tracked paths of `tree`). Never complete (LIMITS)."""
    tracked = set(git("ls-tree", "-r", "-z", "--name-only", tree).decode("utf-8", "replace").split("\0")) - {""}
    taken = collections.Counter(posixpath.basename(f) for f in tracked)
    owner = {f: p["name"] for p in packages for f in p["tests"]}
    by_dir = {p["dir"]: p["name"] for p in packages}
    by_base = collections.defaultdict(list)
    for path in paths:
        by_base[posixpath.basename(path)].append(path)
    unique = {p: taken[posixpath.basename(p)] - (1 if p in tracked else 0) == 0 for p in paths}
    hits = {}                      # (path, test file) -> {"match": strongest, "lines": {number}}
    for chunk in batches(sorted(by_base), GREP_BATCH):
        for file, number, line in parse_hits(grep(git, tree, chunk, ["*_test.go"], "-n"), tree):
            test_dir = posixpath.dirname(file) or "."
            for base in chunk:
                if base not in line:
                    continue
                for path in by_base[base]:
                    how = classify(line, test_dir, path, unique[path])
                    if how is not None:
                        entry = hits.setdefault((path, file), {"match": how, "lines": set()})
                        entry["lines"].add(number)
                        if STRENGTH[how] < STRENGTH[entry["match"]]:
                            entry["match"] = how
    walks = {}                     # (path, test file) -> {number}: a possible walker
    directories = collections.defaultdict(list)
    for path in paths:
        if "/" in path:
            directories[posixpath.dirname(path)].append(path)
    lasts = sorted({posixpath.basename(d) for d in directories})
    walker_files = []
    if lasts:
        listed = grep(git, tree, WALKER_CALLS, ["*_test.go"], "-l")
        walker_files = sorted(r.decode("utf-8", "replace")[len(tree) + 1:] for r in listed.split(b"\0") if r)
    if walker_files:
        for files in batches(walker_files, 150):
            for chunk in batches(lasts, GREP_BATCH):
                for file, number, line in parse_hits(grep(git, tree, chunk, [":(literal)" + f for f in files], "-n"), tree):
                    test_dir = posixpath.dirname(file) or "."
                    for directory, members in directories.items():
                        if posixpath.basename(directory) in line and names_directory(line, test_dir, directory):
                            for path in members:
                                if (path, file) not in hits:
                                    walks.setdefault((path, file), set()).add(number)
    sources = {}

    def functions(file):
        if file not in sources:
            sources[file] = go_functions(git("show", tree + ":" + file).decode("utf-8", "replace"))
        return sources[file]

    def record(path, file, numbers, how):
        tests, every = [], False
        for number in sorted(numbers):
            names, wide = tests_for_line(functions(file), number)
            every = every or wide
            tests += [n for n in names if n not in tests]
        package = owner.get(file) or by_dir.get(posixpath.dirname(file) or ".")
        return {"path": path, "file": file, "package": package, "match": how, "tests": tests,
                "maps_to_every_test_of_the_file": every, "lines": sorted(numbers), "in_go_list": file in owner}

    readers = [record(p, f, e["lines"], e["match"]) for (p, f), e in sorted(hits.items())]
    walking = collections.defaultdict(lambda: {"paths": set(), "lines": set()})
    for (path, file), numbers in walks.items():
        walking[file]["paths"].add(path)
        walking[file]["lines"] |= numbers
    walkers = []
    for file, walk in sorted(walking.items()):
        walker = record(None, file, walk["lines"], "possible_walker")
        walker.pop("path")
        walkers.append({**walker, "paths": sorted(walk["paths"])})
    named = {r["path"] for r in readers}
    return {"readers": readers, "possible_walkers": walkers, "unmatched": [p for p in paths if p not in named]}, tracked


def scan_readers(git, head, paths, packages, live_base=None):
    """The reader scan of a plan: the tests of HEAD that read the changed paths, and with `live_base` the ones the live base
    has and HEAD has not (a test main added, or edited to read a changed file, after the branch forked)."""
    found, tracked = scan_tree(git, head, paths, packages)
    scan = {"complete": False, "limits": LIMITS, "unmatched": found["unmatched"], "readers": found["readers"],
            "possible_walkers": found["possible_walkers"]}
    if live_base is not None:
        theirs, _ = scan_tree(git, live_base, paths, packages)
        have = {(r["path"], r["file"], t) for r in found["readers"] for t in r["tests"]}
        have_files = {(r["path"], r["file"]) for r in found["readers"]}
        scan["live_base_sha"] = live_base
        scan["base_readers_not_in_head"] = [
            {**r, "tests": [t for t in r["tests"] if (r["path"], r["file"], t) not in have],
             "file_in_head": r["file"] in tracked}
            for r in theirs["readers"]
            if [t for t in r["tests"] if (r["path"], r["file"], t) not in have]
            or (not r["tests"] and (r["path"], r["file"]) not in have_files)]
    return scan


def split_run_pattern(regex):
    """The first element of each top-level `|` alternative of a `go test -run` pattern, split at `/` the way
    `testing.splitRegexp` does (brackets, parentheses and escapes protect a separator)."""
    firsts, brackets, parens, i, start = [], 0, 0, 0, 0
    pieces = []
    while i < len(regex):
        c = regex[i]
        if c == "[":
            brackets += 1
        elif c == "]":
            brackets = max(brackets - 1, 0)
        elif c == "(" and brackets == 0:
            parens += 1
        elif c == ")" and brackets == 0:
            parens -= 1
        elif c == "\\":
            i += 1
        elif c in "/|" and brackets == 0 and parens == 0:
            pieces.append((regex[start:i], c))
            start = i + 1
        i += 1
    pieces.append((regex[start:], ""))
    first_of_alternative = True
    for text, separator in pieces:
        if first_of_alternative:
            firsts.append(text)
        first_of_alternative = separator == "|"
    return firsts


def regex_runs(regex, name):
    """Whether `go test -run REGEX` runs the top-level test `name` (judged with Python's `re`; ValueError if it cannot parse)."""
    try:
        return any(re.search(first, name) is not None for first in split_run_pattern(regex))
    except re.error as exc:
        raise ValueError(f"--regression {regex!r} is not a regular expression Python's re reads ({exc}): the reader tests "
                         "cannot be checked against it; write it in the common subset") from exc


def uncovered_readers(package, regex, readers):
    """The reader tests of `package` that `go test -run REGEX` does not run."""
    missed = []
    for reader in readers:
        if reader["package"] != package or reader["match"] not in DEFINITE:
            continue
        tests = [t for t in reader["tests"] if not regex_runs(regex, t)]
        if tests:
            missed.append({"package": package, "path": reader["path"], "file": reader["file"], "match": reader["match"],
                           "tests": tests, "regression": regex})
    return missed


def skill_command(skills, paths):
    """The `make skill-test` command of a plan, or None for an empty diff (the only empty selection of `skill_suites.select`).
    `skills` is the result of `skill_suites.select` for the change, or None when it was not derived: the legacy rule of before
    the selection (the whole suite for a path under `.agents/`, `.codex/` or `.claude/`), which `main` never takes: it always
    derives, and a failure to derive selects every suite."""
    if skills is None:
        return ["make", "skill-test"] if any(f.startswith((".agents/", ".codex/", ".claude/")) for f in paths) else None
    if skills["selection"] == "all":
        return ["make", "skill-test"]
    if skills["selection"]:
        return ["make", "skill-test", "SKILL_SUITES=" + " ".join(skills["selection"])]
    return None


def plan(paths, packages, regressions, skills=None, scan=None):
    """The local test plan. `scan` is `scan_readers`' answer: with it, the packages that own a changed `testdata` file and the
    packages of the tests that read a changed path join the plan, and a `--regression` regex that does not run a reader test
    of its package makes the plan NEEDS_SELECTION, with the missed tests named. Without it the plan is the two-dot selection."""
    affected = scope(paths, packages)
    added = []
    if scan is not None:
        owners = set(testdata_packages(paths, packages)) | {r["package"] for r in scan["readers"] if r["package"]}
        added = sorted(owners - set(affected))
        affected = sorted(set(affected) | owners)
    commands = []
    missing = []
    uncovered = []
    for package in affected:
        regex = regressions.get(package)
        if package in LARGE and not regex:
            missing.append(package)
            continue
        if regex and scan is not None:
            uncovered += uncovered_readers(package, regex, scan["readers"])
        cmd = ["go", "test", "-count=1", "-timeout", "10m"]
        if regex:
            cmd += ["-run", regex]
        commands.append(cmd + [package])
    skill = skill_command(skills, paths)
    if skill is not None:
        commands.append(skill)
    result = {"status": "NEEDS_SELECTION" if missing or uncovered else "PLANNED", "packages": affected,
              "missing_regression_selectors": missing, "commands": commands,
              "full_suite": "GitHub CI", "requires_review": True}
    if scan is not None:
        result["reader_packages"] = added
        result["uncovered_readers"] = uncovered
        result["reader_tests"] = {package: [{"path": r["path"], "file": r["file"], "match": r["match"], "tests": r["tests"]}
                                            for r in scan["readers"] if r["package"] == package]
                                  for package in affected if any(r["package"] == package for r in scan["readers"])}
        result["reader_scan"] = scan
    if skills is not None:
        result["skill_suites"] = skills
    return result


def select_skill_suites(root, changes):
    """The skill suites the change can reach (skill_suites.select); a failure to derive them selects every suite."""
    try:
        return skill_suites.select(changes, skill_suites.derive(str(root)))
    except Exception as exc:  # the derivation is advice for a local run: whatever goes wrong, run everything
        return {"selection": "all", "reasons": {}, "universe": [], "reason": f"the selection failed: {exc}"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--regression", action="append", default=[], metavar="PACKAGE=REGEX")
    parser.add_argument("--live-base", metavar="REF", default=None,
                        help="also scan the tests of this ref (main, or the train's base): the readers it has and HEAD has not "
                             "are listed as base_readers_not_in_head")
    args = parser.parse_args()
    try:
        def git(*argv):
            return subprocess.check_output(["git", "-C", str(args.repo), *argv])
        base = git("rev-parse", "--verify", args.base + "^{commit}").decode().strip()
        head = git("rev-parse", "--verify", args.head + "^{commit}").decode().strip()
        live = None
        if args.live_base is not None:
            live = git("rev-parse", "--verify", args.live_base + "^{commit}").decode().strip()
        if git("rev-parse", "HEAD").decode().strip() != head:
            raise ValueError("go list must describe the selected checkout HEAD")
        if git("status", "--porcelain", "--untracked-files=normal").strip():
            raise ValueError("commit the candidate before planning authoritative local receipts")
        changes = skill_suites.parse_name_status(git("diff", "--name-status", "--no-renames", "-z", base, head))
        paths = [path for _status, path in changes]
        output = subprocess.check_output(["go", "list", "-f", GO_LIST_FORMAT, "./..."], cwd=args.repo).decode()
        root = Path(git("rev-parse", "--show-toplevel").decode().strip())
        packages = parse_go_list(output, root)
        selectors = dict(item.split("=", 1) for item in args.regression)
        skills = select_skill_suites(root, changes)
        scan = scan_readers(git, head, paths, packages, live)
        result = {**plan(paths, packages, selectors, skills, scan), "base_sha": base, "head_sha": head}
        result["skill_suites"] = {**skills, "base_sha": base, "head_sha": head}
        print(json.dumps(result, indent=2))
        return 2 if result["status"] == "NEEDS_SELECTION" else 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "STOP", "error": str(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())

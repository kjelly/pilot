"""Fixtures for the symlink-import tests (kjelly/pilot#373); a helper, not a test module.

A repository is built in a BARE directory at the object level (`hash-object`, `update-index --index-info`,
`commit-tree`, `merge-tree`), so that a symlink can hold ANY bytes (a newline, a backslash, bytes that are not
UTF-8, a target longer than PATH_MAX) that a filesystem would refuse or change, a path can be deleted or change type
without a worktree, and every verifier reads it through the same `git` commands it runs on a real checkout.

`MATRIX` is the one table of cases that every verifier path is run against: the local gate and its integrated-base
variant, both review reuses, `check_required`, the reviewed reuse of an incomplete closure (here), and the remote
gate and the train's prediction (pr-review-merge's `test_symlink_import.py`). The verdicts must agree.
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path

MANIFEST_PATH = ".github/pr-evidence.json"
ART = "qa/runs/2026/run.md"
REMOTE = "refs/remotes/origin/main"
RID = "e2e-run"
HERE = Path(__file__).resolve().parent

BASE_MANIFEST = {
    "schema_version": 1,
    "evidence_only_paths": ["qa/evidence/**"],
    "non_execution_paths": [".agents/**", "*.md", "docs/**/*.md", "**/*_test.go", ".github/**"],
    "non_execution_exclude": ["docs/verification/**"],
    "required_evidence": [{"id": RID, "source": "CONTRIBUTING.md#verification", "kind": "target-run",
                           "artifact_glob": "qa/runs/**/*.md", "required_paths": ["playbooks/**", "contracts/**"],
                           "rerun_paths": ["internal/**", "**/*.go", "go.mod", "images/**"]}]}
# The manifest once `.claude/skills/**` is declared (the repository's own, after #373).
LINKED = {**BASE_MANIFEST, "non_execution_paths": [*BASE_MANIFEST["non_execution_paths"], ".claude/skills/**"]}


def with_exclude(manifest, *globs):
    return {**manifest, "non_execution_exclude": [*manifest["non_execution_exclude"], *globs]}


class Link:
    """A symlink whose target is these bytes."""

    def __init__(self, target):
        self.target = target.encode() if isinstance(target, str) else bytes(target)


class Submodule:
    """A gitlink (mode 160000)."""

    def __init__(self, oid="1" * 40):
        self.oid = oid


class File:
    def __init__(self, data, mode="100644"):
        self.data, self.mode = data.encode() if isinstance(data, str) else bytes(data), mode


def skill_links():
    """The real `.claude/skills/*` entries of kjelly/pilot (tests/fixtures/skill_links.json)."""
    return json.loads((HERE / "fixtures" / "skill_links.json").read_text())["links"]


class LinkRepo:
    """A bare repository on branch `main`, built commit by commit from {path: value} changes."""

    def __init__(self, case):
        tmp = tempfile.TemporaryDirectory(prefix="link-fixture-")
        case.addCleanup(tmp.cleanup)
        base = Path(os.path.realpath(tmp.name))
        self.path, self.index = base / "repo.git", base / "index"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(HOME=str(base), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LC_ALL="C",
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.path)], check=True,
                       capture_output=True, env=self.env)
        self.count = 0

    def git(self, *args, input=None, index=False):
        env = dict(self.env, GIT_INDEX_FILE=str(self.index)) if index else self.env
        done = subprocess.run(["git", "-C", str(self.path), *args], input=input, capture_output=True, env=env)
        if done.returncode:
            raise AssertionError(f"git {' '.join(args)} failed: {done.stderr.decode(errors='replace')}")
        return done.stdout

    def text(self, *args, **kw):
        return self.git(*args, **kw).decode().strip()

    def _row(self, path, value):
        if value is None:
            return f"0 {'0' * 40}\t{path}\n"
        if isinstance(value, Submodule):
            return f"160000 {value.oid}\t{path}\n"
        if isinstance(value, Link):
            mode, data = "120000", value.target
        elif isinstance(value, File):
            mode, data = value.mode, value.data
        else:
            mode, data = "100644", value.encode()
        return f"{mode} {self.text('hash-object', '-w', '--stdin', input=data)}\t{path}\n"

    def commit(self, parent, changes, message="commit"):
        """A commit on `parent` (None: a root) with `changes` applied: text, File, Link, Submodule, or None (delete)."""
        self.count += 1
        self.index.unlink(missing_ok=True)
        if parent:
            self.git("read-tree", parent, index=True)
        rows = "".join(self._row(path, value) for path, value in changes.items())
        if rows:
            self.git("update-index", "--index-info", input=rows.encode(), index=True)
        tree = self.text("write-tree", index=True)
        args = ["commit-tree", tree, *(["-p", parent] if parent else []), "-m", f"{message} #{self.count}"]
        return self.text(*args)

    def merge(self, ours, theirs, message="integrate main"):
        tree = self.text("merge-tree", "--write-tree", ours, theirs).splitlines()[0]
        return self.text("commit-tree", tree, "-p", ours, "-p", theirs, "-m", message)

    def ref(self, name, sha):
        self.git("update-ref", name, sha)

    def tree(self, revision):
        """{path: (mode, oid)} of the commit's tree, as `Context.tree_entries` reads it."""
        out = {}
        for row in self.git("ls-tree", "-r", "-z", "--full-tree", revision).decode().split("\0"):
            if row:
                meta, path = row.split("\t", 1)
                mode, _, oid = meta.split()
                out[path] = (mode, oid)
        return out


DEFAULT_FORK = {
    "src/dependency.go": "package dependency\n",
    "playbooks/apply/x.yml": "- hosts: all\n",
    ".agents/skills/a/SKILL.md": "a\n",
    ".agents/skills/a/scripts/a.py": "print()\n",
    ".claude/skills/a": Link("../../.agents/skills/a"),
    "docs/runbooks/r.md": "steps\n",
}
DEFAULT_CANDIDATE = {"src/app.go": "package app\n", "playbooks/apply/x.yml": "- hosts: all\n  tasks: []\n"}
DEFAULT_MAIN = {"docs/runbooks/main.md": "main moved\n"}
UNRESOLVED = [{"from": "environment", "ref": "ambient Ansible plugin discovery",
               "reason": "external plugin, collection and Python discovery paths are not fingerprinted"}]


class Scenario:
    """The reuse rule's topology in a LinkRepo: root(manifest) -> F (fork) -> C (the PR's tested candidate), main:
    F -> B (the base advance), HEAD = C with B merged in (the train's integration) and the evidence record on top.
    Refs: `refs/remotes/origin/main` and `refs/heads/main` = B, `refs/heads/fix` = HEAD."""

    def __init__(self, case, manifest, *, fork=None, candidate=None, main=None, post=None):
        self.repo = repo = LinkRepo(case)
        self.path, self.manifest = repo.path, manifest
        self.root = repo.commit(None, {MANIFEST_PATH: json.dumps(manifest), "README.md": "readme\n"}, "manifest")
        self.fork = repo.commit(self.root, {**DEFAULT_FORK, **(fork or {})}, "fork")
        self.candidate = repo.commit(self.fork, {**DEFAULT_CANDIDATE, **(candidate or {})}, "candidate")
        self.base = repo.commit(self.fork, DEFAULT_MAIN if main is None else main, "advance main")
        self.head = repo.merge(self.candidate, self.base)
        if post:
            self.head = repo.commit(self.head, post, "after the run")
        repo.ref(REMOTE, self.base)
        repo.ref("refs/heads/main", self.base)
        self.machine = False
        self.publish()

    def publish(self):
        self.repo.ref("refs/heads/fix", self.head)

    def commit_record(self, text):
        self.head = self.repo.commit(self.head, {ART: text}, "evidence record")
        self.publish()
        return self.head

    def hand_record(self):
        self.machine = False
        return self.commit_record(f"Tested {self.candidate}\n")

    def machine_record(self, *, files=("src/app.go", "src/dependency.go"), patterns=("src/dependency*.go",),
                       unresolved=None, external=()):
        """A pilot-evidence-record for the candidate with an INCOMPLETE closure (unresolved inputs), as a default
        record of this repository is."""
        tree = self.repo.tree(self.candidate)
        record = {"schema": "pilot-evidence-record/v1", "outcome": "success",
                  "candidate": {"commit": self.candidate, "tree": self.repo.text("rev-parse", self.candidate + "^{tree}"),
                                "source": "git"},
                  "closure": {"resolution_version": 10, "frozen": True,
                              "files": [{"path": p, "mode": tree[p][0], "blob": tree[p][1]} for p in files],
                              "patterns": list(patterns),
                              "unresolved": UNRESOLVED if unresolved is None else unresolved,
                              "external": list(external)}}
        self.machine = True
        return self.commit_record("<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(record) + "\n```\n")

    def base_import(self):
        """The files the train's integration brings in (what `train_alignment` reports as `base_import`)."""
        out = self.repo.git("diff", "--name-only", "--no-renames", "-z", self.fork, self.base).decode()
        return sorted(p for p in out.split("\0") if p)

    def entry(self):
        return {"id": RID, "status": "pass", "head_sha": self.candidate, "artifact": ART,
                "summary": "VM target chain and failure paths passed on the candidate."}

    def target_validation(self):
        return {"decision": "required", "tested_revision": self.candidate, "artifact": ART,
                "reason": "Native target chain passed on the candidate; the record is committed."}

    def reuse(self):
        """A reviewer's `target_reuse` (the reviewed reuse of an incomplete closure); the machine record supplies the scope."""
        return {"head_sha": self.head, "base_sha": self.base, "reviewer_confirmed": True,
                "dependency_review": "Reviewed every execution input and its dependencies; the imported skill files "
                                     "are outside the target invocation and cannot affect its outcome.",
                "non_execution_changes": [], "unrelated_runtime_changes": []}


class ChainedScenario(Scenario):
    """The same import, reached through a CHAINED reuse (kjelly/pilot#348 B, `Context._chained_reuse`): root -> F -> C,
    B1 = F + DEFAULT_MAIN, H1 = C with B1 merged in plus the machine record (the HEAD the reviewer attested), then main
    moves on to B2 = B1 + the case's `main`, and HEAD = H1 with B2 merged in (the merge train's integration). The
    reviewed `target_reuse` names H1 and B1, so it holds at H1 and every change since is a pure base import of the
    case's files. Refs: `refs/remotes/origin/main` and `refs/heads/main` = B2, `refs/heads/fix` = HEAD."""

    def __init__(self, case, manifest, *, fork=None, candidate=None, main=None):
        self.repo = repo = LinkRepo(case)
        self.path, self.manifest = repo.path, manifest
        self.root = repo.commit(None, {MANIFEST_PATH: json.dumps(manifest), "README.md": "readme\n"}, "manifest")
        self.fork = repo.commit(self.root, {**DEFAULT_FORK, **(fork or {})}, "fork")
        self.candidate = repo.commit(self.fork, {**DEFAULT_CANDIDATE, **(candidate or {})}, "candidate")
        self.first_base = repo.commit(self.fork, DEFAULT_MAIN, "first advance of main")
        self.head = repo.merge(self.candidate, self.first_base)
        self.base, self.main_changes, self.reviewed_head, self.machine = self.first_base, main, None, False
        self.advance_refs()

    def advance_refs(self):
        self.repo.ref(REMOTE, self.base)
        self.repo.ref("refs/heads/main", self.base)
        self.publish()

    def machine_record(self, **kw):
        """The record at H1 (what the reviewer attested), then main advances and the train integrates it."""
        super().machine_record(**kw)
        self.reviewed_head = self.head
        self.base = self.repo.commit(self.first_base, self.main_changes or {}, "second advance of main")
        self.head = self.repo.merge(self.reviewed_head, self.base)
        self.advance_refs()
        return self.head

    def reuse(self):
        return {**super().reuse(), "head_sha": self.reviewed_head, "base_sha": self.first_base}

    def chained_prefix(self):
        return f"chained reuse: since {self.reviewed_head[:12]}: "


def chain_verdicts(re_, sc):
    """{verifier: (accepted, reason text)} on a ChainedScenario: the attestation-free path and the chained reviewed
    reuse, both with `integrated_base` (the merge train's and the remote gate's mode: the chain re-checks the reuse's
    base at H1 as the newest base commit H1 contains, which only an integrated-base context computes)."""
    out = {}
    for kind, reuse in (("free", None), ("chained", sc.reuse())):
        c = re_.Context.load(sc.path, sc.head, REMOTE, integrated_base=True)
        ok = c.accepts_target(sc.candidate, "actual-run", reuse, ART, RID)
        out[f"{kind}/integrated"] = (ok, "" if ok else c.target_stale_reason(sc.candidate))
    return out


def assert_chain_agrees(test, sc, case, verdicts):
    """The invariant of the chain: a pure import of declared non-execution files is judged by the SAME rule whether
    it is the first integration (attestation-free) or comes after a reviewed reuse's own HEAD (chained): a good symlink
    keeps the record in both, and each refusal says the attestation-free reason, behind the chain's own prefix."""
    test.assertTrue(any("free" in k for k in verdicts) and any("chained" in k for k in verdicts), verdicts)
    for verifier, (ok, text) in verdicts.items():
        if case.accept:
            test.assertTrue(ok, f"{verifier} refused a good import: {text}")
            continue
        test.assertFalse(ok, f"{verifier} accepted: expected {case.reason!r}")
        test.assertIn(case.reason, text, verifier)
        if "chained" in verifier:
            prefix = sc.chained_prefix()
            test.assertIn(prefix, text, verifier)
            test.assertGreater(text.index(case.reason), text.index(prefix), verifier)
    test.assertEqual(1, len({ok for ok, _ in verdicts.values()}), verdicts)


def chainable(matrix):
    """The matrix cases a chain can express: a pure import on main (no edit on the PR side), judged on a machine record."""
    return [c for c in matrix if c.post is None and "machine" in c.records]


def local_verdicts(re_, sc):
    """{verifier: (accepted, reason text)} of every LOCAL verifier path on the scenario (`re_` is repo_evidence)."""
    out = {}

    def ctx(integrated=False):
        return re_.Context.load(sc.path, sc.head, REMOTE, integrated_base=integrated)

    for name, integrated in (("local", False), ("integrated", True)):
        c = ctx(integrated)
        ok = c.accepts_target(sc.candidate, "actual-run", None, ART, RID)
        out["target/" + name] = (ok, "" if ok else c.target_stale_reason(sc.candidate))
        c = ctx(integrated)
        ok = c.accepts_review(sc.candidate, "independent_review")
        out["review/" + name] = (ok, "" if ok else c.review_stale_reason(sc.candidate))
    errors = ctx().check_required([sc.entry()])
    out["check_required"] = (not errors, "; ".join(errors))
    if sc.machine:
        c = ctx(True)
        ok = c.accepts_target(sc.candidate, "actual-run", sc.reuse(), ART, RID)
        out["target/reviewed"] = (ok, "" if ok else c.target_stale_reason(sc.candidate))
    return out


class Case:
    """One row of the matrix. `reason` is what EVERY refusing verifier must say; `reviewed` overrides it for the
    reviewed reuse of an incomplete closure, whose other guards word two refusals differently. `recordless_accepts`:
    the refusal rests on the recorded closure, so the verifiers that have no record (the review reuses) accept."""

    def __init__(self, name, *, main=None, fork=None, candidate=None, post=None, manifest=LINKED, accept=False,
                 reason="", reviewed=None, patterns=("src/dependency*.go",), unresolved=None,
                 records=("machine",), recordless_accepts=False):
        self.name, self.main, self.fork, self.candidate, self.post = name, main, fork, candidate, post
        self.manifest, self.accept, self.reason = manifest, accept, reason
        self.reviewed = reason if reviewed is None else reviewed
        self.patterns, self.unresolved, self.records = patterns, unresolved, records
        # A review reuse carries no target record, so a closure that reads through the link says nothing to it.
        self.recordless_accepts = recordless_accepts

    def build(self, case):
        return Scenario(case, self.manifest, fork=self.fork, candidate=self.candidate, main=self.main, post=self.post)

    def build_chain(self, case):
        return ChainedScenario(case, self.manifest, fork=self.fork, candidate=self.candidate, main=self.main)

    def record(self, sc, kind):
        return sc.hand_record() if kind == "hand" else sc.machine_record(patterns=self.patterns,
                                                                         unresolved=self.unresolved)

    def accepted_by(self, verifier):
        return self.accept or (self.recordless_accepts and verifier.startswith("review/"))

    def expected(self, verifier):
        return self.reviewed if verifier == "target/reviewed" else self.reason


SKILL_X = {".agents/skills/x/SKILL.md": "x\n", ".agents/skills/x/scripts/x.py": "print()\n"}
SKILL_H = {".agents/skills/h/SKILL.md": "h\n", ".agents/skills/h/hooks/h.md": "hook\n"}
SKILL_LINK = "../../.agents/skills/x"
LONG = "../../.agents/skills/" + "../skills/" * 500 + "a"  # 5000+ bytes, and it resolves to .agents/skills/a
OUTSIDE = "symlink target resolves outside non_execution_paths: "
PLAIN = "symlink target is not a plain relative path: "
PR_EDIT = "change is neither evidence-only nor a pure base import: "
UNDECLARED = "base import is not a declared non-execution path: "
INCOMPLETE = "closure has unresolved or external inputs; "


def _link(name, target):
    return {".claude/skills/" + name: Link(target)}


MATRIX = [
    # -- accepted: a pure base import of a symlink into declared paths, whose target resolves inside them
    Case("A1 the issue: a new skill and its .claude/skills link", accept=True, records=("machine", "hand"),
         main={**SKILL_X, **_link("x", SKILL_LINK)}),
    Case("A2 a link whose target already exists", accept=True, main=_link("a2", "../../.agents/skills/a")),
    Case("A3 the deletion of a good link", accept=True, main={".claude/skills/a": None}),
    Case("A4 a link to one declared file", accept=True, main=_link("a.md", "../../.agents/skills/a/SKILL.md")),
    Case("A5 a link inside .agents to a sibling", accept=True, main={".agents/skills/a/l.md": Link("SKILL.md")}),
    Case("A6 a target declared by another glob (policy is the manifest's)", accept=True,
         main=_link("r.md", "../../docs/runbooks/r.md")),
    Case("A7 a good link retargeted on main (a link on both sides)", accept=True,
         main=_link("a", "../../.agents/skills/a/scripts")),
    Case("A8 `..` as the last segment names a directory", accept=True, main=_link("up", "../../.agents/skills/a/..")),
    # -- refused: where the link points, whatever its own path says
    Case("R1 a link to a directory of playbooks", records=("machine", "hand"), main=_link("evil", "../../playbooks/apply"),
         reason=OUTSIDE + ".claude/skills/evil -> playbooks/apply/x.yml"),
    Case("R2 a link to one playbook", main=_link("evil", "../../playbooks/apply/x.yml"),
         reason=OUTSIDE + ".claude/skills/evil -> playbooks/apply/x.yml"),
    Case("R2b a link to code that is not declared", main=_link("evil", "../../src/dependency.go"),
         reason=OUTSIDE + ".claude/skills/evil -> src/dependency.go"),
    Case("R3 an absolute target", main=_link("evil", "/etc/passwd"),
         reason="symlink target is absolute: .claude/skills/evil"),
    Case("R4 a target that leaves the repository (the only guard: it would name .agents/skills/a)",
         main=_link("evil", "../../../.agents/skills/a"), reason="symlink target leaves the repository: .claude/skills/evil"),
    Case("R4b a target that leaves the repository for nothing", main=_link("evil", "../../../outside"),
         reason="symlink target leaves the repository: .claude/skills/evil"),
    Case("R5 a lexical climb out of .agents into playbooks", main=_link("evil", "../../.agents/../playbooks/apply"),
         reason=OUTSIDE + ".claude/skills/evil -> playbooks/apply/x.yml"),
    Case("R6 a chain: the target is itself a link", main=_link("b", "a"),
         reason="symlink target is itself a symlink: .claude/skills/b -> .claude/skills/a"),
    Case("R7 a chain: the walk passes through a link", main=_link("b", "a/SKILL.md"),
         reason="symlink target passes through a symlink: .claude/skills/b -> .claude/skills/a"),
    Case("R8 a dangling target", main=_link("b", "../../.agents/skills/nope"),
         reason="symlink target does not exist in the tree: .claude/skills/b -> .agents/skills/nope"),
    Case("R8b a regular file on the way, cancelled by `..` (lexically it resolves; a filesystem says ENOTDIR)",
         main=_link("b", "../../.agents/skills/a/SKILL.md/../scripts/a.py"),
         reason="symlink target does not exist in the tree: .claude/skills/b -> .agents/skills/a/SKILL.md"),
    Case("R8c a missing directory on the way, cancelled by `..` (lexically it resolves; a filesystem says ENOENT)",
         main=_link("b", "../../.agents/nope/../skills/a"),
         reason="symlink target does not exist in the tree: .claude/skills/b -> .agents/nope"),
    Case("R9 an empty segment", main=_link("b", "../..//.agents/skills/a"), reason=PLAIN + ".claude/skills/b"),
    Case("R9b a `.` segment", main=_link("b", "../../.agents/./skills/a"), reason=PLAIN + ".claude/skills/b"),
    Case("R9c a trailing slash", main=_link("b", "../../.agents/skills/a/"), reason=PLAIN + ".claude/skills/b"),
    Case("R10 a backslash", main=_link("b", "..\\..\\.agents"), reason=PLAIN + ".claude/skills/b"),
    Case("R11 a newline", main=_link("b", "../../.agents/skills/a\n"), reason=PLAIN + ".claude/skills/b"),
    Case("R11b a NUL byte", main=_link("b", b"../../.agents/skills/a\0"), reason=PLAIN + ".claude/skills/b"),
    Case("R11c bytes that are not UTF-8", main=_link("b", b"../../.agents/skills/\xff"), reason=PLAIN + ".claude/skills/b"),
    Case("R11d a target longer than PATH_MAX that resolves into .agents", main=_link("b", LONG),
         reason=PLAIN + ".claude/skills/b"),
    Case("R12 a case difference is a dangling target", main=_link("b", "../../.Agents/skills/a"),
         reason="symlink target does not exist in the tree: .claude/skills/b -> .Agents"),
    Case("R13 a link at a path the manifest does not declare", main={".claude/agents/new.md": Link("../../.agents/skills/a/SKILL.md")},
         reason=UNDECLARED + ".claude/agents/new.md",
         reviewed=INCOMPLETE + "base import outside the closure must be a regular file: .claude/agents/new.md"),
    Case("R13b the issue before the glob exists (the manifest is the base's)", manifest=BASE_MANIFEST,
         main={**SKILL_X, **_link("x", SKILL_LINK)}, reason=UNDECLARED + ".claude/skills/x",
         reviewed=INCOMPLETE + "base import outside the closure must be a regular file: .claude/skills/x"),
    Case("R14 a target directory with a file the manifest excludes", manifest=with_exclude(LINKED, ".agents/skills/h/hooks/**"),
         fork=SKILL_H, main=_link("h", "../../.agents/skills/h"),
         reason=OUTSIDE + ".claude/skills/h -> .agents/skills/h/hooks/h.md"),
    Case("R14b a target directory the manifest excludes altogether", manifest=with_exclude(LINKED, ".agents/skills/a/**"),
         main=_link("h", "../../.agents/skills/a"), reason=OUTSIDE + ".claude/skills/h -> .agents/skills/a/"),
    Case("R14c a path through the link the manifest excludes (the real files are declared)",
         manifest=with_exclude(LINKED, ".claude/skills/*/hooks/**"), fork=SKILL_H,
         main=_link("h", "../../.agents/skills/h"),
         reason="symlink reaches a path outside non_execution_paths: .claude/skills/h/hooks/h.md"),
    Case("R15 an edit of the link on the PR side", main={"docs/runbooks/main.md": "m\n"},
         post=_link("a", "../../.agents/skills/a/scripts"), reason=PR_EDIT + ".claude/skills/a",
         reviewed="change is neither a pure base import nor an audited non-execution change: .claude/skills/a"),
    Case("R16 a regular file replaced by a link", main={".agents/skills/a/scripts/a.py": Link("../SKILL.md")},
         reason="non-execution import changes a regular file into a symlink or back: .agents/skills/a/scripts/a.py"),
    Case("R16b a link replaced by a regular file", fork={".agents/skills/a/l.md": Link("SKILL.md")},
         main={".agents/skills/a/l.md": "now a file\n"},
         reason="non-execution import changes a regular file into a symlink or back: .agents/skills/a/l.md"),
    Case("R17 a target directory that holds a link", main={".agents/skills/y/z": Link("../a"), **_link("y", "../../.agents/skills/y")},
         reason="symlink target directory holds a symlink or submodule: .claude/skills/y -> .agents/skills/y/z"),
    Case("R18 the repository root", main=_link("b", "../.."), reason="symlink target is the repository root: .claude/skills/b"),
    Case("R18b the link's own directory, which holds links", main=_link("b", ".."),
         reason="symlink target directory holds a symlink or submodule: .claude/skills/b -> .claude/skills/a"),
    Case("R19 a closure pattern that reads a path through the link", main={**SKILL_X, **_link("x", SKILL_LINK)},
         patterns=("src/dependency*.go", ".claude/skills/*/SKILL.md"), recordless_accepts=True,
         reason="reachable from the recorded closure (closure search pattern .claude/skills/*/SKILL.md): .claude/skills/x/SKILL.md"),
    Case("R19b an unresolved reference that reads a path through the link (the target already exists)",
         fork=SKILL_X, main=_link("x", SKILL_LINK), recordless_accepts=True,
         unresolved=[*UNRESOLVED, {"from": "src/app.go", "ref": "skills/{{ name }}/SKILL.md", "reason": "dynamic path"}],
         reason="(unresolved reference skills/{{ name }}/SKILL.md): .claude/skills/x/SKILL.md"),
    Case("R20 a submodule", main={".claude/skills/sub": Submodule()},
         reason="non-execution import must be a regular file: .claude/skills/sub"),
    Case("R20b a walk through a submodule", fork={".agents/sub": Submodule()}, main=_link("b", "../../.agents/sub/x"),
         reason="symlink target is a submodule: .claude/skills/b -> .agents/sub"),
    Case("R21 a target name that is not a plain path", fork={".agents/skills/a/we*ird.md": "w\n"},
         main=_link("b", "../../.agents/skills/a/we*ird.md"), reason=PLAIN + ".claude/skills/b"),
    Case("R22 the deletion of a bad link (the run read through it)", fork=_link("evil", "../../playbooks/apply"),
         main={".claude/skills/evil": None}, reason=OUTSIDE + ".claude/skills/evil -> playbooks/apply/x.yml"),
]

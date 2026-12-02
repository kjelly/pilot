"""Target and review reuse after main advances, by declared non-execution paths (kjelly/pilot#304).

Phase 1: a pure base import of files the manifest declares a target run never reads keeps the
target record (no reviewer attestation) and the independent review; never a check receipt.
Phase 3: a machine record whose closure has unresolved or external inputs survives a reviewed
import of runtime files outside that closure, never one it can reach or one in `rerun_paths`.

Real Git graphs. As in test_target_reuse, every guard has a counterexample in which it is the ONLY
guard that rejects, and the test asserts that guard's own reason text.
"""
import json
import unittest

import test_target_reuse as ttr  # imported as a module so its TestCases are not collected twice
from controller_fixture import add_controller, fixture_files
from test_repo_evidence import commit, git, re_
from test_target_reuse import Link

ART = "qa/runs/2026/run.md"
REASON = "Another component's playbook: no include, lookup, template or spec of this run names it."
MANIFEST = {
    "schema_version": 1,
    "evidence_only_paths": ["qa/evidence/**"],
    "non_execution_paths": [".agents/**", "*.md", "docs/**/*.md", "**/*_test.go", ".github/**"],
    "non_execution_exclude": ["docs/verification/**"],
    "required_evidence": [{"id": "e2e-run", "source": "CONTRIBUTING.md#verification", "kind": "target-run",
                           "artifact_glob": "qa/runs/**/*.md", "required_paths": ["playbooks/**"],
                           "rerun_paths": ["internal/**", "**/*.go", "go.mod", "images/**"]}]}
# What a default (ambient-controller) record of this repository carries: never a complete closure.
UNRESOLVED = [
    {"from": "environment", "ref": "ambient Ansible plugin discovery",
     "reason": "external plugin, collection and Python discovery paths are not fingerprinted"},
    {"from": "src/app.go", "ref": "unsupported task dispatch",
     "reason": "automatic reuse supports only literal copy and debug.msg actions"},
    {"from": "src/app.go", "ref": "{{ freeipa_roster_file }}",
     "reason": "reference is a variable; the file it names is an input of the run, not of the tree"},
    {"from": "src/app.go", "ref": "files/{{ name }}.md", "reason": "dynamic path is a conservative glob"},
]
EXTERNAL = ["/home/operator/.vault/sandbox.yaml"]


class NonExecutionBase(ttr.ReuseHelpers):
    manifest = MANIFEST
    build = ttr.TargetReuseGuardTests.build

    def setUp(self):
        super().setUp()
        self.root = git(self.wt, "rev-parse", "main")

    def record(self, *, unresolved=None, external=None, patterns=("src/dependency*.go",),
               files=("src/app.go", "src/dependency.go"), controller=False, **top):
        """A pilot-evidence-record for the candidate, committed as the evidence-only artifact.
        `controller` adds the synthetic typed proof (the candidate must hold `controller_inputs()`)."""
        ctx = self.ctx()
        tree = ctx.tree_entries(self.candidate)
        record = {"schema": "pilot-evidence-record/v1", "outcome": "success",
                  "candidate": {"commit": self.candidate, "tree": ctx.commit_tree(self.candidate), "source": "git"},
                  "closure": {"resolution_version": 10, "frozen": True,
                              "files": [{"path": p, "mode": tree[p][0], "blob": tree[p][1]} for p in files],
                              "patterns": list(patterns),
                              "unresolved": UNRESOLVED if unresolved is None else unresolved,
                              "external": EXTERNAL if external is None else external}}
        record.update(top)
        if controller:
            add_controller(record)
        commit(self.wt, ART, "<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(record) + "\n```\n")
        return record

    def auto(self, artifact=ART, rid="e2e-run"):
        """Target reuse with NO reviewer attestation."""
        ctx = self.ctx()
        return ctx.accepts_target(self.candidate, "actual-run", None, artifact, rid), ctx

    def assertAutoRejected(self, reason, **kw):
        ok, ctx = self.auto(**kw)
        self.assertFalse(ok, "accepted, expected: " + reason)
        self.assertIn(reason, ctx.target_stale_reason(self.candidate))

    def reviewed(self, **kw):
        reuse = self.reuse(**kw)
        del reuse["execution_paths"]  # a machine record supplies the scope
        ctx = self.ctx()
        return ctx.accepts_target(self.candidate, "actual-run", reuse, ART, "e2e-run"), ctx

    def assertReviewedRejected(self, reason, **kw):
        ok, ctx = self.reviewed(**kw)
        self.assertFalse(ok, "accepted, expected: " + reason)
        self.assertIn(reason, ctx.target_stale_reason(self.candidate))

    def unrelated(self, path, reason=REASON):
        return [{"path": path, "reason": reason}]

    @staticmethod
    def controller_inputs():
        """The candidate files the synthetic controller proof hashes (profile, go.mod, go.sum, main.go)."""
        return {"src/app.go": "package app\n", **{p: raw.decode() for p, raw in fixture_files().items()}}


PROSE_IMPORT = {".agents/skills/x/SKILL.md": "rule\n", ".agents/skills/x/scripts/gate.py": "print()\n",
                "AGENTS.md": "rules\n", "docs/runbooks/x.md": "steps\n",
                "internal/spec/lint_test.go": "package spec\n", ".github/workflows/ci.yml": "on: push\n"}


class Phase1NonExecutionImportTests(NonExecutionBase):
    def test_pr_259_shape_keeps_the_record_without_attestation(self):
        """Main brings only skills, prose, a Go test and CI configuration: no new run."""
        self.build(main=PROSE_IMPORT)
        self.record()
        ok, ctx = self.auto()
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual("non-execution-base-import", accepted["method"])
        self.assertEqual(sorted(PROSE_IMPORT), accepted["changed"])
        self.assertEqual(self.base, accepted["base"])
        # A hand-written (legacy) record takes the same import.
        commit(self.wt, ART, "Tested " + self.candidate)
        self.assertTrue(self.auto()[0])

    def test_check_receipts_never_carry_and_reviews_do(self):
        self.build(main=PROSE_IMPORT)
        ctx = self.ctx()
        # The imported Go test must run against the PR's code: receipts stay on evidence-only deltas.
        self.assertFalse(ctx.accepts(self.candidate, "checks[0]"))
        self.assertTrue(ctx.accepts_review(self.candidate, "independent_review"))
        self.assertEqual("non-execution-base-import", ctx.report()["delta_accepted"][-1]["method"])

    def test_review_refuses_a_runtime_import_with_both_reasons(self):
        self.build(main={"src/unrelated.go": "package unrelated\n"})
        ctx = self.ctx()
        self.assertFalse(ctx.accepts_review(self.candidate, "independent_review"))
        reason = ctx.review_stale_reason(self.candidate)
        self.assertIn("files outside evidence_only_paths changed: src/unrelated.go", reason)
        self.assertIn("non-execution reuse: base import is not a declared non-execution path: src/unrelated.go", reason)

    def test_runtime_and_excluded_imports_are_not_non_execution(self):
        for path in ("src/unrelated.go", "docs/verification/other.md", "playbooks/apply/other.yml", "Makefile"):
            with self.subTest(path=path):
                self.build(main={path: "changed\n"})
                self.record()
                self.assertAutoRejected("base import is not a declared non-execution path: " + path)

    def test_required_paths_and_excludes_override_a_matching_glob(self):
        ctx = self.ctx()
        for path in (".agents/x.md", "README.md", "docs/a/b.md", "pkg/a_test.go", ".github/x.json"):
            self.assertTrue(ctx.non_execution_path(path), path)
        for path in ("docs/verification/x.md", "pkg/a.go", "playbooks/README.md", "README.txt", "../x.md"):
            self.assertFalse(ctx.non_execution_path(path), path)
        ctx = re_.Context(self.wt, "0" * 40, {**MANIFEST, "required_evidence": [
            {**MANIFEST["required_evidence"][0], "required_paths": [".agents/hooks/**"]}]}, [], [])
        self.assertFalse(ctx.non_execution_path(".agents/hooks/x.md"))
        self.assertTrue(ctx.non_execution_path(".agents/skills/x.md"))

    def test_local_edit_and_conflict_blend_are_not_base_imports(self):
        self.build(main=PROSE_IMPORT, post={"docs/runbooks/local.md": "PR-side edit\n"})
        self.record()
        self.assertAutoRejected("change is neither evidence-only nor a pure base import: docs/runbooks/local.md")
        # Both sides edit the same skill file; Git merges the two edits into a blend of both.
        self.build(fork={".agents/x.md": "1\n2\n3\n4\n5\n6\n"},
                   candidate={"src/app.go": "package app\n", ".agents/x.md": "one\n2\n3\n4\n5\n6\n"},
                   main={".agents/x.md": "1\n2\n3\n4\n5\nsix\n"})
        self.assertEqual("one\n2\n3\n4\n5\nsix\n", (self.wt / ".agents/x.md").read_text(), "precondition: a blend")
        self.record()
        self.assertAutoRejected("change is neither evidence-only nor a pure base import: .agents/x.md")

    def test_symlink_import_is_refused(self):
        """A link at a declared path is judged by where it points (kjelly/pilot#373): this one resolves to code."""
        self.build(main={".agents/link.md": Link("../src/app.go")})
        self.record()
        self.assertAutoRejected("symlink target resolves outside non_execution_paths: .agents/link.md -> src/app.go")

    def test_symlink_import_into_declared_paths_is_kept(self):
        """The positive twin: the same link shape, pointing into `.agents/**`, is a declared non-execution import."""
        main = {".agents/skills/x/SKILL.md": "rule\n", ".agents/link.md": Link("skills/x/SKILL.md")}
        self.build(main=main)
        self.record()
        ok, ctx = self.auto()
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertEqual(sorted(main), ctx.report()["delta_accepted"][-1]["changed"])

    def test_closure_reach_refuses_even_a_declared_path(self):
        # A closure file: a run that read docs/runbooks/x.md (a lookup) has it hashed.
        self.build(fork={"docs/runbooks/x.md": "v1\n"}, main={"docs/runbooks/x.md": "v2\n"})
        self.record(files=("src/app.go", "src/dependency.go", "docs/runbooks/x.md"))
        self.assertAutoRejected("reachable from the recorded closure (a closure file): docs/runbooks/x.md")
        # A search pattern (an existing member changed, so membership itself is unchanged).
        self.build(fork={".agents/hooks/a.md": "v1\n"}, main={".agents/hooks/a.md": "v2\n"})
        self.record(patterns=("src/dependency*.go", ".agents/hooks/*.md"))
        self.assertAutoRejected("(closure search pattern .agents/hooks/*.md): .agents/hooks/a.md")
        # An unresolved templated reference: files/{{ name }}.md can name a new file under files/.
        self.build(main={".agents/files/new.md": "x\n"})
        self.record()
        self.assertAutoRejected("(unresolved reference files/{{ name }}.md): .agents/files/new.md")
        # The file holding unresolved references is itself an input.
        self.build(fork={"docs/x.md": "v1\n"}, main={"docs/x.md": "v2\n"})
        self.record(unresolved=[{"from": "docs/x.md", "ref": "lookup/query expression", "reason": "lookup"}])
        self.assertAutoRejected("(a file with unresolved references): docs/x.md")

    def test_record_identity_is_still_checked(self):
        self.build(main=PROSE_IMPORT)
        self.record(outcome="failed")
        self.assertAutoRejected("target chain did not succeed")
        self.record(closure={"resolution_version": 9, "frozen": True, "files": [], "patterns": []})
        self.assertAutoRejected("current resolution version")

    def test_unintegrated_or_unadvanced_base_is_refused(self):
        self.build(main=PROSE_IMPORT)
        self.record()
        git(self.wt, "checkout", "-q", "main")
        self.base = commit(self.wt, "AGENTS.md", "newer rules\n")
        git(self.wt, "update-ref", "refs/remotes/origin/main", self.base)
        git(self.wt, "checkout", "-q", "fix/1-x")
        self.assertAutoRejected("current base has not been integrated into HEAD")
        self.build(main={}, post={"docs/runbooks/x.md": "local\n"})
        self.assertAutoRejected("target reuse requires a candidate branch and an advanced base")

    def test_only_a_target_run_item_with_a_declared_policy_qualifies(self):
        self.build(main=PROSE_IMPORT)
        self.record()
        ctx = self.ctx()
        ctx.required["coverage"] = {"id": "coverage", "source": "CI policy"}
        self.assertFalse(ctx.accepts_target(self.candidate, "coverage", None, ART, "coverage"))
        self.assertEqual("files outside evidence_only_paths changed: " + ", ".join(sorted(PROSE_IMPORT)[:5]),
                         ctx.target_stale_reason(self.candidate))
        no_policy = {k: v for k, v in MANIFEST.items() if k not in ("non_execution_paths", "non_execution_exclude")}
        ctx = re_.Context(self.wt, git(self.wt, "rev-parse", "HEAD"), no_policy, [], [], "refs/remotes/origin/main")
        self.assertFalse(ctx.accepts_target(self.candidate, "actual-run", None, ART, "e2e-run"))
        self.assertFalse(ctx.accepts_review(self.candidate, "independent_review"))

    def test_required_record_entry_uses_the_shared_policy(self):
        self.build(main=PROSE_IMPORT)
        self.record()
        entry = {"id": "e2e-run", "status": "pass", "head_sha": self.candidate, "artifact": ART,
                 "summary": "VM target chain and failure paths passed on the candidate."}
        self.assertEqual([], self.ctx().check_required([entry]))

    def test_malformed_unresolved_or_external_entries_are_refused_not_raised(self):
        """The automatic path trusts nothing about an incomplete closure's entries until they are typed.

        `_closure_reach` reads `entry.get("from")` of every unresolved entry: a non-object one would
        raise out of the gate, and a non-string external entry would be skipped as if it named nothing.
        """
        self.build(main=PROSE_IMPORT)
        reason = "machine record: closure unresolved/external entries are malformed"
        for label, kw in (("bare-string unresolved entry", {"unresolved": ["files/{{ name }}.md"]}),
                          ("null unresolved entry", {"unresolved": [None]}),
                          ("unresolved is not a list", {"unresolved": "ambient plugin discovery"}),
                          ("non-string external entry", {"external": [3]}),
                          ("object external entry", {"external": [{"ref": "/home/operator/.vault/x.yaml"}]}),
                          ("external is not a list", {"external": "/home/operator/.vault/sandbox.yaml"})):
            with self.subTest(label):
                self.record(**kw)
                try:
                    ok, ctx = self.auto()
                except Exception as exc:  # the guard must refuse; an escaping exception is the bug
                    self.fail(f"{label}: raised {type(exc).__name__}: {exc}")
                self.assertFalse(ok, "accepted, expected: " + reason)
                self.assertIn(reason, ctx.target_stale_reason(self.candidate))
        # The same topology and the same closure with well-formed entries is a kept record.
        self.record()
        ok, ctx = self.auto()
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))

    def test_a_complete_closure_still_needs_the_controller_proof_on_the_automatic_path(self):
        """`allow_incomplete` relaxes only the unresolved/external refusal, never the controller proof."""
        reason = "controller proof: missing current OCI proof"
        self.build(candidate=self.controller_inputs(), main=PROSE_IMPORT)
        record = self.record(unresolved=[], external=[], files=("src/app.go", "src/dependency.go"))
        self.assertEqual(([], []), (record["closure"]["unresolved"], record["closure"]["external"]))
        self.assertNotIn("controller", record, "precondition: a complete closure with no proof")
        self.assertAutoRejected(reason)
        # The reviewer path (allow_incomplete too, because the item declares rerun_paths) is the same guard.
        self.assertReviewedRejected(reason)
        # Control: the identical graph and closure with the typed proof is a kept record, so the proof
        # is the only thing the refusals above rest on.
        self.record(unresolved=[], external=[], controller=True)
        ok, ctx = self.auto()
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertEqual("non-execution-base-import", ctx.report()["delta_accepted"][-1]["method"])

    def test_manifest_validation(self):
        bad = {**MANIFEST, "non_execution_paths": ["**"]}
        self.assertTrue(any("non_execution_paths[0]" in e for e in re_.validate_manifest(bad)))
        bad = {**MANIFEST, "non_execution_exclude": ["/abs"]}
        self.assertIn("non_execution_exclude must be a list of repository-relative globs", re_.validate_manifest(bad))
        item = {"id": "coverage", "source": "CI", "rerun_paths": ["x/**"]}
        self.assertIn("required_evidence[0].rerun_paths requires kind: target-run",
                      re_.validate_manifest({"schema_version": 1, "required_evidence": [item]}))
        self.assertEqual([], re_.validate_manifest(MANIFEST))


class Phase3ReviewedIncompleteClosureTests(NonExecutionBase):
    def test_reviewed_runtime_import_outside_the_closure_is_accepted(self):
        self.build(main={"playbooks/apply/other.yml": "- hosts: other\n", **PROSE_IMPORT})
        self.record()
        ok, ctx = self.reviewed(unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml"))
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual("reviewed-base-integration", accepted["method"])
        self.assertIs(False, accepted["closure_complete"])
        self.assertEqual(["playbooks/apply/other.yml"], [u["path"] for u in accepted["unrelated_runtime_changes"]])
        # Declared non-execution imports need no entry; the runtime one does.
        self.assertReviewedRejected("closure has unresolved or external inputs; base import outside the closure "
                                    "needs a reviewed unrelated_runtime_changes entry: playbooks/apply/other.yml")

    def test_closure_reach_is_evaluated_before_the_declared_non_execution_skip(self):
        """A declared non-execution file that the closure can reach still refuses a reviewed reuse.

        `.agents/hooks/a.md` is declared non-execution, which on its own would let a reviewed import
        pass it by. A recorded search pattern names it, so the run may have read it. It is imported
        beside a runtime file the reviewer did explain, so only the reach guard, ordered before the
        non-execution skip, rejects.
        """
        other, hook = "playbooks/apply/other.yml", ".agents/hooks/a.md"
        patterns = ("src/dependency*.go", ".agents/hooks/*.md")
        self.build(fork={hook: "v1\n"}, main={hook: "v2\n", other: "- hosts: other\n"})
        self.record(patterns=patterns)
        self.assertTrue(self.ctx().non_execution_path(hook), "precondition: declared non-execution")
        self.assertReviewedRejected("base import is reachable from the recorded closure "
                                    "(closure search pattern .agents/hooks/*.md): " + hook,
                                    unrelated_runtime_changes=self.unrelated(other))
        # Control: without the reachable file the same reviewed reuse is accepted.
        self.build(fork={hook: "v1\n"}, main={other: "- hosts: other\n"})
        self.record(patterns=patterns)
        ok, ctx = self.reviewed(unrelated_runtime_changes=self.unrelated(other))
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertEqual("reviewed-base-integration", ctx.report()["delta_accepted"][-1]["method"])

    def test_rerun_paths_cannot_be_waived(self):
        for path in ("internal/x/y.go", "src/unrelated.go", "go.mod", "images/Dockerfile"):
            with self.subTest(path=path):
                self.build(main={path: "changed\n"})
                self.record()
                self.assertReviewedRejected("always needs a new run (rerun_paths): " + path,
                                            unrelated_runtime_changes=self.unrelated(path))

    def test_closure_reach_cannot_be_waived(self):
        self.build(fork={"playbooks/apply/tasks/shared.yml": "v1\n"}, main={"playbooks/apply/tasks/shared.yml": "v2\n"})
        self.record(patterns=("src/dependency*.go", "playbooks/apply/tasks/*.yml"))
        self.assertReviewedRejected("(closure search pattern playbooks/apply/tasks/*.yml): playbooks/apply/tasks/shared.yml",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/tasks/shared.yml"))
        self.build(main={"playbooks/apply/files/new.md": "x\n"})
        self.record()
        self.assertReviewedRejected("(unresolved reference files/{{ name }}.md): playbooks/apply/files/new.md",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/files/new.md"))

    def test_local_runtime_edit_cannot_be_declared_unrelated(self):
        self.build(post={"playbooks/apply/other.yml": "local\n"})
        self.record()
        self.assertReviewedRejected("neither a pure base import nor an audited non-execution change: playbooks/apply/other.yml",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml"))

    def test_symlink_import_outside_the_closure_is_refused(self):
        self.build(main={"playbooks/apply/other.yml": Link("../../src/app.go")})
        self.record()
        self.assertReviewedRejected("base import outside the closure must be a regular file: playbooks/apply/other.yml",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml"))

    def test_entries_are_checked(self):
        self.build(main={"playbooks/apply/other.yml": "x\n"})
        self.record()
        self.assertReviewedRejected("30+ character explanation",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml", "r" * 29 + " "))
        self.assertTrue(self.reviewed(unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml", "r" * 30))[0])
        self.assertReviewedRejected("names an unchanged path: playbooks/apply/untouched.yml",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml")
                                    + self.unrelated("playbooks/apply/untouched.yml"))
        self.assertReviewedRejected("duplicate or overlapping unrelated runtime change: src/app.go",
                                    unrelated_runtime_changes=self.unrelated("src/app.go"))
        self.assertReviewedRejected("duplicate or overlapping unrelated runtime change: playbooks/apply/other.yml",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml") * 2)
        for value in ("x", {}, None):
            with self.subTest(value=value):
                self.assertReviewedRejected("unrelated_runtime_changes must be a list", unrelated_runtime_changes=value)
        for entry in ({"path": "../x", "reason": REASON}, {"path": "playbooks/apply/other.yml"}, "x"):
            with self.subTest(entry=entry):
                self.assertReviewedRejected("each unrelated runtime change needs an exact path",
                                            unrelated_runtime_changes=[entry])

    def test_entries_only_apply_to_an_incomplete_machine_closure(self):
        self.build(main={"playbooks/apply/other.yml": "x\n"})  # build() commits a hand-written record
        reuse = self.reuse(unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml"))
        self.assertRejected(reuse, "applies only to a machine record whose closure has unresolved or external inputs")

    def test_without_rerun_paths_an_incomplete_closure_still_fails_closed(self):
        item = {k: v for k, v in MANIFEST["required_evidence"][0].items() if k != "rerun_paths"}
        self.manifest = {**MANIFEST, "required_evidence": [item]}
        git(self.wt, "checkout", "-q", "-B", "main", self.root)
        commit(self.wt, ".github/pr-evidence.json", json.dumps(self.manifest))
        self.root = git(self.wt, "rev-parse", "HEAD")
        self.build(main={"playbooks/apply/other.yml": "x\n"})
        self.record()
        self.assertReviewedRejected("machine record: closure has unresolved or external inputs",
                                    unrelated_runtime_changes=self.unrelated("playbooks/apply/other.yml"))
        # Phase 1 is independent of rerun_paths: a non-execution import still keeps the record.
        self.build(main=PROSE_IMPORT)
        self.record()
        self.assertTrue(self.auto()[0])

    def test_reference_regex(self):
        rx = re_.reference_regex
        for ref in ("ambient Ansible plugin discovery", "{{ roster }}", "{{ a }}/{{ b }}", "/abs/x.yml", "", None, 3):
            self.assertIsNone(rx(ref), ref)
        self.assertTrue(rx("files/{{ name }}.sh").match("playbooks/apply/files/x.sh"))
        self.assertFalse(rx("files/{{ name }}.sh").match("playbooks/apply/files/x.py"))
        self.assertTrue(rx("ansible.cfg").match("ansible.cfg"))
        self.assertTrue(rx("../tasks/x.yml").match("playbooks/apply/tasks/x.yml"))
        self.assertTrue(rx("{{ d }}.pilot-backup").match("playbooks/apply/a.pilot-backup"))


CONTAINED = "the candidate already contains the base; every later change must be an audited non-execution edit"
NEEDS_ADVANCED = "target reuse requires a candidate branch and an advanced base"
TEST_EDIT = {"pkg/a_test.go": "package pkg // re-anchored\n"}
TEST_WHY = "Test-only edit: the pilot binary is built without _test.go and no target input reads it."


class ContainedTopology(NonExecutionBase):
    """The graph of a candidate that already contains the base: shared by the contained and the chained tests."""

    def contained(self, post=None, *, fork=None, record=False, merge=None):
        """main reaches B, the PR integrates it and the run is taken on that merge (the candidate contains B);
        `post` is committed after the run, then the evidence-only record."""
        wt = self.wt
        git(wt, "checkout", "-q", "-B", "main", self.root)
        self.fork = ttr.commit_files(wt, {"src/dependency.go": "package dependency\n", "pkg/a_test.go": "package pkg\n",
                                          "docs/runbooks/x.md": "v1\n", **(fork or {})}, "fork")
        git(wt, "checkout", "-q", "-B", "fix/1-x", self.fork)
        ttr.commit_files(wt, {"src/app.go": "package app\n"}, "pr work")
        git(wt, "checkout", "-q", "main")
        self.base = ttr.commit_files(wt, merge or {"src/unrelated.go": "package unrelated\n"}, "advance main")
        git(wt, "update-ref", "refs/remotes/origin/main", self.base)
        git(wt, "checkout", "-q", "fix/1-x")
        git(wt, "merge", "-q", "main", "-m", "integrate main")
        self.candidate = git(wt, "rev-parse", "HEAD")
        ttr.commit_files(wt, post or {}, "after the run")
        if record:
            self.record()
        else:
            commit(wt, ART, "Tested " + self.candidate)

    def audit(self, *paths, reason=TEST_WHY):
        return [{"path": p, "reason": reason} for p in paths]


class ContainedCandidateTests(ContainedTopology):
    """A candidate that already contains the base (kjelly/pilot#348 B): later `*_test.go` and prose edits.

    The pilot binary is built without `_test.go` and no target input reads one, yet an edit after a candidate
    that contained main had no way to keep the record: the reviewed reuse needed main to have ADVANCED past the
    candidate's fork. Contained topology, the reuse still proves what it always did: the execution inputs are
    byte- and mode-identical, and every other change is evidence-only or a reviewer-audited edit of a path the
    BASE manifest declares non-execution and that no recorded input can reach. As in the neighbouring classes,
    each refusal is the only guard that rejects its case, and the test asserts that guard's own reason.
    """

    def kept(self, reuse, **kw):
        ok, ctx = self.accepts(reuse)
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        return ctx.report()["delta_accepted"][-1]

    def test_an_audited_test_edit_after_a_candidate_that_contains_the_base_keeps_the_record(self):
        self.contained(TEST_EDIT)
        accepted = self.kept(self.reuse(non_execution_changes=self.audit("pkg/a_test.go")))
        self.assertEqual("reviewed-non-execution-edit", accepted["method"])
        self.assertEqual((self.base, [{"path": "pkg/a_test.go", "reason": TEST_WHY}]),
                         (accepted["base"], accepted["non_execution_changes"]))
        # The same graph and the same edit are refused when the reviewer did not audit it: the audit is what keeps it.
        self.assertRejected(self.reuse(), CONTAINED + ": pkg/a_test.go")

    def test_a_machine_record_takes_the_same_audited_edit_and_so_does_the_required_record_check(self):
        self.contained(TEST_EDIT, record=True)
        ok, ctx = self.reviewed(non_execution_changes=self.audit("pkg/a_test.go"))
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertEqual("reviewed-non-execution-edit", ctx.report()["delta_accepted"][-1]["method"])
        entry = {"id": "e2e-run", "status": "pass", "head_sha": self.candidate, "artifact": ART,
                 "summary": "VM target chain and failure paths passed on the candidate.",
                 "target_reuse": self.reuse(non_execution_changes=self.audit("pkg/a_test.go"))}
        self.assertEqual([], self.ctx().check_required([entry]))
        entry["target_reuse"]["non_execution_changes"] = []
        self.assertTrue(self.ctx().check_required([entry]))

    def test_an_evidence_only_delta_needs_no_audit_and_the_receipts_and_review_still_need_their_own_run(self):
        self.contained()
        accepted = self.kept(self.reuse())
        self.assertEqual((self.base, []), (accepted["base"], accepted["non_execution_changes"]))
        self.contained(TEST_EDIT)
        ctx = self.ctx()
        # The attestation is for the target record only: a check receipt and a review taken at the candidate still
        # do not cover a HEAD that edits a test.
        self.assertTrue(ctx.accepts_target(self.candidate, "actual-run", self.reuse(non_execution_changes=self.audit("pkg/a_test.go"))))
        self.assertFalse(ctx.accepts(self.candidate, "checks[0]"))
        self.assertFalse(ctx.accepts_review(self.candidate, "independent_review"))

    def test_makefile_and_specs_are_not_declared_non_execution(self):
        for path, why in (("Makefile", "all:\n\techo changed\n"), ("docs/verification/y.md", "checklist\n")):
            with self.subTest(path=path):
                self.contained({path: why})
                self.assertRejected(self.reuse(non_execution_changes=self.audit(path, reason="The target does not run this file's changes.")),
                                    f"{CONTAINED}: {path} is not a declared non-execution path")
        # Control: the same shape on a declared path is kept, so the manifest declaration is what decides.
        self.contained({"docs/runbooks/x.md": "v2\n"})
        self.kept(self.reuse(non_execution_changes=self.audit("docs/runbooks/x.md")))

    def test_runtime_source_cannot_be_audited_at_all(self):
        self.contained({"internal/x.go": "package x\n"})
        self.assertRejected(self.reuse(non_execution_changes=self.audit("internal/x.go")),
                            "each non-execution change needs an eligible exact path")

    def test_a_symlink_or_a_mode_flip_to_a_symlink_is_not_a_text_edit(self):
        reason = "non-execution audit cannot exempt a symlink or submodule: "
        self.contained({"pkg/link_test.go": Link("../src/app.go")})
        self.assertRejected(self.reuse(non_execution_changes=self.audit("pkg/link_test.go")), reason + "pkg/link_test.go")
        # An existing regular test file whose entry becomes a symlink (mode 100644 -> 120000).
        self.contained({"pkg/a_test.go": Link("../src/app.go")})
        self.assertRejected(self.reuse(non_execution_changes=self.audit("pkg/a_test.go")), reason + "pkg/a_test.go")

    def test_renaming_an_execution_input_into_a_test_name_is_not_an_audited_edit(self):
        self.contained()
        git(self.wt, "mv", "src/dependency.go", "pkg/dependency_test.go")
        git(self.wt, "commit", "-q", "-m", "rename an execution input to a test name")
        self.assertRejected(self.reuse(non_execution_changes=self.audit("pkg/dependency_test.go")),
                            "execution input changed, missing or not a regular file: src/dependency.go")

    def test_a_changed_scoped_blob_needs_a_new_run(self):
        self.contained({"src/dependency.go": "package dependency // edited after the run\n", **TEST_EDIT})
        self.assertRejected(self.reuse(non_execution_changes=self.audit("pkg/a_test.go")),
                            "execution input changed, missing or not a regular file: src/dependency.go")

    def test_what_the_recorded_closure_can_reach_is_never_an_audited_edit(self):
        # A search pattern that names the test files: the run may have read them, so an existing member's edit refuses.
        self.contained(TEST_EDIT, record=False)
        self.record(patterns=("src/dependency*.go", "pkg/*_test.go"))
        ok, ctx = self.reviewed(non_execution_changes=self.audit("pkg/a_test.go"))
        self.assertFalse(ok)
        self.assertIn(f"{CONTAINED}: pkg/a_test.go is reachable from the recorded closure (closure search pattern pkg/*_test.go)",
                      ctx.target_stale_reason(self.candidate))
        # An unresolved templated reference (files/{{ name }}.md) can name a prose file the resolver cannot list.
        self.contained({"docs/runbooks/files/new.md": "x\n"}, record=True)
        ok, ctx = self.reviewed(non_execution_changes=self.audit("docs/runbooks/files/new.md"))
        self.assertFalse(ok)
        self.assertIn(f"{CONTAINED}: docs/runbooks/files/new.md is reachable from the recorded closure "
                      "(unresolved reference files/{{ name }}.md)", ctx.target_stale_reason(self.candidate))
        # Control: the same record with no reaching reference keeps the edit.
        self.contained(TEST_EDIT, record=True)
        self.assertTrue(self.reviewed(non_execution_changes=self.audit("pkg/a_test.go"))[0])

    def test_a_candidate_on_the_base_and_a_criss_cross_history_stay_refused_with_their_own_reasons(self):
        wt = self.wt
        # The "candidate" is the commit main had: no branch of its own, whatever the audit says.
        self.contained(TEST_EDIT, fork={"docs/runbooks/y.md": "y\n"})
        git(wt, "checkout", "-q", "-B", "main", self.root)
        self.candidate = ttr.commit_files(wt, {"src/dependency.go": "package dependency\n"}, "main")
        git(wt, "checkout", "-q", "-B", "fix/1-x", self.candidate)
        ttr.commit_files(wt, TEST_EDIT, "edit")
        commit(wt, ART, "Tested " + self.candidate)
        self.base = self.candidate
        git(wt, "update-ref", "refs/remotes/origin/main", self.base)
        self.assertRejected(self.reuse(execution_paths=["src/dependency.go"], non_execution_changes=self.audit("pkg/a_test.go")),
                            NEEDS_ADVANCED + ": the candidate is on the base")
        # A criss-cross: each side merged the other's tip, so two merge bases join the candidate and the base.
        git(wt, "checkout", "-q", "-B", "main", self.root)
        self.fork = commit(wt, "src/dependency.go", "package dependency\n")
        git(wt, "checkout", "-q", "-B", "fix/1-x", self.fork)
        c1 = commit(wt, "src/app.go", "package app\n")
        git(wt, "checkout", "-q", "main")
        m1 = commit(wt, "src/unrelated.go", "package unrelated\n")
        git(wt, "checkout", "-q", "fix/1-x")
        git(wt, "merge", "-q", "--no-ff", "-m", "main into the candidate", m1)
        self.candidate = git(wt, "rev-parse", "HEAD")
        git(wt, "checkout", "-q", "main")
        git(wt, "merge", "-q", "--no-ff", "-m", "the candidate into main", c1)
        self.base = git(wt, "rev-parse", "HEAD")
        git(wt, "update-ref", "refs/remotes/origin/main", self.base)
        git(wt, "checkout", "-q", "fix/1-x")
        git(wt, "merge", "-q", "-m", "integrate main", "main")
        ttr.commit_files(wt, TEST_EDIT, "edit")
        commit(wt, ART, "Tested " + self.candidate)
        self.assertEqual(2, len(git(wt, "merge-base", "--all", self.candidate, self.base).splitlines()), "precondition: two merge bases")
        self.assertRejected(self.reuse(non_execution_changes=self.audit("pkg/a_test.go")), NEEDS_ADVANCED + ": no single merge base")

    def test_the_attestation_free_path_keeps_the_strict_rule(self):
        # No reviewer attests: a PR-side edit after a candidate that contains the base is still not a pure base import.
        self.contained(TEST_EDIT, record=True)
        self.assertAutoRejected(NEEDS_ADVANCED + ": the candidate already contains the base")
        self.assertTrue(self.reviewed(non_execution_changes=self.audit("pkg/a_test.go"))[0])        # control: the audit keeps it


class ChainedReuseTests(ContainedTopology):
    """A reuse reviewed at H1 survives later commits that only import declared non-execution files (kjelly/pilot#348 B).

    The merge train integrates main with exactly such a commit, and `merge_train.finish` Drafts the PR when the record no
    longer covers the new HEAD. The reuse names the HEAD it was reviewed at; HEAD is that plus the train's merge. Two proofs
    that the gates already accept on their own are composed: the reuse at H1, and a pure non-execution import H1 -> HEAD.
    """

    def ictx(self):
        return re_.Context.load(self.wt, git(self.wt, "rev-parse", "HEAD"), "refs/remotes/origin/main", integrated_base=True)

    def train(self, files):
        """Main moves on and the train merges it into the PR branch (a merge commit, every changed file equal to main's)."""
        wt = self.wt
        git(wt, "checkout", "-q", "main")
        self.later = ttr.commit_files(wt, files, "main moves on")
        git(wt, "update-ref", "refs/remotes/origin/main", self.later)
        git(wt, "checkout", "-q", "fix/1-x")
        git(wt, "merge", "-q", "main", "-m", "train: integrate main")

    def chained(self, reuse, **kw):
        ctx = self.ictx()
        return ctx.accepts_target(self.candidate, "actual-run", reuse, **kw), ctx

    def assertChainRefused(self, reuse, reason, **kw):
        ok, ctx = self.chained(reuse, **kw)
        self.assertFalse(ok, "accepted, expected: " + reason)
        why = ctx.target_stale_reason(self.candidate)
        self.assertIn("chained reuse", why)
        self.assertIn(reason, why)

    def reviewed_reuse(self, **kw):
        """The attestation a reviewer wrote at the current HEAD (H1), before the train moved it."""
        return self.reuse(non_execution_changes=self.audit("pkg/a_test.go"), **kw)

    def test_a_pure_non_execution_train_import_keeps_a_reviewed_contained_reuse(self):
        self.contained(TEST_EDIT)
        reuse, h1 = self.reviewed_reuse(), git(self.wt, "rev-parse", "HEAD")
        self.train({".agents/skills/x/SKILL.md": "rule\n", "docs/runbooks/later.md": "steps\n", "internal/spec/lint_test.go": "package spec\n"})
        self.assertNotEqual(h1, git(self.wt, "rev-parse", "HEAD"), "precondition: the train moved HEAD")
        ok, ctx = self.chained(reuse)
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual(("reviewed-non-execution-edit", h1, sorted([".agents/skills/x/SKILL.md", "docs/runbooks/later.md", "internal/spec/lint_test.go"])),
                         (accepted["method"], accepted["chained_from"], accepted["imported_since"]))
        self.assertEqual(self.base, accepted["base"])      # the base the reuse was reviewed against, not the newer one

    def test_a_machine_record_chains_the_same_way(self):
        self.contained(TEST_EDIT, record=True)
        reuse = self.reuse(non_execution_changes=self.audit("pkg/a_test.go"))
        del reuse["execution_paths"]
        self.train({"docs/runbooks/later.md": "steps\n"})
        ok, ctx = self.chained(reuse, artifact=ART, rid="e2e-run")
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertIs(False, ctx.report()["delta_accepted"][-1]["closure_complete"])

    def test_an_evidence_only_commit_after_the_reviewed_head_keeps_it_without_any_import(self):
        self.contained(TEST_EDIT)
        reuse = self.reviewed_reuse()
        commit(self.wt, "qa/evidence/later.md", "more evidence\n")
        ok, ctx = self.chained(reuse)
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        self.assertEqual([], ctx.report()["delta_accepted"][-1]["imported_since"])

    def test_a_runtime_train_import_is_refused_because_the_import_check_is_the_one_that_rejects(self):
        self.contained(TEST_EDIT)
        reuse = self.reviewed_reuse()
        self.train({"src/later.go": "package later\n", "docs/runbooks/later.md": "steps\n"})
        self.assertChainRefused(reuse, "base import is not a declared non-execution path: src/later.go")

    def test_an_import_the_recorded_closure_can_reach_is_refused_even_when_declared_non_execution(self):
        hook = ".agents/hooks/a.md"
        self.contained(TEST_EDIT, fork={hook: "v1\n"}, record=False)
        self.record(patterns=("src/dependency*.go", ".agents/hooks/*.md"))
        reuse = self.reuse(non_execution_changes=self.audit("pkg/a_test.go"))
        del reuse["execution_paths"]
        self.assertTrue(self.ctx().non_execution_path(hook), "precondition: declared non-execution")
        self.train({hook: "v2\n"})
        self.assertChainRefused(reuse, f"non-execution import is reachable from the recorded closure (closure search pattern .agents/hooks/*.md): {hook}",
                                artifact=ART, rid="e2e-run")

    def test_an_import_that_changes_a_scoped_input_is_refused_by_the_identity_check(self):
        # A declared non-execution file that the reviewer listed as an execution input (the run read it): the import check
        # alone would pass it (no closure to consult), the candidate's inputs being identical at HEAD is what refuses.
        self.contained(TEST_EDIT)
        reuse = self.reviewed_reuse(execution_paths=["src/app.go", "src/dependency.go", "docs/runbooks/x.md"])
        self.train({"docs/runbooks/x.md": "v2\n"})
        self.assertChainRefused(reuse, "execution input changed, missing or not a regular file: docs/runbooks/x.md")

    def test_a_reviewed_head_that_is_not_an_ancestor_of_head_is_refused(self):
        self.contained(TEST_EDIT)
        git(self.wt, "checkout", "-q", "-b", "elsewhere", self.fork)
        other = commit(self.wt, "pkg/other_test.go", "package pkg\n")
        git(self.wt, "checkout", "-q", "fix/1-x")
        self.assertChainRefused(self.reviewed_reuse(head_sha=other), "is not an ancestor of this HEAD")

    def test_the_reuse_must_still_hold_at_the_head_it_names(self):
        self.contained(TEST_EDIT)
        reuse = self.reviewed_reuse()
        self.train({"docs/runbooks/later.md": "steps\n"})
        # an attestation that never held at H1: no audit of the test edit made after the run
        stale = self.reuse(head_sha=reuse["head_sha"], non_execution_changes=[])
        self.assertChainRefused(stale, "the reuse does not hold at " + reuse["head_sha"][:12])
        self.assertChainRefused(self.reuse(head_sha=reuse["head_sha"], base_sha=self.later, non_execution_changes=reuse["non_execution_changes"]),
                                "target reuse base SHA does not match current base")

    def test_a_pr_side_edit_after_the_reviewed_head_needs_its_own_audit(self):
        self.contained(TEST_EDIT)
        reuse = self.reviewed_reuse()
        commit(self.wt, "pkg/b_test.go", "package pkg\n")
        self.assertChainRefused(reuse, "since " + reuse["head_sha"][:12] + ": " + NEEDS_ADVANCED)

    def test_a_train_import_after_an_ordinary_reviewed_import_is_chained_too(self):
        # The same composition for the topology the reviewed reuse always handled: main advanced, the PR merged it, the
        # reviewer attested; then the train merged main again. The method stays the ordinary one.
        self.build(main={"docs/runbooks/main1.md": "1\n"}, post=TEST_EDIT)
        reuse = self.reuse(non_execution_changes=[{"path": "pkg/a_test.go", "reason": TEST_WHY}])
        self.assertTrue(self.accepts(reuse)[0], "precondition: the reuse holds at its own HEAD")
        self.train({"docs/runbooks/main2.md": "2\n"})
        ok, ctx = self.chained(reuse)
        self.assertTrue(ok, ctx.target_stale_reason(self.candidate))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual(("reviewed-base-integration", ["docs/runbooks/main2.md"]), (accepted["method"], accepted["imported_since"]))


if __name__ == "__main__":
    unittest.main()

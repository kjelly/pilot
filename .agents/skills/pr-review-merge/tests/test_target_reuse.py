"""Remote gate's target reuse policy: same machine rules as local issue-to-pr."""
import copy
import json
import unittest
from unittest import mock

from test_gate import Fake, sample, B, H
from scan_stub import CleanScan
from test_target_validation import API, R, ART, RECORD, MANIFEST, REPO, repo_manifest, replay
import gh_runtime
from review_gate import evaluate

setUpModule, tearDownModule = CleanScan.up, CleanScan.down

A = "d" * 40
APP = "playbooks/apply/x.yml"
DEP = "internal/shared/helper.go"
OTHER = "internal/unrelated/service.go"


def blob(n, mode="100644"):
    return (mode, str(n) * 40)


class TargetReuseRemoteTests(unittest.TestCase):
    def fixture(self):
        gh = Fake()
        manifest = json.loads(repo_manifest())
        manifest["required_evidence"][0]["kind"] = "target-run"
        gh.files[(MANIFEST, B)] = json.dumps(manifest).encode()
        gh.files[(ART, H)] = RECORD
        gh.compares[(R, H)] = {"ancestor": True, "merge_base": R, "files": [ART, OTHER]}
        gh.compares[(B, H)] = {"ancestor": True, "merge_base": B, "files": [ART, APP]}
        gh.compares[(R, B)] = {"ancestor": False, "merge_base": A, "files": [OTHER]}
        trees = {A: {DEP: blob(1)}, R: {APP: blob(2), DEP: blob(1)},
                 B: {DEP: blob(1), OTHER: blob(3)},
                 H: {APP: blob(2), DEP: blob(1), OTHER: blob(3), ART: blob(4)}}
        gh.tree_entries = lambda repo, revision: trees[revision]
        gh.branch_head = lambda repo, name: B
        e = sample()
        e["target_validation"] = {"decision": "required", "reason": "Native target chain passed; execution content and dependencies independently reviewed.",
                                  "artifact": ART, "tested_revision": R,
                                  "target_reuse": {"head_sha": H, "base_sha": B, "reviewer_confirmed": True,
                                      "execution_paths": [APP, DEP], "non_execution_changes": [],
                                      "dependency_review": "Reviewed complete target dependency closure; the unrelated service is not called by this target or its shared helpers."}}
        return gh, e, trees

    def test_remote_machine_record_uses_shared_closure_validator(self):
        gh, e, trees = self.fixture()
        record = {"schema": "pilot-evidence-record/v1", "outcome": "success",
                  "candidate": {"commit": R, "tree": "e" * 40, "source": "git"},
                  "closure": {"resolution_version": 6, "frozen": True, "files": [{"path": APP, "mode": "100644", "blob": trees[R][APP][1]}],
                              "patterns": ["playbooks/apply/*.yml"]}}
        # Reuse the explicitly synthetic proof builder; native execution lives
        # in Go integration tests, this fixture proves shared adapter parity.
        import importlib.util
        from pathlib import Path
        helper = Path(__file__).resolve().parents[2] / "issue-to-pr/tests/controller_fixture.py"
        spec = importlib.util.spec_from_file_location("controller_fixture", helper)
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        fixture.add_controller(record)
        for path, raw in fixture.fixture_files().items():
            entry = fixture.descriptor(path, raw)
            trees[R][path] = trees[H][path] = ("100644", entry["blob"])
            gh.files[(path,R)] = raw
        gh.files[(ART, H)] = ("<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(record) + "\n```\n").encode()
        gh.commit_tree = lambda repo, revision: "e" * 40
        del e["target_validation"]["target_reuse"]["execution_paths"]
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("MERGE", r["decision"], r["reasons"])
        # This synthetic typed controlled-scope record tests the gate only.
        # Local and remote must reject the same unsafe machine attestations,
        # including old resolver records that silently omitted file expressions.
        for change, reason in (
                (lambda r: r["closure"].pop("resolution_version"), "resolution version"),
                (lambda r: r["closure"].update(unresolved=[{"from": "environment", "ref": "ambient Ansible plugin discovery", "reason": "unfingerprinted controller paths"}]), "unresolved"),
                (lambda r: r["closure"].update(resolution_version=2), "resolution version"),
                (lambda r: r["closure"].update(resolution_version=3), "resolution version"),
                (lambda r: r["closure"].update(resolution_version=4), "resolution version"),
                (lambda r: r["closure"].update(resolution_version=5), "resolution version"),
                (lambda r: r["closure"].update(resolution_version=6), "resolution version"),
            (lambda r: r["closure"].update(resolution_version=7), "resolution version"),
            (lambda r: r["closure"].update(resolution_version=8), "resolution version"),
            (lambda r: r["closure"].update(resolution_version=9), "resolution version"),
            (lambda r: r["closure"].update(unresolved=[{"ref": "unproved Go build closure", "reason": "candidate assembly/system objects are unsupported"}]), "unresolved"),
            (lambda r: r["controller"].update(schema="pilot-controller/v2"), "current OCI proof"),
            (lambda r: r["verify"][0].pop("rows"), "row counts differ"),
            (lambda r: r["verify"][0].update(diagnostics_complete=False), "diagnostic export"),
            (lambda r: r["verify"][0]["rows"][0].update(probe_status="runner_error"), "verifier row identity/status"),
            (lambda r: r["controller"].update(schema="pilot-controller/v1"), "current OCI proof"),
            (lambda r: r["controller"]["build"].pop("sources_sha256"), "missing Go build/module fingerprints"),
            (lambda r: r["controller"]["build"].update(rebuilt_binary_sha256="0"*64), "reproducible source rebuild"),
                (lambda r: r.pop("controller"), "current OCI proof"),
                (lambda r: r["controller"].update(image_id="tag:latest"), "immutable image ID"),
                (lambda r: r["controller"]["steps"].update({"L5 verify":0}), "stage was not routed"),
                (lambda r: r["controller"]["build"].update(goamd64="v2"), "unsupported Go build context"),
                (lambda r: r["closure"].update(frozen=False), "frozen pre-run"),
                (lambda r: r["closure"].update(unresolved=[{"ref": "lookup/query expression"}]), "unresolved"),
                (lambda r: r["closure"].update(external=["/outside/input"]), "external"),
                (lambda r: r["closure"].update(unresolved=[{"ref": "unsupported task dispatch"}]), "unresolved"),
                (lambda r: r["closure"].update(unresolved=[{"ref": "unsupported task layout", "reason": "debug argument proof failed"}]), "unresolved"),
                (lambda r: r["closure"].update(unresolved=[{"ref": "unsupported task dispatch", "reason": "template execution is opaque to automatic reuse"}]), "unresolved"),
                (lambda r: r["closure"].update(unresolved=[{"ref": "unsupported task dispatch", "reason": "automatic reuse supports only literal copy and debug.msg actions"}]), "unresolved"),
                (lambda r: r.update(outcome="invalid-inputs"), "did not succeed")):
            bad = copy.deepcopy(record)
            change(bad)
            gh.files[(ART, H)] = ("<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(bad) + "\n```\n").encode()
            self.assertIn(reason, self.reasons(gh, e))
        gh.files[(ART, H)] = ("<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(record) + "\n```\n").encode()
        trees[H]["playbooks/apply/new.yml"] = blob(8)
        self.assertIn("search membership changed", self.reasons(gh, e))

    def test_remote_existing_assembly_header_import_refuses_old_resolution(self):
        # The fake GitHub graph represents a genuine existing-header base
        # import: unchanged candidate bytes become the advanced-base bytes at H.
        gh,e,trees=self.fixture()
        header="src/value.h"
        trees[A][header]=trees[R][header]=blob(5)
        trees[B][header]=trees[H][header]=blob(6)
        gh.compares[(R,H)]["files"].append(header)
        gh.compares[(R,B)]["files"].append(header)
        record={"schema":"pilot-evidence-record/v1","outcome":"success",
                "candidate":{"commit":R,"tree":"e"*40,"source":"git"},
                "closure":{"frozen":True,"files":[{"path":APP,"mode":"100644","blob":trees[R][APP][1]}],"patterns":["src/*.h"]}}
        import importlib.util
        from pathlib import Path
        spec=importlib.util.spec_from_file_location("controller_fixture",Path(__file__).resolve().parents[2]/"issue-to-pr/tests/controller_fixture.py")
        fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
        fixture.add_controller(record)
        for path,raw in fixture.fixture_files().items():
            entry=fixture.descriptor(path,raw)
            trees[R][path]=trees[H][path]=("100644",entry["blob"])
            gh.files[(path,R)]=raw
        gh.commit_tree=lambda repo,revision:"e"*40
        del e["target_validation"]["target_reuse"]["execution_paths"]
        for version,unresolved,reason in ((9,[],"resolution version"),(10,[{"ref":"unproved Go build closure","reason":"candidate assembly/system objects are unsupported"}],"unresolved")):
            record["closure"].update(resolution_version=version,unresolved=unresolved)
            gh.files[(ART,H)]=("<!-- pilot-evidence-record v1 -->\n```json\n"+json.dumps(record)+"\n```\n").encode()
            self.assertIn(reason,self.reasons(gh,e))

        # Same-path ignored assembly activation is content-bound in resolver10.
        # This adapter-only fixture represents that producer's collected bytes.
        source="src/value.s"
        trees[A][source]=trees[R][source]=blob(7)
        trees[B][source]=trees[H][source]=blob(8)
        gh.compares[(R,H)]["files"].append(source)
        gh.compares[(R,B)]["files"].append(source)
        record["closure"].update(resolution_version=10,unresolved=[],patterns=["src/*"])
        record["closure"]["files"].append({"path":source,"mode":"100644","blob":trees[R][source][1]})
        gh.files[(ART,H)]=("<!-- pilot-evidence-record v1 -->\n```json\n"+json.dumps(record)+"\n```\n").encode()
        self.assertIn("execution input changed, missing or not a regular file: "+source,self.reasons(gh,e))

    def test_remote_gate_accepts_reviewed_main_import(self):
        gh, e, _ = self.fixture()
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("MERGE", r["decision"], r["reasons"])
        self.assertEqual("reviewed-base-integration", r["target_validation"]["delta_accepted"][0]["method"])

    def test_execution_dependency_mode_or_content_change_waits(self):
        for changed in (blob(9), blob(1, "100755"), None):
            gh, e, trees = self.fixture()
            if changed is None:
                del trees[H][DEP]
            else:
                trees[H][DEP] = changed
            r = evaluate(REPO, 42, e, client=gh)
            self.assertEqual("WAITING", r["decision"], r)
            self.assertIn("execution input changed", " ".join(r["reasons"]))

    def test_runtime_conflict_outside_scope_is_not_a_pure_import(self):
        gh, e, trees = self.fixture()
        trees[H][OTHER] = blob(8)
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"])
        self.assertIn("neither a pure base import", " ".join(r["reasons"]))

    def test_audited_docs_conflict_can_be_accepted(self):
        gh, e, trees = self.fixture()
        path = "docs/verification/x.md"
        trees[R][path], trees[H][path] = blob(5), blob(6)
        self.assertEqual("WAITING", evaluate(REPO, 42, e, client=gh)["decision"])
        e["target_validation"]["target_reuse"]["non_execution_changes"] = [
            {"path": path, "reason": "Changelog conflict resolution only; checklist commands and expected values are byte-identical."}]
        self.assertEqual("MERGE", evaluate(REPO, 42, e, client=gh)["decision"])

    def test_missing_stale_or_unconfirmed_attestation_waits(self):
        for kw, reason in (({"reviewer_confirmed": False}, "independent reviewer confirmation at current HEAD"),
                           ({"base_sha": A}, "target reuse base SHA does not match current base"),
                           ({"head_sha": R}, "independent reviewer confirmation at current HEAD")):
            with self.subTest(kw=kw):
                gh, e, _ = self.fixture()
                e["target_validation"]["target_reuse"].update(kw)
                self.assertIn(reason, self.reasons(gh, e))
        # Without an attestation the strict evidence-only delta applies: the imported main file is not.
        gh, e, _ = self.fixture()
        del e["target_validation"]["target_reuse"]
        self.assertIn("files outside evidence_only_paths changed: " + OTHER, self.reasons(gh, e))

    def test_stale_pr_base_metadata_does_not_prove_the_attested_base(self):
        # PR Base metadata (B) lags a live base (A): HEAD contains A, so this is no alignment problem,
        # but the attestation must name the base HEAD actually integrates (kjelly/pilot#307).
        gh, e, _ = self.fixture()
        gh.branch_head = lambda repo, name: A
        gh.files[(MANIFEST, A)] = gh.files[(MANIFEST, B)]  # the policy is read at the live base
        self.assertIn("target reuse base SHA does not match current base", self.reasons(gh, e))

    def test_target_attestation_binds_the_integrated_base(self):
        gh, e, trees = self.fixture()
        current = "e" * 40
        trees[current] = trees[B].copy()
        gh.branch_head = lambda repo, name: current
        gh.files[(MANIFEST, current)] = gh.files[(MANIFEST, B)]  # the policy is read at the live base
        gh.compares[(current, H)] = {"ancestor": True, "merge_base": current, "files": [ART, APP]}
        gh.compares[(R, current)] = {"ancestor": False, "merge_base": A, "files": [OTHER]}
        # Attesting the base HEAD contained earlier (B) does not cover the base it contains now.
        self.assertIn("target reuse base SHA does not match current base", self.reasons(gh, e))
        e["target_validation"]["target_reuse"]["base_sha"] = current
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("MERGE", r["decision"], r["reasons"])
        self.assertEqual("aligned", r["alignment"])

    def reasons(self, gh, e):
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"], r)
        return " ".join(r["reasons"])

    def test_symlinked_scoped_input_waits(self):
        gh, e, trees = self.fixture()
        target = "internal/shared/target.go"
        # DEP is an unchanged symlink at every revision; main changed the file it points at.
        for rev, n in ((A, 6), (R, 6), (B, 7), (H, 7)):
            trees[rev][target] = blob(n)
            if DEP in trees[rev]:
                trees[rev][DEP] = ("120000", "1" * 40)
        self.assertIn("execution input changed, missing or not a regular file: " + DEP, self.reasons(gh, e))

    def test_candidate_edit_replaced_by_base_version_waits(self):
        gh, e, trees = self.fixture()
        # The candidate edited an unscoped file, then the merge kept main's version: HEAD == base there.
        trees[A][OTHER], trees[R][OTHER] = blob(5), blob(7)
        self.assertEqual(trees[B][OTHER], trees[H][OTHER])
        self.assertIn("neither a pure base import nor an audited non-execution change: " + OTHER,
                      self.reasons(gh, e))

    def test_non_ancestor_candidate_waits(self):
        gh, e, _ = self.fixture()
        gh.compares[(R, H)] = {"ancestor": False, "merge_base": A, "files": [ART, OTHER]}
        self.assertIn("tested candidate is not an ancestor of HEAD", self.reasons(gh, e))

    def test_candidate_on_base_waits(self):
        # merge_base == R: the candidate is on main. merge_base == B: main never advanced past it, so the candidate
        # already contains the base: that topology is judged by its own rule since kjelly/pilot#348 B (every later
        # change an audited non-execution edit), and HEAD's import of OTHER (an internal/ file, no audit) is refused by it.
        for merge_base, reason in ((R, "target reuse requires a candidate branch and an advanced base: the candidate is on the base"),
                                   (B, "the candidate already contains the base; every later change must be an audited "
                                       "non-execution edit: " + OTHER)):
            with self.subTest(merge_base=merge_base[:7]):
                gh, e, _ = self.fixture()
                gh.compares[(R, B)] = {"ancestor": merge_base == R, "merge_base": merge_base, "files": [OTHER]}
                self.assertIn(reason, self.reasons(gh, e))

    def test_missing_live_base_name_waits(self):
        gh, e, _ = self.fixture()
        del gh.v["baseRefName"]
        self.assertIn("Live base branch name unavailable", self.reasons(gh, e))

    def test_untyped_base_manifest_cannot_be_weakened_from_pr(self):
        gh, e, _ = self.fixture()
        manifest = json.loads(gh.files[(MANIFEST, B)])
        del manifest["required_evidence"][0]["kind"]
        gh.files[(MANIFEST, B)] = json.dumps(manifest).encode()
        gh.files[(MANIFEST, H)] = repo_manifest()
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"])
        self.assertIn("requires kind: target-run", " ".join(r["reasons"]))

    def test_review_carries_only_across_a_pure_base_import(self):
        # Reviewed at the candidate R; HEAD = R + the merge of main (OTHER) + the evidence-only record.
        gh, e, trees = self.fixture()
        reviewed = copy.deepcopy(e)
        reviewed["head_sha"] = R
        reviewed["tests"][0]["sha"] = R
        r = evaluate(REPO, 42, reviewed, client=gh)
        self.assertEqual("MERGE", r["decision"], r["reasons"])
        self.assertEqual("pure-base-import", r["review_reuse"]["method"])
        # Tests stay bound to the reviewed HEAD.
        reviewed["tests"][0]["sha"] = H
        self.assertIn("Test evidence is not bound to the reviewed HEAD: unit", self.reasons(gh, reviewed))
        # A PR-side edit after the review is not a base import: the review is stale.
        reviewed["tests"][0]["sha"] = R
        trees[H][APP] = blob(9)
        reason = self.reasons(gh, reviewed)
        self.assertIn("Stale review evidence: reviewed HEAD/Base does not cover GitHub HEAD", reason)
        self.assertIn("neither evidence-only nor a pure base import: " + APP, reason)

    def test_missing_or_truncated_tree_waits(self):
        gh, e, _ = self.fixture()
        def fail(*args):
            raise gh_runtime.GitHubError("Complete Git tree unavailable (truncated)")
        gh.tree_entries = fail
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"])
        self.assertIn("truncated", " ".join(r["reasons"]))


class GitTreeAdapterTests(unittest.TestCase):
    def test_live_branch_head_is_resolved_and_malformed_answers_fail_closed(self):
        with mock.patch.object(gh_runtime, "gh_json", return_value={"object": {"type": "commit", "sha": B}}) as call:
            self.assertEqual(B, gh_runtime.branch_head(REPO, "release/main"))
            self.assertIn("release%2Fmain", call.call_args.args[0][-1])
            self.assertIn("Cache-Control: no-cache", call.call_args.args[0])
        for data in ({}, {"object": []}, {"object": {"sha": "main"}},
                     {"object": {"type": "tag", "sha": B}}, []):
            with self.subTest(data=data), mock.patch.object(gh_runtime, "gh_json", return_value=data):
                with self.assertRaises(gh_runtime.GitHubError):
                    gh_runtime.branch_head(REPO, "main")
        for name in ("", None):
            with self.subTest(name=name), mock.patch.object(gh_runtime, "gh_json", return_value={"object": {"type": "commit", "sha": B}}):
                with self.assertRaisesRegex(gh_runtime.GitHubError, "branch name unavailable"):
                    gh_runtime.branch_head(REPO, name)

    def test_compare_needs_the_merge_base_commit_id(self):
        capture = API["compare"]["ahead_evidence_only"]
        run_gh, _ = replay(capture)
        with mock.patch.object(gh_runtime, "run_gh", run_gh):
            got = gh_runtime.compare(REPO, *capture["args"])
        self.assertRegex(got["merge_base"], r"[0-9a-f]{40}\Z")
        body = json.loads(capture["stdout"])
        body["merge_base_commit"]["sha"] = "main"
        run_gh, _ = replay(dict(capture, stdout=json.dumps(body)))
        with mock.patch.object(gh_runtime, "run_gh", run_gh):
            with self.assertRaisesRegex(gh_runtime.GitHubError, "Invalid compare response"):
                gh_runtime.compare(REPO, *capture["args"])

    def test_blob_modes_symlinks_and_submodules_are_preserved_without_following(self):
        rows = [{"path": p, "mode": mode, "type": typ, "sha": str(n)*40}
                for p, mode, typ, n in (("x", "100644", "blob", 1), ("exe", "100755", "blob", 2),
                                        ("link", "120000", "blob", 3), ("sub", "160000", "commit", 4))]
        data = {"truncated": False, "tree": rows}
        with mock.patch.object(gh_runtime, "gh_json", return_value=data) as call:
            got = gh_runtime.tree_entries(REPO, H)
            self.assertEqual(("120000", "3"*40), got["link"])
            self.assertEqual(("160000", "4"*40), got["sub"])
            self.assertIn(H+"?recursive=1", call.call_args.args[0][-1])

    def test_truncated_malformed_duplicate_and_unknown_mode_trees_fail_closed(self):
        row = {"path": "a", "mode": "100644", "type": "blob", "sha": "1"*40}
        cases = [{"truncated": True, "tree": []}, {"tree": []},
                 {"truncated": False, "tree": [row, row]},
                 {"truncated": False, "tree": [dict(row, mode="040000")]},
                 {"truncated": False, "tree": [dict(row, sha="bad")]},
                 {"truncated": False, "tree": [dict(row, type="commit")]},
                 {"truncated": False, "tree": [dict(row, mode="100664")]}]
        for data in cases:
            with self.subTest(data=data), mock.patch.object(gh_runtime, "gh_json", return_value=data):
                with self.assertRaises(gh_runtime.GitHubError):
                    gh_runtime.tree_entries(REPO, H)


SKILL = ".agents/skills/x/SKILL.md"
OTHER_PLAYBOOK = "playbooks/apply/other.yml"
UNRELATED_REASON = "Another component's playbook: no include, lookup, template or spec of this run names it."


class NonExecutionReuseRemoteTests(unittest.TestCase):
    """kjelly/pilot#304 on the remote gate, under this repository's own manifest."""

    def fixture(self, imported):
        gh = Fake()
        gh.files[(MANIFEST, B)] = repo_manifest()
        gh.files[(ART, H)] = RECORD
        gh.compares[(R, H)] = {"ancestor": True, "merge_base": R, "files": [ART, imported]}
        gh.compares[(B, H)] = {"ancestor": True, "merge_base": B, "files": [ART, APP]}
        gh.compares[(R, B)] = {"ancestor": False, "merge_base": A, "files": [imported]}
        trees = {A: {DEP: blob(1)}, R: {APP: blob(2), DEP: blob(1)},
                 B: {DEP: blob(1), imported: blob(3)},
                 H: {APP: blob(2), DEP: blob(1), imported: blob(3), ART: blob(4)}}
        gh.tree_entries = lambda repo, revision: trees[revision]
        gh.branch_head = lambda repo, name: B
        gh.commit_tree = lambda repo, revision: "e" * 40
        e = sample()
        e["target_validation"] = {"decision": "required", "artifact": ART, "tested_revision": R,
                                  "reason": "Native target chain passed on the candidate; main only brought declared inputs."}
        return gh, e

    def machine(self, gh):
        record = {"schema": "pilot-evidence-record/v1", "outcome": "success",
                  "candidate": {"commit": R, "tree": "e" * 40, "source": "git"},
                  "closure": {"resolution_version": 10, "frozen": True,
                              "files": [{"path": APP, "mode": "100644", "blob": blob(2)[1]}], "patterns": [APP],
                              "unresolved": [{"from": "environment", "ref": "ambient Ansible plugin discovery",
                                              "reason": "external plugin, collection and Python discovery paths are not fingerprinted"}],
                              "external": ["/home/operator/.vault/sandbox.yaml"]}}
        gh.files[(ART, H)] = ("<!-- pilot-evidence-record v1 -->\n```json\n" + json.dumps(record) + "\n```\n").encode()

    def reuse(self, **kw):
        return dict({"head_sha": H, "base_sha": B, "reviewer_confirmed": True, "non_execution_changes": [],
                     "dependency_review": "Reviewed the machine closure and every runtime file main brought in; none is reachable from this run."}, **kw)

    def test_non_execution_import_merges_without_attestation(self):
        for record in ("legacy", "machine"):
            with self.subTest(record=record):
                gh, e = self.fixture(SKILL)
                if record == "machine":
                    self.machine(gh)
                r = evaluate(REPO, 42, e, client=gh)
                self.assertEqual("MERGE", r["decision"], r["reasons"])

    def test_runtime_import_without_attestation_waits(self):
        gh, e = self.fixture(OTHER_PLAYBOOK)
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"], r)
        self.assertIn("base import is not a declared non-execution path: " + OTHER_PLAYBOOK, " ".join(r["reasons"]))

    def test_reviewed_runtime_import_outside_an_incomplete_closure(self):
        gh, e = self.fixture(OTHER_PLAYBOOK)
        self.machine(gh)
        e["target_validation"]["target_reuse"] = self.reuse(
            unrelated_runtime_changes=[{"path": OTHER_PLAYBOOK, "reason": UNRELATED_REASON}])
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("MERGE", r["decision"], r["reasons"])
        e["target_validation"]["target_reuse"] = self.reuse()
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"], r)
        self.assertIn("needs a reviewed unrelated_runtime_changes entry: " + OTHER_PLAYBOOK, " ".join(r["reasons"]))

    def test_rerun_path_import_waits_even_when_explained(self):
        gh, e = self.fixture(OTHER)
        self.machine(gh)
        e["target_validation"]["target_reuse"] = self.reuse(
            unrelated_runtime_changes=[{"path": OTHER, "reason": UNRELATED_REASON}])
        r = evaluate(REPO, 42, e, client=gh)
        self.assertEqual("WAITING", r["decision"], r)
        self.assertIn("always needs a new run (rerun_paths): " + OTHER, " ".join(r["reasons"]))


# --- kjelly/pilot#348 B: a candidate that already contains the base, and a reuse that survives the train's import ----
import os
import subprocess
import tempfile
from pathlib import Path

import review_gate

NEXT_ART = "qa/runs/2026/run.md"
GIT_MANIFEST = {"schema_version": 1, "evidence_only_paths": ["qa/evidence/**"],
                "non_execution_paths": [".agents/**", "docs/**/*.md", "**/*_test.go"],
                "non_execution_exclude": ["docs/verification/**"],
                "required_evidence": [{"id": "e2e-run", "source": "CONTRIBUTING.md#verification", "kind": "target-run",
                                       "artifact_glob": "qa/runs/**/*.md", "required_paths": ["playbooks/**"],
                                       "rerun_paths": ["internal/**", "**/*.go"]}]}
EDIT = {"pkg/a_test.go": "package pkg // re-anchored\n"}
EDIT_WHY = "Test-only edit: the pilot binary is built without _test.go and no target input reads it."
CONTAINS = ("the candidate already contains the base; every later change must be an audited non-execution edit")


class GitClient:
    """The GitHub reads `RemoteContext` and `check_target_validation` make, answered by a real repository."""

    def __init__(self, path):
        self.path = str(path)

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.path, *args], capture_output=True, text=True)
        return p.returncode, p.stdout.strip()

    def out(self, *args):
        rc, text = self.git(*args)
        assert rc == 0, args
        return text

    def branch_head(self, repo, name):
        return self.out("rev-parse", "refs/heads/" + name)

    def merge_base(self, repo, a, b):
        return self.out("merge-base", a, b)

    def compare(self, repo, base, head):
        mb = self.merge_base(repo, base, head)
        files = [f for f in self.out("diff", "--name-only", "--no-renames", mb, head).split("\n") if f]
        return {"files": files, "merge_base": mb, "ancestor": mb == base, "status": "ahead"}

    def tree_entries(self, repo, revision):
        entries = {}
        for line in self.out("ls-tree", "-r", "--full-tree", revision).split("\n"):
            if line:
                meta, path = line.split("\t", 1)
                mode, _, oid = meta.split()
                entries[path] = (mode, oid)
        return entries

    def file_at(self, repo, path, ref):
        rc, text = self.git("show", f"{ref}:{path}")
        return text.encode() if rc == 0 else None

    def commit_tree(self, repo, revision):
        return self.out("rev-parse", revision + "^{tree}")


class RealGitRemoteTests(unittest.TestCase):
    """`check_target_validation` (the merge gate's and pr-ready's verifier) on real topologies."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        self.env = env
        self.client = GitClient(self.path)
        self.git("init", "-q", "-b", "main")
        self.commit({".github/pr-evidence.json": json.dumps(GIT_MANIFEST)}, "manifest")
        self.root = self.rev("HEAD")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.path), *args], check=True, capture_output=True, text=True, env=self.env)

    def rev(self, name):
        return self.client.out("rev-parse", name)

    def commit(self, files, message):
        for name, text in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink() or target.exists():
                target.unlink()
            if isinstance(text, tuple):                       # ("link", target)
                os.symlink(text[1], target)
            else:
                target.write_text(text)
            self.git("add", name)
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.rev("HEAD")

    def contained(self, post=None, *, fork=None, base_files=None):
        """main reaches B, the PR integrates it, the run is taken on the merge (the candidate contains B); `post` is
        committed after the run, then the evidence-only record."""
        self.git("checkout", "-q", "-B", "main", self.root)
        self.fork = self.commit({"src/dependency.go": "package dependency\n", "pkg/a_test.go": "package pkg\n",
                                 "docs/runbooks/x.md": "v1\n", **(fork or {})}, "fork")
        self.git("checkout", "-q", "-B", "fix", self.fork)
        self.commit({"src/app.go": "package app\n"}, "pr work")
        self.git("checkout", "-q", "main")
        self.base = self.commit(base_files or {"docs/runbooks/main1.md": "1\n"}, "advance main")
        self.git("checkout", "-q", "fix")
        self.git("merge", "-q", "main", "-m", "integrate main")
        self.candidate = self.rev("HEAD")
        if post:
            self.commit(post, "after the run")
        self.commit({NEXT_ART: "Tested " + self.candidate + "\n"}, "evidence")

    def reuse(self, *audited, reason=EDIT_WHY, **kw):
        return dict({"head_sha": self.rev("HEAD"), "base_sha": self.base,
                     "reviewer_confirmed": True, "execution_paths": ["src/app.go", "src/dependency.go"],
                     "non_execution_changes": [{"path": p, "reason": reason} for p in audited],
                     "dependency_review": "Reviewed every execution input and its dependencies; the later edits are test files outside the target invocation."}, **kw)

    def check(self, reuse, *, head=None, base=None):
        evidence = {"target_validation": {"decision": "required", "tested_revision": self.candidate, "artifact": NEXT_ART,
                                         "reason": "Native target chain passed on the candidate; its execution content was independently reviewed.",
                                         "target_reuse": reuse}}
        return review_gate.check_target_validation(self.client, REPO, head or self.rev("HEAD"), base or self.rev("main"),
                                                    evidence, base_name="main", integrated_base=True)

    def train(self, files):
        """main moves on after the review and the train merges it into the PR branch."""
        self.git("checkout", "-q", "main")
        self.later = self.commit(files, "main moves on")
        self.git("checkout", "-q", "fix")
        self.git("merge", "-q", "main", "-m", "train: integrate main")

    def assertGap(self, gaps, reason):
        self.assertTrue(gaps, "accepted, expected: " + reason)
        self.assertIn(reason, " ".join(gaps))

    # a candidate that already contains the base
    def test_an_audited_test_edit_after_a_candidate_that_contains_the_base_merges(self):
        self.contained(EDIT)
        gaps, report = self.check(self.reuse("pkg/a_test.go"))
        self.assertEqual([], gaps)
        accepted = report["delta_accepted"][-1]
        self.assertEqual(("reviewed-non-execution-edit", self.base), (accepted["method"], accepted["base"]))

    def test_refusals_carry_their_own_reason_remotely_too(self):
        cases = (
            ("no audit", {"pkg/a_test.go": "package pkg // edited\n"}, [], CONTAINS + ": pkg/a_test.go"),
            ("a Makefile", {"Makefile": "all:\n"}, ["Makefile"], CONTAINS + ": Makefile is not a declared non-execution path"),
            ("a spec", {"docs/verification/y.md": "x\n"}, ["docs/verification/y.md"],
             CONTAINS + ": docs/verification/y.md is not a declared non-execution path"),
            ("a symlink", {"pkg/link_test.go": ("link", "../src/app.go")}, ["pkg/link_test.go"],
             "non-execution audit cannot exempt a symlink or submodule: pkg/link_test.go"),
            ("a scoped blob", {"src/dependency.go": "package dependency // edited\n"}, [],
             "execution input changed, missing or not a regular file: src/dependency.go"))
        for name, post, audited, reason in cases:
            with self.subTest(name):
                self.contained(post)
                gaps, _ = self.check(self.reuse(*audited))
                self.assertGap(gaps, reason)

    # the train's integration
    def test_a_reuse_survives_a_pure_non_execution_train_import_and_the_train_predicts_it(self):
        self.contained(EDIT)
        reuse = self.reuse("pkg/a_test.go")
        before = self.rev("HEAD")
        self.train({".agents/skills/x/SKILL.md": "rule\n", "docs/runbooks/later.md": "steps\n"})
        base_import = self.client.compare(REPO, self.merge_base_before(before), self.later)["files"]
        gaps, report = self.check(reuse)
        self.assertEqual([], gaps)
        accepted = report["delta_accepted"][-1]
        self.assertEqual((before, "reviewed-non-execution-edit"), (accepted["chained_from"], accepted["method"]))
        # What the train predicts before integrating is what the gate decides after it: no Draft.
        manifest = GIT_MANIFEST
        tv = {"decision": "required", "target_reuse": reuse}
        self.assertEqual({"files": [], "rerun": []}, review_gate.train_import_invalidates_record(manifest, tv, base_import))

    def merge_base_before(self, head):
        return self.client.merge_base(REPO, head, self.later)

    def test_a_runtime_train_import_is_refused_and_the_train_predicts_that_too(self):
        self.contained(EDIT)
        reuse = self.reuse("pkg/a_test.go")
        before = self.rev("HEAD")
        self.train({"src/later.go": "package later\n", "docs/runbooks/later.md": "steps\n"})
        base_import = self.client.compare(REPO, self.merge_base_before(before), self.later)["files"]
        gaps, _ = self.check(reuse)
        self.assertGap(gaps, "base import is not a declared non-execution path: src/later.go")
        tv = {"decision": "required", "target_reuse": reuse}
        self.assertEqual({"files": ["src/later.go"], "rerun": ["src/later.go"]},
                         review_gate.train_import_invalidates_record(GIT_MANIFEST, tv, base_import))

    def test_a_reviewed_head_that_is_not_an_ancestor_is_refused_remotely(self):
        self.contained(EDIT)
        self.git("checkout", "-q", "-b", "elsewhere", self.fork)
        other = self.commit({"pkg/other_test.go": "package pkg\n"}, "elsewhere")
        self.git("checkout", "-q", "fix")
        gaps, _ = self.check(self.reuse("pkg/a_test.go", head_sha=other))
        self.assertGap(gaps, "is not an ancestor of this HEAD")


if __name__ == "__main__":
    unittest.main()

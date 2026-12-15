#!/usr/bin/env python3
"""Select conservative PR validation and check every planned job's result.

Only agent skills, the PR-loop runner scripts/pr_loop.py (read only by the
skills job's tests) and accompanying design/evidence Markdown have a fast path.
Everything else (including runtime specs, Go tests, CI and dependencies) is full.
Read the frozen merge's real parents, never an API file listing or moving ref.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ci_reuse", ROOT / "scripts/ci-validation-reuse.py")
reuse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reuse)

HEAVY_JOBS = {
    "test", "go-test-results", "test-ansible-22", "go-test-results-ansible-22",
    "playbook-lint",
    "root-tests", "thanos-retention", "lint", "pilot-mcp-cross", "mcp-remote", "image",
}
ANSIBLE_22_JOBS = frozenset({"test-ansible-22", "go-test-results-ansible-22"})
RESULT_JOBS = HEAVY_JOBS | {"changes", "skills", "ci-receipt"}

# What path_kind gives a reduced profile; cmd/pilot/cmd/ci_impact_test.go reads
# these constants, so a new entry is checked against every heavy job's inputs
# and every Go test that reads the repository without a second list.
SKILL_PREFIXES = (".agents/skills/", ".claude/skills/", ".claude/agents/")
# Exact paths, never prefixes: scripts/pr_loop.py/x.go is a compiled Go package
# directory that go build, vet and test must still see.
SKILL_FILES = frozenset({"scripts/pr_loop.py"})
# Only Markdown below these directories is a documentation change.
DOC_PREFIXES = ("docs/superpowers/plans/", "docs/superpowers/specs/", "docs/evidence/")
# Paths the `skills` job's `make skill-test` can read: a change to none of them skips the step. The list is DERIVED
# and CHECKED, not trusted: scripts/tests/test_ci_impact.py runs .agents/skills/_shared/scripts/skill_suites.py `derive`
# (what every suite's tests import, load or read) and fails when a derived file, subtree or glob is not matched here.
# Every entry below is justified by a derived source:
#   .agents/ .claude/ .codex/  the suites themselves, their symlinked copies (.claude/skills) and `.codex/**` (role prompts).
#   files   exact paths read by name (pr-evidence.json and secret-scan.json by the manifest and secret-scan suites, the
#           evidence-controller image files by the evidence tests, README.md/AGENTS.md/CLAUDE.md/go.mod/Makefile as
#           documents or project markers, the two secret-fixture Go guards); the Go files and `internal/loginprobe`,
#           `capture_p24*`, `write_captures` paths are the files `.github/secret-scan.json` exempts, which the secret-scan
#           suite reads to check each exemption is still needed (a changed exempted file can make an exemption stale).
#   globs   (directory, suffix) pairs for one-level globs: scripts/*.py and internal/freeiparpc/testdata/*.json.
# Reads the derivation reports as `wide` are not followed (a path no suite names): see the test for the ones judged.
# A read of the whole tracked tree (every symlink, every go:embed) cannot be written as a path: this list never sees a file mode or the
# lines of a Go file. Those suites are NOT skipped by `needs_skill_tests`: the skills job runs them for every change as
# part of `make skill-test` or via `make skill-tree-test`, and scripts/tests/test_ci_impact.py makes every `git reads the state of` source classify itself.
SKILL_TEST_TRIGGER_PREFIXES = (".agents/", ".claude/", ".codex/")
SKILL_TEST_TRIGGER_FILES = frozenset({
    "scripts/pr_loop.py", "Makefile", ".github/workflows/ci.yml",
    "scripts/ci-impact.py", "AGENTS.md", "CLAUDE.md",
    "README.md", "go.mod",
    ".github/pr-evidence.json", ".github/secret-scan.json",
    "images/evidence-controller/Dockerfile", "images/evidence-controller/ansible.cfg",
    "images/evidence-controller/launch.py", "images/evidence-controller/probe.py",
    "images/evidence-controller/profile.lock.json",
    "internal/freeipaaccess/testdata/host_show_userclass_rights.json",
    "internal/freeiparpc/fixture_secrets_test.go", "internal/freeiparpc/capture_p24_test.go",
    "internal/freeiparpc/capture_p24_compare_test.go", "internal/freeiparpc/write_captures_test.go",
    "internal/loginprobe/redact_test.go",
})
SKILL_TEST_TRIGGER_GLOBS = (("scripts/", ".py"), ("internal/freeiparpc/testdata/", ".json"))


def needs_skill_tests(paths):
    if not paths:
        return True
    for path in paths:
        parts = PurePosixPath(path).parts
        if (not path or path.startswith("/") or ".." in parts
                or path.startswith(SKILL_TEST_TRIGGER_PREFIXES)
                or path in SKILL_TEST_TRIGGER_FILES):
            return True
        for directory, suffix in SKILL_TEST_TRIGGER_GLOBS:
            name = path[len(directory):]
            if path.startswith(directory) and "/" not in name and name.endswith(suffix):
                return True
    return False


def path_kind(path):
    parts = PurePosixPath(path).parts
    if not path or path.startswith("/") or ".." in parts:
        return "full"
    # No normalization: git prints canonical paths, any other spelling stays full.
    if path.startswith(SKILL_PREFIXES) or path in SKILL_FILES:
        return "skills"
    if path.endswith(".md") and path.startswith(DOC_PREFIXES):
        return "docs"
    return "full"


def classify(paths):
    kinds = {path_kind(path) for path in paths}
    if not kinds or "full" in kinds:
        return "full"
    return "skills" if "skills" in kinds else "docs"


def select(event, env):
    ctx = reuse.context(event, env)
    # No rename inference: both the removed and added paths must be harmless.
    raw = reuse.git("diff", "--name-only", "--no-renames", "-z", ctx["base_sha"], ctx["tested_merge_sha"])
    paths = [path.decode("utf-8", errors="strict") for path in raw.split(b"\0") if path]
    return classify(paths), paths


REUSABLE_JOBS = (HEAVY_JOBS - ANSIBLE_22_JOBS - {"image"}) | {"skills"}


def check_results(needs, profile, evidence_only, receipt_required, ansible_22_required=True,
                  tests_reused="false", image_required=True):
    """Check every job's result against the plan the changes job selected.

    evidence_only: a full validation of the same inputs was reused; nothing heavy runs.
    tests_reused: a push reuses the run of the identical tree; the repository validation
    jobs (REUSABLE_JOBS) are skipped, the image and a required 2.22 lane still run.
    """
    if (profile not in {"full", "skills", "docs"} or evidence_only not in {"true", "false"}
            or tests_reused not in {"true", "false"}):
        raise ValueError("missing or invalid selection outputs")
    if tests_reused == "true" and (profile != "full" or evidence_only == "true" or receipt_required):
        raise ValueError("only a full push validation can reuse the tests of an identical tree")
    if not isinstance(needs, dict) or set(needs) != RESULT_JOBS:
        raise ValueError("result job set differs from the validation contract")
    full = profile == "full" and evidence_only == "false"
    tests_ran = full and tests_reused == "false"
    for name in sorted(RESULT_JOBS):
        expected = "success"
        if name in ANSIBLE_22_JOBS:
            expected = "success" if full and ansible_22_required else "skipped"
        elif name == "image":
            expected = "success" if full and image_required else "skipped"
        elif name == "skills":
            expected = "skipped" if tests_reused == "true" else "success"
        elif name in HEAVY_JOBS:
            expected = "success" if tests_ran else "skipped"
        elif name == "ci-receipt":
            expected = "success" if tests_ran and receipt_required else "skipped"
        if needs[name].get("result") != expected:
            raise ValueError(f"{name}: expected {expected}, got {needs[name].get('result')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-results", action="store_true")
    args = parser.parse_args()
    event = {}
    if args.check_results:
        try:
            receipt = os.environ["RECEIPT_REQUIRED"]
            if receipt not in {"true", "false"}:
                raise ValueError("missing or invalid receipt requirement")
            ansible_22 = os.environ["ANSIBLE_22_REQUIRED"]
            if ansible_22 not in {"true", "false"}:
                raise ValueError("missing or invalid ansible-2.22 requirement")
            image = os.environ["IMAGE_REQUIRED"]
            if image not in {"true", "false"}:
                raise ValueError("missing or invalid image requirement")
            # A run whose changes job did not finish sets no tests_reused output.
            check_results(json.loads(os.environ["NEEDS_JSON"]), os.environ["CI_PROFILE"],
                          os.environ["EVIDENCE_ONLY"], receipt == "true", ansible_22 == "true",
                          os.environ["TESTS_REUSED"] or "false", image == "true")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            print(f"CI validation failed: {exc}", file=sys.stderr)
            return 1
        print("All jobs match the selected CI validation plan.")
        return 0
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
        profile, paths = select(event, os.environ)
        run_skill_tests = needs_skill_tests(paths)
        reason = "all changed paths belong to the narrow allowlist" if profile != "full" else "runtime, shared, unknown or empty changes"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        profile, paths, run_skill_tests, reason = "full", [], True, "unavailable or untrusted PR context/history"
    print(f"profile={profile}")
    print(f"run_skill_tests={'true' if run_skill_tests else 'false'}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            # Do not interpolate filenames (untrusted Markdown) into the summary.
            out.write(f"CI impact selection: **{profile}** ({len(paths)} changed paths; {reason}).\n")
            out.write("Full: all runtime tests and image. Skills: skill tests, layout and YAML checks. "
                      "Docs: layout and YAML checks. Pushes, dispatches, schedules, forks and unknown paths run full CI "
                      "unless the run of the identical inputs is reused.\n")
            if profile != "full":
                out.write("Skipped because the changed inputs are outside runtime/build dependencies: "
                          + ", ".join(sorted(HEAVY_JOBS | {"ci-receipt"})) + ".\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

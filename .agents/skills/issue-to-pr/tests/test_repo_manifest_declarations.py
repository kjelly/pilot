"""The declarations of THIS repository's `.github/pr-evidence.json`, read as the gates read them.

The other suites build their own manifests, so nothing there notices a glob in the real file that
declares a build input non-execution. `internal/spec/testdata/**` is declared because the `internal/spec`
Go tests and the Python harness tests they launch are its only readers; that holds only while no
non-test Go code `go:embed`s it. Each declared path has a counterexample that must stay execution.

The embed scan reads every non-test Go file of the tree through `git grep`, which no changed-path list can name, so the `skills`
job of CI runs this module for every change, with no condition, as `make skill-tree-test` (it is also part of `make skill-test`).
"""
import fnmatch
import json
import posixpath
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import repo_evidence as re_  # noqa: E402

REPO = Path(__file__).resolve().parents[4]
MANIFEST = json.loads((REPO / ".github" / "pr-evidence.json").read_text(encoding="utf-8"))
def context(manifest):
    # `non_execution_path` only matches the manifest's globs; the worktree is never read, so it is not the repository.
    return re_.Context(Path(tempfile.gettempdir()), "0" * 40, manifest, [], [])


EMBED_LINE = re.compile(r"^(?P<path>[^:]+):\d+:\s*//go:embed\s+(?P<spec>.+)$")


def git_lines(*args):
    out = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def embedded_files():
    """Every tracked file a non-test Go source `go:embed`s, as repo-relative paths. Names only: `git grep`
    finds the directives, `git ls-files` lists the candidates, so no file is read here. `fnmatch`'s `*` also
    crosses `/`, which can only flag more files than Go embeds, never fewer."""
    tracked = git_lines("ls-files")
    found = set()
    for line in git_lines("grep", "-n", "go:embed", "--", "*.go", ":!*_test.go"):
        m = EMBED_LINE.match(line)
        if not m:
            continue
        for quoted, bare in re.findall(r'"([^"]+)"|(\S+)', m["spec"]):
            target = posixpath.join(posixpath.dirname(m["path"]), quoted or bare).rstrip("/")
            found.update(f for f in tracked if fnmatch.fnmatchcase(f, target) or f.startswith(target + "/"))
    return found


def declared_embeds(manifest):
    c = context(manifest)
    return sorted(p for p in embedded_files() if c.non_execution_path(p))


class RealManifestDeclarations(unittest.TestCase):
    def test_spec_testdata_is_non_execution(self):
        c = context(MANIFEST)
        for path in ("internal/spec/testdata/wazuh_manager_migrate_test.py",
                     "internal/spec/testdata/native-captures/proc-sampler.syscheckd",
                     "internal/spec/testdata/kadmin-cpw/cpw-ok.stdout",
                     "internal/spec/foo_test.go"):
            self.assertTrue(c.non_execution_path(path), path)

    def test_neighbours_of_the_declaration_stay_execution(self):
        c = context(MANIFEST)
        for path in (
                "internal/spec/parser.go",                                       # compiled into pilot
                "internal/spec/testdata_helper.go",                              # not under the directory
                "internal/factcache/factcachetest/testdata/dump-jsonfile.json",  # go:embed'd by non-test code
                "internal/freeiparpc/testdata/user_find.json",                   # other packages stay undeclared
                "internal/hotfix/testdata/manager-version.txt",
                "playbooks/apply/files/wazuh-manager-migrate.py",
                "playbooks/test/fixtures/dns-fixtures.yml",
                "docs/verification/wazuh-manager-migrate-hotfix.md",             # spec: the reviewer decides
                "internal/spec/testdata/../parser.go"):                          # unsafe path
            self.assertFalse(c.non_execution_path(path), path)

    def test_no_declared_non_execution_path_is_go_embedded(self):
        """The invariant the glob relies on, over every non-test package: a `go:embed` target the manifest
        declares non-execution would be a build input of the pilot binary outside every rerun rule."""
        self.assertIn("internal/factcache/factcachetest/testdata/dump-jsonfile.json", embedded_files(),
                      "the scan no longer sees the one known go:embed of a testdata file: it is not reading the tree")
        self.assertEqual(declared_embeds(MANIFEST), [])

    def test_the_embed_guard_fires_on_the_wider_glob(self):
        """Negative control: the glob this declaration deliberately is not."""
        wider = {**MANIFEST, "non_execution_paths": MANIFEST["non_execution_paths"] + ["internal/**/testdata/**"]}
        self.assertIn("internal/factcache/factcachetest/testdata/dump-jsonfile.json", declared_embeds(wider))

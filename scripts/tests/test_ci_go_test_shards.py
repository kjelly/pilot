"""Fast evidence validation tests; no Go installation required."""
import contextlib
import copy
import errno
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import re
import tempfile
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "ci-go-test-shards.py"
spec = importlib.util.spec_from_file_location("go_shards", SCRIPT)
shards = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shards)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.events = [
            {"Action": "start", "Package": "example/spec"},
            {"Action": "run", "Package": "example/spec", "Test": "TestA"},
            {"Action": "pass", "Package": "example/spec", "Test": "TestA", "Elapsed": 1.25},
            {"Action": "run", "Package": "example/spec", "Test": "TestSkip"},
            {"Action": "output", "Package": "example/spec", "Test": "TestSkip", "Output": "requires isolated topology"},
            {"Action": "skip", "Package": "example/spec", "Test": "TestSkip", "Elapsed": 0},
            {"Action": "pass", "Package": "example/spec", "Elapsed": 1.3},
        ]

    def stream(self, events=None):
        path = self.root / "events.jsonl"
        path.write_text("".join(json.dumps(e) + "\n" for e in (self.events if events is None else events)))
        return path

    def report(self):
        return {"schema_version": 1, "mode": "baseline", "group": "spec", "exit_code": 0,
                "success": True, "wall_seconds": 1.4,
                "identity": {"revision": "a" * 40, "tree": "b" * 40, "dirty": False},
                **shards.events_report(self.stream())}

    def test_skips_and_subtests(self):
        events = self.events[:2] + [
            {"Action": "run", "Package": "example/spec", "Test": "TestA/child"},
            {"Action": "pass", "Package": "example/spec", "Test": "TestA/child", "Elapsed": 0.1},
        ] + self.events[2:]
        report = shards.events_report(self.stream(events))
        self.assertEqual(len(report["tests"]), 3)
        self.assertEqual(report["tests"][-1]["skip_reason"], "requires isolated topology")

    def test_no_test_files(self):
        report = shards.events_report(self.stream([
            {"Action": "start", "Package": "example/cmd"},
            {"Action": "skip", "Package": "example/cmd"},
        ]))
        self.assertEqual(report["tests"], [])

    def test_bad_lifecycles_are_rejected(self):
        bad = [[], self.events[:-1], self.events[:2] + self.events[1:],
               self.events[:2] + self.events[3:], self.events + [self.events[-1]],
               [{**e, "Action": "fail"} if e.get("Test") == "TestA" and e["Action"] == "pass" else e for e in self.events],
               [{**e, "Elapsed": -1} if e["Action"] == "pass" else e for e in self.events],
               [{**e, "Action": "typo"} if e["Action"] == "start" else e for e in self.events]]
        for events in bad:
            with self.subTest(events=events), self.assertRaises(ValueError):
                shards.events_report(self.stream(events))

    def test_broken_json(self):
        for text in ('{}', '{"Action":"start","Action":"skip"}\n', 'null\n', '{"x":NaN}\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                path = self.stream()
                path.write_text(text)
                shards.events_report(path)

    def test_verification_rechecks_stream(self):
        path = self.root / "report.json"
        report = self.report()
        shards.write_json(path, report)
        self.assertEqual(shards.verified_reports([path]), [report])
        report["tests"][0]["elapsed_seconds"] = 0
        shards.write_json(path, report)
        with self.assertRaisesRegex(ValueError, "actual events"):
            shards.verified_reports([path])

    def test_weights_are_measured_and_skip_is_nonzero(self):
        report = self.report()
        values = shards.weights([report])["weights"]["example/spec"]
        self.assertEqual(values, {"TestA": 1250, "TestSkip": 1})
        second = copy.deepcopy(report)
        second["tests"][0]["elapsed_seconds"] = 2.75
        self.assertEqual(shards.weights([report, second])["weights"]["example/spec"]["TestA"], 2000)
        report["identity"]["dirty"] = True
        with self.assertRaisesRegex(ValueError, "clean"):
            shards.weights([report])

    def test_summary_counts_top_level_only(self):
        report = self.report()
        summary = shards.summarize([report])["samples"][0]
        self.assertEqual(summary["top_level_count"], 2)
        self.assertEqual(summary["skips"][0]["name"], "TestSkip")

    def test_failed_child_is_not_hidden_by_report_error(self):
        directory = self.root / "failed"
        with patch.object(shards, "identity", return_value={}), \
                patch.object(shards.subprocess, "run") as run:
            run.return_value.returncode = 7
            code = shards.record(["go", "test", "-race", "-count=1", "-json"], directory, "spec")
        self.assertEqual(code, 7)
        report = shards.read_json(directory / "report.json")
        self.assertFalse(report["success"])
        self.assertEqual(report["exit_code"], 7)

    def test_successful_child_with_missing_events_is_rejected(self):
        with patch.object(shards, "identity", return_value={}), \
                patch.object(shards.subprocess, "run") as run:
            run.return_value.returncode = 0
            code = shards.record(["go", "test", "-race", "-count=1", "-json"], self.root / "empty", "spec")
        self.assertEqual(code, 2)

    def test_baseline_cannot_be_filtered_or_lose_race(self):
        for extra in (["-run=TestA"], ["-skip", "TestA"], ["-short"], ["-list=."]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                shards.record(["go", "test", "-race", "-count=1", "-json", *extra], self.root / "invalid", "spec")
        with patch.dict(shards.os.environ, GOFLAGS="-skip=TestA"), self.assertRaises(ValueError):
            shards.record(["go", "test", "-race", "-count=1", "-json"], self.root / "invalid", "spec")
        with self.assertRaises(ValueError):
            shards.record(["go", "test", "-count=1", "-json"], self.root / "invalid", "spec")

    def test_external_suite_filters_are_rejected_before_recording(self):
        command = ["go", "test", "-race", "-count=1", "-json"]
        cases = 0
        for name in ("run", "skip", "short", "bench", "fuzz", "list", "args"):
            for prefix in ("-", "--", "-test.", "--test."):
                for arguments in ([prefix + name + "=value"], [prefix + name, "value"]):
                    for source in ("argv", "GOFLAGS"):
                        for index in (None, 0):
                            cases += 1
                            target = self.root / str(cases)
                            with self.subTest(arguments=arguments, source=source, index=index), \
                                    patch.dict(os.environ, GOFLAGS=" ".join(arguments) if source == "GOFLAGS" else ""), \
                                    patch.object(shards, "identity", return_value={}) as identity, \
                                    patch.object(shards, "prepare") as prepare, \
                                    patch.object(shards.subprocess, "run") as run:
                                with self.assertRaisesRegex(ValueError, "baseline must not filter the full suite"):
                                    shards.record(command + (arguments if source == "argv" else []),
                                                  target, "rest", index)
                                identity.assert_not_called()
                                prepare.assert_not_called()
                                run.assert_not_called()
                                self.assertFalse(target.exists())


class PartitionTests(unittest.TestCase):
    def test_lpt_complete_deterministic_and_new_tests(self):
        names = ["TestA", "TestB", "TestC", "ExampleAnswer", "FuzzTiny"]
        measured = {"TestA": 10000, "TestB": 9000, "TestC": 8000, "OldTest": 1}
        plan = shards.partition(names, 2, measured)
        self.assertEqual(plan, shards.partition(list(reversed(names)), 2, measured))
        self.assertEqual(plan["unknown"], ["ExampleAnswer", "FuzzTiny"])
        self.assertEqual(plan["obsolete_weights"], ["OldTest"])
        flat = sum(plan["shards"], [])
        self.assertEqual(sorted(flat), sorted(names))
        self.assertEqual(len(flat), len(set(flat)))
        self.assertEqual(plan["shards"][0], ["ExampleAnswer", "FuzzTiny", "TestA"])
        newer = shards.partition([*names, "TestNew"], 2, measured)
        self.assertIn("TestNew", sum(newer["shards"], []))
        regex = shards.selector(["TestA", "TestAB", "ExampleAnswer", "FuzzTiny"])
        self.assertTrue(shards.re.fullmatch(regex, "TestAB"))
        self.assertIsNone(shards.re.fullmatch(regex, "TestABC"))

    def test_bad_partitions_fail(self):
        for names, count, measured in [([], 1, {}), (["TestA"], 2, {}), (["TestA", "TestA"], 1, {}),
                                       (["TestA"], 0, {}), (["TestMain"], 1, {}), (["TestA/child"], 1, {}),
                                       (["TestA"], 1, {"TestA": 0}), (["TestA"], 1, {"TestA": True}),
                                       (["TestA"], 1, {"TestA": float("nan")})]:
            with self.subTest(names=names, count=count), self.assertRaises(ValueError):
                shards.partition(names, count, measured)

    def test_config_and_generated_matrix_have_one_source(self):
        cfg = shards.load_config()
        entries = shards.matrix(cfg)["include"]
        self.assertEqual(len(entries), sum(g["shards"] for g in cfg["groups"].values()))
        self.assertEqual(len({e["shard"] for e in entries}), len(entries))
        self.assertEqual([e["index"] for e in entries if e["group"] == "spec"], list(range(cfg["groups"]["spec"]["shards"])))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for group, key, value in [("rest", "shards", 2), ("spec", "shards", True),
                                      ("cmd", "package", "example/wrong")]:
                bad = copy.deepcopy(cfg)
                bad["groups"][group][key] = value
                shards.write_json(path, bad)
                with self.assertRaises(ValueError):
                    shards.load_config(path)


class RunGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.config = self.root / "config.json"
        configuration = shards.load_config()
        for group in ("spec", "cmd"):
            configuration["groups"][group]["shards"] = 2
        shards.write_json(self.config, configuration)
        self.weights = self.root / "weights.json"
        self.measured = {shards.PACKAGES["spec"]: {"TestA": 20, "TestB": 10},
                         shards.PACKAGES["cmd"]: {"TestC": 20, "TestD": 10}}
        self.identity = {"revision": "a" * 40, "tree": "b" * 40, "dirty": False, "run_id": "7", "run_attempt": "1",
                         "go_version": "go-test", "platform": "fixture"}
        shards.write_json(self.weights, {"schema_version": 1, "unit": "milliseconds", "sources": [self.identity], "weights": self.measured})
        self.inventory = {"spec": [shards.PACKAGES["spec"]], "cmd": [shards.PACKAGES["cmd"]],
                          "rest": ["example/other"]}
        self.inventory_patch = patch.object(shards, "package_inventory", return_value=self.inventory)
        self.inventory_patch.start()
        self.addCleanup(self.inventory_patch.stop)
        self.entries = shards.matrix(shards.load_config(self.config))["include"]
        for entry in self.entries:
            group = entry["group"]
            directory = self.artifacts / entry["shard"]
            directory.mkdir()
            package = self.inventory[group][0]
            manifest = {"schema_version": 1, "group": group, "packages": [package],
                        "config_hash": shards.file_hash(self.config),
                        "weights_hash": shards.file_hash(self.weights) if group != "rest" else None}
            if group == "rest":
                manifest["shards"] = [None]
                names = []
            else:
                manifest.update(shards.partition(list(self.measured[package]), 2, self.measured[package]))
                names = manifest["shards"][entry["index"]]
                listed = [{"Action": "start", "Package": package}]
                listed += [{"Action": "output", "Package": package, "Output": name + "\n"} for name in manifest["discovered"]]
                listed += [{"Action": "pass", "Package": package, "Elapsed": 0}]
                self.stream(directory / "discovery.jsonl", listed)
            events = [{"Action": "start", "Package": package}]
            for name in names:
                events += [{"Action": "run", "Package": package, "Test": name},
                           {"Action": "pass", "Package": package, "Test": name, "Elapsed": 0.01}]
            events += [{"Action": "pass", "Package": package, "Elapsed": 0.1}]
            self.stream(directory / "events.jsonl", events)
            shards.write_json(directory / "manifest.json", manifest)
            shards.write_json(directory / "report.json", {"schema_version": 1, "mode": "shard", "group": group,
                "shard": entry, "identity": self.identity, "exit_code": 0, "success": True, "wall_seconds": 0.2,
                "manifest_digest": shards.digest(manifest), **shards.events_report(directory / "events.jsonl")})

    def stream(self, path, events):
        path.write_text("".join(json.dumps(e) + "\n" for e in events))

    def verify(self):
        return shards.verify_run(self.artifacts, self.config, self.weights, self.identity)

    def mutate(self, filename, change):
        path = self.artifacts / self.entries[0]["shard"] / filename
        value = shards.read_json(path)
        change(value)
        shards.write_json(path, value)

    def test_all_actual_streams_verify(self):
        self.assertEqual(len(self.verify()["samples"]), 5)

    def test_missing_extra_and_failed_artifact(self):
        shutil.rmtree(self.artifacts / "rest")
        with self.assertRaisesRegex(ValueError, "directory set"):
            self.verify()

    def test_extra_artifact(self):
        (self.artifacts / "unexpected").mkdir()
        with self.assertRaisesRegex(ValueError, "directory set"):
            self.verify()

    def test_directory_set_rejection_names_what_is_missing(self):
        # Same rejection and exit path as before; the message now says which directories.
        shutil.rmtree(self.artifacts / "rest")
        shutil.rmtree(self.artifacts / "cmd-2-of-2")
        with self.assertRaises(ValueError) as caught:
            self.verify()
        self.assertEqual(str(caught.exception),
                         "artifact directory set does not match the expected matrix: missing cmd-2-of-2, rest")
        shutil.rmtree(self.artifacts)
        with self.assertRaisesRegex(ValueError, "matrix: the artifact directory does not exist"):
            self.verify()

    def test_directory_set_rejection_counts_unexpected_and_names_non_directories(self):
        hostile = self.artifacts / "evil\n::error::injected"
        hostile.mkdir()
        (self.artifacts / "stale").mkdir()
        with self.assertRaises(ValueError) as caught:
            self.verify()
        self.assertEqual(str(caught.exception),
                         "artifact directory set does not match the expected matrix: 2 unexpected")
        hostile.rmdir()
        (self.artifacts / "stale").rmdir()
        shutil.rmtree(self.artifacts / "rest")
        (self.artifacts / "rest").write_text("a file")
        with self.assertRaisesRegex(ValueError, "matrix: not a directory: rest$"):
            self.verify()

    def run_verify_cli(self, downloaded, prefix):
        output = self.root / "summary.json"
        out, err = io.StringIO(), io.StringIO()
        with patch.object(shards, "identity", return_value=self.identity), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shards.main(["verify-run", str(downloaded), "--config", str(self.config), "--weights", str(self.weights),
                                "--artifact-prefix", prefix, "--output", str(output)])
        self.assertFalse(output.exists(), "a rejected run must not write a summary")
        self.assertEqual(out.getvalue(), "")
        return code, err.getvalue()

    def test_partial_rerun_download_is_still_rejected_and_now_names_the_missing_shards(self):
        # The attempt-2 download of the issue's partial rerun: the attempt-scoped
        # pattern fetches only the one shard that was re-run.
        downloaded = self.root / "downloaded"
        downloaded.mkdir()
        shutil.copytree(self.artifacts / "spec-2-of-2", downloaded / "go-shard-2-spec-2-of-2")
        code, message = self.run_verify_cli(downloaded, "go-shard-2-")
        self.assertEqual(code, 2)
        self.assertEqual(message, "Go CI evidence rejected: artifact directory set does not match the expected matrix: "
                                  "missing go-shard-2-cmd-1-of-2, go-shard-2-cmd-2-of-2, go-shard-2-rest, go-shard-2-spec-1-of-2\n")

    def test_verify_cli_never_echoes_a_downloaded_name(self):
        downloaded = self.root / "downloaded"
        downloaded.mkdir()
        (downloaded / "evil\n::error::injected").mkdir()
        code, message = self.run_verify_cli(downloaded, "go-shard-2-")
        self.assertEqual(code, 2)
        self.assertNotIn("injected", message)
        self.assertEqual(len(message.splitlines()), 1)
        self.assertTrue(message.startswith("Go CI evidence rejected: artifact directory set does not match the expected matrix: missing "))
        self.assertTrue(message.endswith("; 1 unexpected\n"))

    def test_compare_rejects_a_partial_set_with_the_same_detail(self):
        shutil.rmtree(self.artifacts / "rest")
        with self.assertRaisesRegex(ValueError, "directory set does not match the expected matrix: missing rest$"):
            shards.compare(self.artifacts, [], self.config, self.weights, self.identity)

    def test_github_artifact_prefix(self):
        for entry in self.entries:
            source = self.artifacts / entry["shard"]
            source.rename(self.artifacts / ("go-shard-1-" + entry["shard"]))
        self.assertEqual(len(shards.verify_run(self.artifacts, self.config, self.weights, self.identity, "go-shard-1-")["samples"]), 5)

    def test_new_attempt_cannot_reuse_old_artifacts(self):
        with self.assertRaisesRegex(ValueError, "directory set"):
            shards.verify_run(self.artifacts, self.config, self.weights, self.identity, "go-shard-2-")

    def test_incomplete_weights_source(self):
        value = shards.read_json(self.weights)
        value["sources"][0].pop("tree")
        shards.write_json(self.weights, value)
        with self.assertRaisesRegex(ValueError, "candidate"):
            shards.load_weights(self.weights)

    def test_run_attempt_mixing(self):
        self.mutate("report.json", lambda r: r["identity"].update(run_attempt="2"))
        with self.assertRaisesRegex(ValueError, "identity"):
            self.verify()

    def test_failure_cannot_be_labeled_success(self):
        self.mutate("report.json", lambda r: r.update(exit_code=1))
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            self.verify()

    def test_selector_mismatch(self):
        self.mutate("manifest.json", lambda m: m["shards"][0].append("TestMissing"))
        path = self.artifacts / self.entries[0]["shard"]
        report = shards.read_json(path / "report.json")
        report["manifest_digest"] = shards.digest(shards.read_json(path / "manifest.json"))
        shards.write_json(path / "report.json", report)
        with self.assertRaisesRegex(ValueError, "selected shard"):
            self.verify()

    def test_discovery_is_independently_rechecked(self):
        path = self.artifacts / self.entries[0]["shard"] / "discovery.jsonl"
        path.write_text(path.read_text().replace("TestB", "TestOther"))
        with self.assertRaisesRegex(ValueError, "actual discovery"):
            self.verify()

    def test_new_module_package_cannot_be_omitted(self):
        self.inventory["rest"].append("example/new")
        with self.assertRaisesRegex(ValueError, "module inventory"):
            self.verify()

    def test_weights_cannot_drift(self):
        value = shards.read_json(self.weights)
        value["weights"][shards.PACKAGES["spec"]]["TestA"] = 1000
        shards.write_json(self.weights, value)
        with self.assertRaisesRegex(ValueError, "weights"):
            self.verify()

    def controls(self):
        paths = []
        for group in ("spec", "cmd"):
            directory = self.root / ("control-" + group)
            directory.mkdir()
            package = shards.PACKAGES[group]
            events = [{"Action": "start", "Package": package}]
            for name in sorted(self.measured[package]):
                events.extend([{"Action": "run", "Package": package, "Test": name},
                               {"Action": "pass", "Package": package, "Test": name, "Elapsed": 0.1}])
            events.append({"Action": "pass", "Package": package, "Elapsed": 0.3})
            self.stream(directory / "events.jsonl", events)
            path = directory / "report.json"
            shards.write_json(path, {"schema_version": 1, "mode": "baseline", "group": group,
                "identity": self.identity, "exit_code": 0, "success": True, "wall_seconds": 0.4,
                **shards.events_report(directory / "events.jsonl")})
            paths.append(path)
        return paths

    def test_same_candidate_full_comparison(self):
        result = shards.compare(self.artifacts, self.controls(), self.config, self.weights, self.identity)
        self.assertEqual({row["group"] for row in result["comparisons"]}, {"cmd", "spec"})
        self.assertEqual(result["comparisons"][0]["speedup"], 2)

    def test_comparison_rejects_old_candidate(self):
        paths = self.controls()
        value = shards.read_json(paths[0])
        value["identity"]["tree"] = "c" * 40
        shards.write_json(paths[0], value)
        with self.assertRaisesRegex(ValueError, "another candidate"):
            shards.compare(self.artifacts, paths, self.config, self.weights, self.identity)

    def test_comparison_rejects_missing_test_even_with_matching_summary(self):
        paths = self.controls()
        stream = paths[0].parent / "events.jsonl"
        events = [json.loads(line) for line in stream.read_text().splitlines()]
        events = [event for event in events if event.get("Test") != "TestB"]
        self.stream(stream, events)
        value = shards.read_json(paths[0])
        value.update(shards.events_report(stream))
        shards.write_json(paths[0], value)
        with self.assertRaisesRegex(ValueError, "verdict or skip mismatch"):
            shards.compare(self.artifacts, paths, self.config, self.weights, self.identity)


# Real captures of GET /repos/<repo>/actions/runs/<id>/artifacts (`gh api --paginate
# --slurp`), reduced to the two fields rerun_diagnosis reads: a complete attempt 1, a
# full rerun (attempt 3) and a partial rerun (attempt 2). Only the buildx artifact name
# was neutralised (it carries the repository and a build id); the shape is kept.
REAL_COMPLETE_ATTEMPT_1 = [{"total_count": 8, "artifacts": [
    {"name": "owner~repo~ABCDEF.dockerbuild", "expired": False},
    {"name": "go-shards-summary-1", "expired": False},
    {"name": "ci-validation-1", "expired": False},
    {"name": "go-shard-1-spec-1-of-2", "expired": False},
    {"name": "go-shard-1-spec-2-of-2", "expired": False},
    {"name": "go-shard-1-cmd-2-of-2", "expired": False},
    {"name": "go-shard-1-cmd-1-of-2", "expired": False},
    {"name": "go-shard-1-rest", "expired": False}]}]
REAL_FULL_RERUN_ATTEMPT_3 = [{"total_count": 8, "artifacts": [
    {"name": "owner~repo~GHIJKL.dockerbuild", "expired": False},
    {"name": "ci-validation-3", "expired": False},
    {"name": "go-shards-summary-3", "expired": False},
    {"name": "go-shard-3-spec-2-of-2", "expired": False},
    {"name": "go-shard-3-cmd-1-of-2", "expired": False},
    {"name": "go-shard-3-spec-1-of-2", "expired": False},
    {"name": "go-shard-3-cmd-2-of-2", "expired": False},
    {"name": "go-shard-3-rest", "expired": False}]}]
# A real partial rerun, read at attempt 2: all five shards were carried over from
# attempt 1 (the shard jobs were not re-run), only the later jobs ran again (the
# ci-validation-2 and buildx artifacts). It is the listing a re-run of go-test-results
# alone would face.
REAL_PARTIAL_RERUN_ATTEMPT_2 = [{"total_count": 8, "artifacts": [
    {"name": "ci-validation-2", "expired": False},
    {"name": "owner~repo~MNOPQR.dockerbuild", "expired": False},
    {"name": "go-shards-summary-1", "expired": False},
    {"name": "go-shard-1-cmd-2-of-2", "expired": False},
    {"name": "go-shard-1-spec-1-of-2", "expired": False},
    {"name": "go-shard-1-spec-2-of-2", "expired": False},
    {"name": "go-shard-1-rest", "expired": False},
    {"name": "go-shard-1-cmd-1-of-2", "expired": False}]}]
# DERIVED, not a capture (that run's artifacts expired before they could be listed): the
# mixed case of the issue, taken from the issue text and the run's job logs. Attempt 1
# failed in shard spec-2-of-2, "Re-run failed jobs" re-ran only that shard, so four
# shards are stale at attempt 1 and spec-2-of-2 has its attempt-2 artifact.
ISSUE_PARTIAL_RERUN = ("go-shard-1-cmd-1-of-2", "go-shard-1-cmd-2-of-2", "go-shard-1-rest",
                       "go-shard-1-spec-1-of-2", "go-shard-2-spec-2-of-2")
EVERY_SHARD = ("spec-1-of-2", "spec-2-of-2", "cmd-1-of-2", "cmd-2-of-2", "rest")
ALL_STALE_ANNOTATION = ('::error title=Partial rerun::partial rerun: shards spec-1-of-2,spec-2-of-2,cmd-1-of-2,cmd-2-of-2,rest '
                        'only have attempt 1 artifacts; use "Re-run all jobs" (gh run rerun 4242 without --failed) or push a new commit')
PARTIAL_ANNOTATION = ('::error title=Partial rerun::partial rerun: shards spec-1-of-2,cmd-1-of-2,cmd-2-of-2,rest '
                      'only have attempt 1 artifacts; use "Re-run all jobs" (gh run rerun 4242 without --failed) or push a new commit')


def listing(*names, expired=(), total=None):
    artifacts = [{"name": name, "expired": name in expired} for name in names]
    return [{"total_count": len(artifacts) if total is None else total, "artifacts": artifacts}]


class RerunDiagnosisBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # A fixed 2+2+1 matrix, so the inline names do not depend on the repository's current config.
        self.config = self.root / "config.json"
        configuration = shards.load_config()
        for group in ("spec", "cmd"):
            configuration["groups"][group]["shards"] = 2
        shards.write_json(self.config, configuration)
        self.entries = shards.matrix(shards.load_config(self.config))["include"]


class RerunDiagnosisTests(RerunDiagnosisBase):
    def diagnose(self, pages, attempt):
        return shards.rerun_diagnosis(self.entries, attempt, pages)

    def test_matrix_under_test(self):
        self.assertEqual([e["shard"] for e in self.entries], list(EVERY_SHARD))

    def test_real_partial_rerun_capture_names_all_five_stale_shards(self):
        names = [a["name"] for page in REAL_PARTIAL_RERUN_ATTEMPT_2 for a in page["artifacts"]]
        self.assertFalse([n for n in names if n.startswith("go-shard-2-")], "the capture must be a run whose shards were carried over")
        diagnosis = self.diagnose(REAL_PARTIAL_RERUN_ATTEMPT_2, 2)
        self.assertEqual(diagnosis, {"reason": "partial-rerun", "stale": {1: list(EVERY_SHARD)}})
        self.assertEqual(shards.rerun_annotation(diagnosis, 2, "4242"), ALL_STALE_ANNOTATION)

    def test_the_issues_partial_rerun_is_named(self):
        diagnosis = self.diagnose(listing(*ISSUE_PARTIAL_RERUN), 2)
        self.assertEqual(diagnosis, {"reason": "partial-rerun", "stale": {1: ["spec-1-of-2", "cmd-1-of-2", "cmd-2-of-2", "rest"]}})
        self.assertEqual(shards.rerun_annotation(diagnosis, 2, "4242"), PARTIAL_ANNOTATION)

    def test_rerunning_the_result_job_alone_leaves_every_shard_stale(self):
        names = ["go-shard-1-" + shard for shard in EVERY_SHARD] + ["go-shards-summary-1", "ci-validation-1"]
        self.assertEqual(self.diagnose(listing(*names), 2), {"reason": "partial-rerun", "stale": {1: list(EVERY_SHARD)}})

    def test_older_attempts_are_grouped_by_the_highest_one_each_shard_has(self):
        names = ("go-shard-1-spec-1-of-2", "go-shard-2-spec-1-of-2", "go-shard-3-spec-2-of-2",
                 "go-shard-1-cmd-1-of-2", "go-shard-2-cmd-2-of-2", "go-shard-3-rest")
        diagnosis = self.diagnose(listing(*names), 3)
        # spec-1 has attempts 1 and 2: it is stale at 2, not at 1.
        self.assertEqual(diagnosis, {"reason": "partial-rerun", "stale": {1: ["cmd-1-of-2"], 2: ["spec-1-of-2", "cmd-2-of-2"]}})
        self.assertEqual(shards.rerun_annotation(diagnosis, 3, "4242"),
                         '::error title=Partial rerun::partial rerun: shards cmd-1-of-2 only have attempt 1 artifacts; '
                         'shards spec-1-of-2,cmd-2-of-2 only have attempt 2 artifacts; '
                         'use "Re-run all jobs" (gh run rerun 4242 without --failed) or push a new commit')

    def test_a_listing_split_over_pages_is_collected(self):
        artifacts = listing(*ISSUE_PARTIAL_RERUN)[0]["artifacts"]
        pages = [{"total_count": 5, "artifacts": artifacts[:3]}, {"total_count": 5, "artifacts": artifacts[3:]}]
        self.assertEqual(self.diagnose(pages, 2)["reason"], "partial-rerun")

    def test_real_complete_first_attempt_makes_no_claim(self):
        diagnosis = self.diagnose(REAL_COMPLETE_ATTEMPT_1, 1)
        self.assertEqual(diagnosis, {"reason": "first-attempt"})
        self.assertTrue(shards.rerun_annotation(diagnosis, 1, "4242").startswith("::notice::"))

    def test_real_full_rerun_makes_no_claim(self):
        self.assertIsNone(self.diagnose(REAL_FULL_RERUN_ATTEMPT_3, 3))
        self.assertEqual(shards.rerun_annotation(None, 3, "4242"), "::notice::no partial rerun: every shard has an attempt 3 artifact")

    def test_the_first_attempt_is_never_a_rerun(self):
        self.assertEqual(self.diagnose(listing("go-shard-1-spec-1-of-2"), 1), {"reason": "first-attempt"})

    def test_a_missing_shard_without_any_older_artifact_is_not_claimed(self):
        names = [f"go-shard-2-{shard}" for shard in EVERY_SHARD if shard != "rest"]
        diagnosis = self.diagnose(listing(*names), 2)
        self.assertEqual(diagnosis, {"reason": "no-earlier-artifacts", "shards": ["rest"]})
        self.assertEqual(shards.rerun_annotation(diagnosis, 2, "4242"),
                         "::notice::no partial rerun claimed: shards rest have no attempt 2 artifact and no unexpired "
                         "artifact of an earlier attempt (expired or never uploaded)")

    def test_one_unexplained_shard_withdraws_the_whole_claim(self):
        # spec-1 only has attempt 1, which would be a partial rerun; rest has nothing at all.
        names = ["go-shard-1-spec-1-of-2"] + [f"go-shard-2-{shard}" for shard in EVERY_SHARD[1:-1]]
        self.assertEqual(self.diagnose(listing(*names), 2), {"reason": "no-earlier-artifacts", "shards": ["rest"]})

    def test_expired_older_artifacts_are_not_evidence(self):
        names = ["go-shard-1-spec-1-of-2"] + [f"go-shard-2-{shard}" for shard in EVERY_SHARD[1:]]
        self.assertEqual(self.diagnose(listing(*names, expired=("go-shard-1-spec-1-of-2",)), 2),
                         {"reason": "no-earlier-artifacts", "shards": ["spec-1-of-2"]})
        self.assertEqual(self.diagnose(listing(*names), 2)["reason"], "partial-rerun")

    def test_an_expired_current_attempt_artifact_is_not_present(self):
        names = [f"go-shard-2-{shard}" for shard in EVERY_SHARD] + ["go-shard-1-rest"]
        diagnosis = self.diagnose(listing(*names, expired=("go-shard-2-rest",)), 2)
        self.assertEqual(diagnosis, {"reason": "partial-rerun", "stale": {1: ["rest"]}})

    def test_only_a_later_attempt_is_not_an_earlier_one(self):
        names = [f"go-shard-2-{shard}" for shard in EVERY_SHARD[:-1]] + ["go-shard-3-rest"]
        self.assertEqual(self.diagnose(listing(*names), 2), {"reason": "no-earlier-artifacts", "shards": ["rest"]})

    def test_an_incomplete_listing_supports_no_claim(self):
        first, second = listing(*ISSUE_PARTIAL_RERUN)[0]["artifacts"][:3], listing(*ISSUE_PARTIAL_RERUN)[0]["artifacts"][3:]
        for label, pages in {
                "total_count above what was listed": listing(*ISSUE_PARTIAL_RERUN, total=7),
                "total_count below what was listed": listing(*ISSUE_PARTIAL_RERUN, total=4),
                "pages disagree about the total": [{"total_count": 5, "artifacts": first}, {"total_count": 6, "artifacts": second}],
                "a page is missing": [{"total_count": 5, "artifacts": first}]}.items():
            with self.subTest(label):
                diagnosis = self.diagnose(pages, 2)
                self.assertEqual(diagnosis, {"reason": "incomplete-listing"})
                self.assertTrue(shards.rerun_annotation(diagnosis, 2, "4242").startswith("::notice::"))

    def test_names_that_are_not_exactly_a_shard_artifact_are_ignored(self):
        noise = ("go-shards-summary-1", "ci-validation-1", "owner~repo~ABCDEF.dockerbuild", "go-shard-1-unknown",
                 "go-shard-x-spec-1-of-2", "go-shard-0-spec-1-of-2", "go-shard-01-spec-1-of-2", "go-shard-1-spec-1-of-2-extra",
                 "xgo-shard-1-spec-1-of-2", "go-shards-1-spec-1-of-2", "go-shard-1-spec-1-of-2 ", "go-shard-1-Spec-1-of-2",
                 "go-shard-１-spec-1-of-2", "go-shard-" + "9" * 5000 + "-spec-1-of-2", "go-shard-1-", "go-shard--spec-1-of-2")
        current = [f"go-shard-2-{shard}" for shard in EVERY_SHARD[1:]]
        self.assertEqual(self.diagnose(listing(*noise, *current), 2), {"reason": "no-earlier-artifacts", "shards": ["spec-1-of-2"]})
        self.assertEqual(self.diagnose(listing(*noise, *current, "go-shard-1-spec-1-of-2"), 2),
                         {"reason": "partial-rerun", "stale": {1: ["spec-1-of-2"]}})

    def test_a_name_with_a_line_break_after_a_shard_name_is_not_that_shards_artifact(self):
        # The only go-shard-looking name for `rest` has a line break after it: `match`
        # (or an anchor that tolerates a trailing newline) would count it as attempt 1.
        current = [f"go-shard-2-{shard}" for shard in EVERY_SHARD[:-1]]
        for hostile in ("go-shard-1-rest\nx", "go-shard-1-rest\n", "go-shard-1-rest\n::error::injected"):
            with self.subTest(hostile=hostile):
                self.assertEqual(self.diagnose(listing(*current, hostile), 2), {"reason": "no-earlier-artifacts", "shards": ["rest"]})
        self.assertEqual(self.diagnose(listing(*current, "go-shard-1-rest"), 2), {"reason": "partial-rerun", "stale": {1: ["rest"]}})

    def test_a_crafted_artifact_name_is_never_printed(self):
        hostile = ("go-shard-1-spec-1-of-2\n::error::injected", "::error title=x::injected", "go-shard-1-rest%0A::error::injected",
                   "go-shard-1-spec-1-of-2::warning::injected")
        diagnosis = self.diagnose(listing(*ISSUE_PARTIAL_RERUN, *hostile), 2)
        line = shards.rerun_annotation(diagnosis, 2, "4242")
        self.assertEqual(line, PARTIAL_ANNOTATION)
        self.assertNotIn("injected", repr(diagnosis))
        self.assertEqual(line.count("::error"), 1)
        self.assertNotIn("\n", line)

    def test_the_run_id_is_only_printed_as_digits(self):
        diagnosis = self.diagnose(listing(*ISSUE_PARTIAL_RERUN), 2)
        for run_id in (None, "", "12 34", "4242\n::error::x", "4242; id", "abc", "1" * 21, 4242):
            with self.subTest(run_id=run_id):
                line = shards.rerun_annotation(diagnosis, 2, run_id)
                self.assertIn("(gh run rerun <run-id> without --failed)", line)
        self.assertIn("(gh run rerun 4242 without --failed)", shards.rerun_annotation(diagnosis, 2, "4242"))

    def test_diagnosis_is_pure(self):
        pages = listing(*ISSUE_PARTIAL_RERUN)
        before = copy.deepcopy(pages)
        entries = copy.deepcopy(self.entries)
        with patch("builtins.open", side_effect=AssertionError("rerun_diagnosis must not do I/O")), \
                patch.object(shards.Path, "read_text", side_effect=AssertionError("no I/O")), \
                patch.object(shards.subprocess, "run", side_effect=AssertionError("no processes")):
            first = shards.rerun_diagnosis(entries, 2, pages)
        self.assertEqual(first, shards.rerun_diagnosis(entries, 2, pages))
        self.assertEqual(pages, before)
        self.assertEqual(entries, self.entries)

    def test_malformed_listings_and_attempts_are_rejected(self):
        for pages in ({}, [], "[]", [[]], [{"artifacts": []}], [{"total_count": "0", "artifacts": []}],
                      [{"total_count": True, "artifacts": []}], [{"total_count": 0}], [{"total_count": 0, "artifacts": {}}],
                      [{"total_count": 1, "artifacts": [None]}], [{"total_count": 1, "artifacts": [{"expired": False}]}],
                      [{"total_count": 1, "artifacts": [{"name": 5}]}],
                      [{"total_count": 1, "artifacts": [{"name": "x", "expired": "no"}]}]):
            with self.subTest(pages=pages), self.assertRaises(ValueError):
                self.diagnose(pages, 2)
        for attempt in (0, -1, True, "2", None, 2.0):
            with self.subTest(attempt=attempt), self.assertRaises(ValueError):
                self.diagnose(listing(*ISSUE_PARTIAL_RERUN), attempt)

    def test_an_empty_listing_is_a_listing_with_nothing_to_blame(self):
        self.assertEqual(self.diagnose(listing(), 2), {"reason": "no-earlier-artifacts", "shards": list(EVERY_SHARD)})


class ExplainRerunCliTests(RerunDiagnosisBase):
    def explain(self, content, *argv, env=None):
        path = self.root / "artifacts.json"
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        environ = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        environ.update({"GITHUB_RUN_ID": "4242"} if env is None else env)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, environ, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shards.main(["explain-rerun", "--artifacts", str(path), "--config", str(self.config), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_partial_rerun_prints_one_error_annotation_and_exits_zero(self):
        self.assertEqual(self.explain(listing(*ISSUE_PARTIAL_RERUN), "--attempt", "2"), (0, PARTIAL_ANNOTATION + "\n", ""))

    def test_real_partial_rerun_capture_through_the_cli(self):
        self.assertEqual(self.explain(REAL_PARTIAL_RERUN_ATTEMPT_2, "--attempt", "2"), (0, ALL_STALE_ANNOTATION + "\n", ""))

    def test_attempt_defaults_to_the_runs_environment_and_the_flag_wins(self):
        env = {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "2"}
        self.assertEqual(self.explain(listing(*ISSUE_PARTIAL_RERUN), env=env), (0, PARTIAL_ANNOTATION + "\n", ""))
        code, out, _ = self.explain(listing(*ISSUE_PARTIAL_RERUN), "--attempt", "1", env=env)
        self.assertEqual((code, out.startswith("::notice::")), (0, True))

    def test_without_a_usable_run_id_the_remedy_stays_generic(self):
        for env in ({}, {"GITHUB_RUN_ID": "4242; touch x"}):
            with self.subTest(env=env):
                code, out, _ = self.explain(listing(*ISSUE_PARTIAL_RERUN), "--attempt", "2", env=env)
                self.assertEqual(code, 0)
                self.assertEqual(out, PARTIAL_ANNOTATION.replace("gh run rerun 4242", "gh run rerun <run-id>") + "\n")

    def test_no_claim_is_a_notice_never_an_error(self):
        for pages, attempt in ((REAL_COMPLETE_ATTEMPT_1, "1"), (REAL_FULL_RERUN_ATTEMPT_3, "3"),
                               (listing(*ISSUE_PARTIAL_RERUN, total=9), "2"),
                               (listing("go-shard-2-spec-2-of-2"), "2"),
                               (listing("go-shard-1-spec-1-of-2", expired=("go-shard-1-spec-1-of-2",)), "2")):
            with self.subTest(attempt=attempt, pages=pages):
                code, out, err = self.explain(pages, "--attempt", attempt)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(len(out.splitlines()), 1)
                self.assertTrue(out.startswith("::notice::"), out)

    def test_unusable_input_exits_two_without_echoing_it(self):
        for content in ("", "not json", "::error::injected", '{"x": 1, "x": 2}', "{}", "[]", '[{"total_count": 1}]', "[NaN]", "[" * 200000):
            with self.subTest(content=content):
                code, out, err = self.explain(content, "--attempt", "2")
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("explain-rerun: "), err)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertNotIn("injected", err)
        for argv, env in (([], {}), (["--attempt", "0"], {}), (["--attempt", "x"], {}), (["--attempt", "2.0"], {}),
                          ([], {"GITHUB_RUN_ATTEMPT": "abc"})):
            with self.subTest(argv=argv, env=env):
                code, out, err = self.explain(listing(*ISSUE_PARTIAL_RERUN), *argv, env=env)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("invalid run attempt", err)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(shards.main(["explain-rerun", "--artifacts", str(self.root / "missing.json"),
                                          "--attempt", "2", "--config", str(self.config)]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(err.getvalue().startswith("explain-rerun: "))

    def test_a_hostile_key_reaches_the_log_only_as_one_sanitized_line(self):
        # The duplicate-key message carries the key itself, so it is echoed: sanitised to one
        # line that cannot start a workflow command. (The loop above asserts nothing is echoed.)
        content = '{"a\\n::error::hostile": 1, "a\\n::error::hostile": 2}'
        code, out, err = self.explain(content, "--attempt", "2")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "explain-rerun: duplicate JSON key: a?::error::hostile\n")
        self.assertFalse([line for line in err.splitlines() if line.startswith("::")])

    def test_it_never_runs_the_verification_and_takes_no_artifact_directory(self):
        with patch.object(shards, "verify_run", side_effect=AssertionError("explain-rerun must not verify")), \
                patch.object(shards, "verified_reports", side_effect=AssertionError("explain-rerun reads no reports")), \
                patch.object(shards, "package_inventory", side_effect=AssertionError("no module inventory")):
            self.assertEqual(self.explain(listing(*ISSUE_PARTIAL_RERUN), "--attempt", "2")[0], 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            shards.main(["explain-rerun", "--artifacts", str(self.root / "x.json"), str(self.root)])
        self.assertEqual(caught.exception.code, 2)

    def test_default_config_is_the_repositorys_matrix(self):
        names = ["go-shard-1-" + entry["shard"] for entry in shards.matrix(shards.load_config())["include"]]
        path = self.root / "artifacts.json"
        path.write_text(json.dumps(listing(*names)))
        out = io.StringIO()
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "4242"}), contextlib.redirect_stdout(out):
            self.assertEqual(shards.main(["explain-rerun", "--artifacts", str(path), "--attempt", "2"]), 0)
        self.assertTrue(out.getvalue().startswith("::error title=Partial rerun::partial rerun: shards " + ",".join(
            entry["shard"] for entry in shards.matrix(shards.load_config())["include"]) + " only have attempt 1 artifacts"))

    def test_as_a_script(self):
        path = self.root / "artifacts.json"
        environ = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        environ.update(GITHUB_RUN_ID="4242", GITHUB_RUN_ATTEMPT="2")
        for label, pages, annotation in (("derived from the issue", listing(*ISSUE_PARTIAL_RERUN), PARTIAL_ANNOTATION),
                                         ("real capture", REAL_PARTIAL_RERUN_ATTEMPT_2, ALL_STALE_ANNOTATION)):
            with self.subTest(label):
                path.write_text(json.dumps(pages))
                done = subprocess.run([sys.executable, str(SCRIPT), "explain-rerun", "--artifacts", str(path), "--config", str(self.config)],
                                      env=environ, capture_output=True, text=True, cwd=self.root)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, annotation + "\n", ""))


class MakeSelectorTests(unittest.TestCase):
    def test_selector_is_literal_and_empty_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stub = root / "go"
            stub.write_text(f"#!{sys.executable}\nimport os,sys,json\nopen(os.environ['ARGUMENTS'], 'w').write(json.dumps(sys.argv[1:]))\n")
            stub.chmod(0o700)
            env = {k: v for k, v in os.environ.items() if k not in {
                "GO_TEST_RUN_REGEX", "CI_SHARD_INDEX", "MAKEFLAGS", "MFLAGS", "GO_TEST_REPORT_DIR", "GO_TEST_JSON"}}
            env.update(PATH=str(root) + os.pathsep + env["PATH"], ARGUMENTS=str(root / "args"))
            for regex in (None, "^(TestA|TestAB)$", ""):
                with self.subTest(regex=regex):
                    (root / "args").unlink(missing_ok=True)
                    test_env = {**env, **({"GO_TEST_RUN_REGEX": regex} if regex is not None else {})}
                    done = subprocess.run(["make", "--no-print-directory", "test-race", "GO_TEST_PACKAGES=./internal/spec"],
                                          cwd=shards.ROOT, env=test_env, capture_output=True, text=True)
                    if regex == "":
                        self.assertNotEqual(done.returncode, 0)
                        self.assertFalse((root / "args").exists())
                    else:
                        self.assertEqual(done.returncode, 0, done.stderr)
                        args = json.loads((root / "args").read_text())
                        self.assertEqual(args[:5], ["test", "-race", "-count=1", "-timeout", "45m"])
                        self.assertEqual(args[-1], "-run=" + regex if regex else "./internal/spec")


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.run = {"id": 7, "run_attempt": 1, "status": "completed", "event": "pull_request", "conclusion": "success",
                    "created_at": "2026-11-02T00:00:00Z", "updated_at": "2026-11-02T00:10:00Z"}
        self.job = {"id": 10, "run_id": 7, "name": "Go test (spec)", "status": "completed", "conclusion": "success",
                    "created_at": "2026-11-02T00:00:01Z", "started_at": "2026-11-02T00:00:05Z",
                    "completed_at": "2026-11-02T00:08:05Z", "steps": [
                        {"name": "go build", "started_at": "2026-11-02T00:00:20Z", "completed_at": "2026-11-02T00:00:30Z"},
                        {"name": "go test", "started_at": "2026-11-02T00:01:05Z", "completed_at": "2026-11-02T00:08:00Z"}]}

    def test_distinguishes_job_and_step_clocks(self):
        result = shards.job_timings({"jobs": [self.job]}, self.run)
        row = result["jobs"][0]
        self.assertEqual(row["queue_seconds"], 4)
        self.assertEqual(row["before_test_seconds"], 60)
        self.assertEqual(row["build_step_seconds"], 10)
        self.assertEqual(row["test_step_seconds"], 415)
        self.assertEqual(row["after_test_seconds"], 5)
        self.assertEqual(result["workflow_wall_seconds"], 600)
        self.assertEqual(result["known_runner_minutes"], 8)
        self.assertTrue(result["runner_cost_complete"])

    def test_missing_is_not_zero_and_failure_remains_visible(self):
        self.job.update(created_at=None, status="in_progress", completed_at=None, conclusion=None)
        self.run.update(status="in_progress", conclusion=None)
        result = shards.job_timings({"jobs": [self.job]}, self.run)
        self.assertIsNone(result["jobs"][0]["queue_seconds"])
        self.assertIsNone(result["workflow_wall_seconds"])
        self.assertFalse(result["runner_cost_complete"])
        self.assertEqual(result["missing_execution_durations"], [10])
        self.job.update(status="completed", conclusion="failure", completed_at="2026-11-02T00:08:05Z")
        self.assertEqual(shards.job_timings({"jobs": [self.job]}, self.run)["jobs"][0]["conclusion"], "failure")

    def test_invalid_intervals_duplicate_jobs_and_run_mixing(self):
        for jobs in ([self.job, self.job], [{**self.job, "run_id": 8}],
                     [{**self.job, "completed_at": "2025-01-01T00:00:00Z"}], []):
            with self.subTest(jobs=jobs), self.assertRaises(ValueError):
                shards.job_timings({"jobs": jobs}, self.run)
        with self.assertRaisesRegex(ValueError, "pagination"):
            shards.job_timings({"total_count": 2, "jobs": [self.job]}, self.run)

    def test_unallocated_skipped_job_is_not_a_negative_or_zero_duration(self):
        self.job.update(conclusion="skipped", completed_at="2026-11-02T00:00:04Z", steps=[])
        result = shards.job_timings({"jobs": [self.job]}, self.run)
        self.assertIsNone(result["jobs"][0]["execution_seconds"])
        self.assertIsNone(result["jobs"][0]["queue_seconds"])
        self.assertTrue(result["runner_cost_complete"])


# ---- Complete run sets, weights from shard reports, the stale-weights guard, the refresh path (issue #453) ----
#
# Why these exist: the committed weights were measured once, 213 of 752 spec tests (about 63% of
# the measured time) had no weight, partition() costs a test without one at 1000 ms, and weights()
# only took a clean unsharded baseline that no workflow produces, so nothing could refresh them.
# Every run below is written the way `record` leaves it (real partition(), real event streams),
# so the code under test reads real evidence files, not hand-made report dicts.

SPEC = shards.PACKAGES["spec"]
CMD = shards.PACKAGES["cmd"]
SPEC_NAMES = [f"TestSpec{i}" for i in range(9)]
CMD_NAMES = [f"TestCmd{i}" for i in range(6)]
CHECKOUT_CONFIG_HASH, CHECKOUT_WEIGHTS_HASH = "c" * 64, "d" * 64


def run_identity(run_id="100", attempt="1", revision="a" * 40, tree="b" * 40):
    return {"revision": revision, "tree": tree, "dirty": False, "run_id": run_id, "run_attempt": attempt,
            "go_version": "go version go-fixture", "platform": "Linux/fixture",
            "go_environment": {"CGO_ENABLED": "1", "GOARCH": "amd64", "GOEXPERIMENT": "", "GOOS": "linux"},
            "goflags_hash": "0" * 64}


def write_stream(path, events):
    Path(path).write_text("".join(json.dumps(event) + "\n" for event in events))


def write_run(directory, run_id="100", attempt="1", revision="a" * 40, tree="b" * 40, counts=None, names=None,
              elapsed=None, measured=None, config_hash=CHECKOUT_CONFIG_HASH, weights_hash=CHECKOUT_WEIGHTS_HASH, prefix=""):
    """Write the artifact directories of one CI run; return {shard: report.json path}.

    `measured` is what the run was planned with, {package: {test: ms}}: by default every test is
    known. `elapsed` is {test: seconds} (default 1 s). A group with one shard is planned without weights.
    """
    counts = {"spec": 3, "cmd": 2, "rest": 1, **(counts or {})}
    names = {"spec": SPEC_NAMES, "cmd": CMD_NAMES, **(names or {})}
    elapsed = elapsed or {}
    measured = measured or {SPEC: {n: 1000 for n in names["spec"]}, CMD: {n: 1000 for n in names["cmd"]}}
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    identity = run_identity(run_id, attempt, revision, tree)
    reports = {}
    for group in shards.GROUPS:
        total = counts[group]
        package = shards.PACKAGES[group] or "example/other"
        manifest = {"schema_version": 1, "group": group, "packages": [package], "config_hash": config_hash,
                    "weights_hash": weights_hash if group != "rest" and total > 1 else None}
        if group == "rest":
            manifest["shards"] = [None]
        else:
            manifest.update(shards.partition(names[group], total, measured[package] if total > 1 else {}))
        for index in range(total):
            entry = shards.shard_entry(group, index, total)
            target = directory / (prefix + entry["shard"])
            target.mkdir()
            events = [{"Action": "start", "Package": package}]
            for name in ([] if group == "rest" else manifest["shards"][index]):
                events += [{"Action": "run", "Package": package, "Test": name},
                           {"Action": "run", "Package": package, "Test": name + "/child"},
                           {"Action": "pass", "Package": package, "Test": name + "/child", "Elapsed": 0.01},
                           {"Action": "pass", "Package": package, "Test": name, "Elapsed": elapsed.get(name, 1.0)}]
            write_stream(target / "events.jsonl", events + [{"Action": "pass", "Package": package, "Elapsed": 0.5}])
            if group != "rest":
                write_stream(target / "discovery.jsonl", [{"Action": "start", "Package": package}] + [
                    {"Action": "output", "Package": package, "Output": name + "\n"} for name in manifest["discovered"]] +
                    [{"Action": "pass", "Package": package, "Elapsed": 0}])
            shards.write_json(target / "manifest.json", manifest)
            shards.write_json(target / "report.json", {
                "schema_version": 1, "mode": "shard", "group": group, "shard": entry, "identity": identity,
                "command": ["go", "test"], "exit_code": 0, "success": True, "wall_seconds": 1.0,
                "manifest_digest": shards.digest(manifest), **shards.events_report(target / "events.jsonl")})
            reports[entry["shard"]] = target / "report.json"
    return reports


def edit_json(path, change):
    value = shards.read_json(path)
    change(value)
    shards.write_json(path, value)


def edit_manifest(report_path, change):
    """Change a shard's manifest and keep its report's digest in step, as a consistent (not corrupted) artifact."""
    manifest_path = Path(report_path).parent / "manifest.json"
    edit_json(manifest_path, change)
    edit_json(report_path, lambda report: report.update(manifest_digest=shards.digest(shards.read_json(manifest_path))))


def run_set_of(reports, required=shards.WEIGHT_GROUPS):
    return shards.complete_run_set(shards.verified_rows(list(reports.values())), required)


def fail_shard(report_path):
    """Make a shard report what record() leaves for a shard that failed (the keys of a real one: run 47088937739, spec-1-of-2):
    exit code 1, success false, an error, and no tests or packages."""
    def change(report):
        for key in ("tests", "packages"):
            report.pop(key)
        report.update(exit_code=1, success=False, error="package did not succeed: " + (shards.PACKAGES[report["group"]] or "rest"))
    edit_json(report_path, change)


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = shards.main([str(arg) for arg in argv])
    return code, out.getvalue(), err.getvalue()


class CompleteRunSetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reports = write_run(self.root / "run")

    def rows(self):
        return shards.verified_rows(list(self.reports.values()))

    def reason(self, rows, required=shards.WEIGHT_GROUPS):
        with self.assertRaises(ValueError) as caught:
            shards.complete_run_set(rows, required)
        return str(caught.exception)

    def test_a_complete_run_is_accepted_and_described(self):
        run_set = shards.complete_run_set(self.rows(), shards.GROUPS)
        self.assertEqual([(g, info["total"], len(info["reports"])) for g, info in run_set["groups"].items()],
                         [("spec", 3, 3), ("cmd", 2, 2), ("rest", 1, 1)])
        self.assertEqual([r["shard"]["index"] for r in run_set["groups"]["spec"]["reports"]], [0, 1, 2])
        self.assertEqual(run_set["identity"]["run_id"], "100")

    def test_it_does_not_depend_on_the_checkout(self):
        # The point of the split: no HEAD, no current configuration or weights file, no go list.
        with patch.object(shards, "identity", side_effect=AssertionError("reads the checkout")), \
                patch.object(shards, "package_inventory", side_effect=AssertionError("runs go list")), \
                patch.object(shards, "load_config", side_effect=AssertionError("reads the configuration")), \
                patch.object(shards, "load_weights", side_effect=AssertionError("reads the weights file")):
            self.assertEqual(sorted(shards.complete_run_set(self.rows())["groups"]), ["cmd", "rest", "spec"])

    def test_missing_shard(self):
        rows = [row for row in self.rows() if row[0]["shard"]["shard"] != "spec-3-of-3"]
        self.assertEqual(self.reason(rows), "incomplete shard set: 2 of 3 shards of spec")

    def test_a_missing_middle_shard_is_not_a_complete_set_of_two(self):
        rows = [row for row in self.rows() if row[0]["shard"]["shard"] != "spec-2-of-3"]
        self.assertEqual(self.reason(rows), "incomplete shard set: 2 of 3 shards of spec")

    def test_duplicate_shard(self):
        rows = self.rows()
        rows.append(next(row for row in rows if row[0]["shard"]["shard"] == "cmd-1-of-2"))
        self.assertEqual(self.reason(rows), "duplicate shard index in cmd")

    def test_a_group_with_no_shards_at_all(self):
        rows = [row for row in self.rows() if row[0]["group"] != "cmd"]
        self.assertEqual(self.reason(rows), "incomplete run set: no shards of cmd")
        self.assertEqual(sorted(shards.complete_run_set(rows)["groups"]), ["rest", "spec"], "required only when asked for")

    def test_mixed_run_and_attempt(self):
        other = write_run(self.root / "other", run_id="101", counts={"rest": 1})
        mixed_run = self.rows()[:-1] + shards.verified_rows([other["rest"]])
        self.assertEqual(self.reason(mixed_run), "mixed run or attempt in a run set")
        rerun = write_run(self.root / "rerun", attempt="2")
        mixed_attempt = self.rows()[:-1] + shards.verified_rows([rerun["rest"]])
        self.assertEqual(self.reason(mixed_attempt), "mixed run or attempt in a run set")

    def test_mixed_candidate_or_toolchain(self):
        for label, change in {"revision": {"revision": "e" * 40}, "tree": {"tree": "f" * 40},
                              "go version": {"go_version": "go version go-other"},
                              "go environment": {"go_environment": {"GOOS": "plan9"}}}.items():
            rows = self.rows()
            rows[0] = (dict(rows[0][0], identity={**rows[0][0]["identity"], **change}), rows[0][1])
            with self.subTest(label):
                self.assertEqual(self.reason(rows), "mixed candidate or toolchain identity in a run set")

    def test_dirty_candidate(self):
        rows = self.rows()
        rows[0] = (dict(rows[0][0], identity={**rows[0][0]["identity"], "dirty": True}), rows[0][1])
        self.assertEqual(self.reason(rows), "dirty candidate identity in a run set")
        rows[0] = (dict(rows[0][0], identity={k: v for k, v in rows[0][0]["identity"].items() if k != "dirty"}), rows[0][1])
        self.assertEqual(self.reason(rows), "dirty candidate identity in a run set", "an identity that does not say is not clean")

    def test_shards_that_disagree_about_the_partition(self):
        edit_manifest(self.reports["spec-2-of-3"], lambda m: m.update(weights_hash="9" * 64))
        self.assertEqual(self.reason(self.rows()), "shards of spec disagree about the full partition")

    def test_a_partition_that_is_not_the_partition_of_its_own_weights(self):
        for shard in ("spec-1-of-3", "spec-2-of-3", "spec-3-of-3"):
            edit_manifest(self.reports[shard], lambda m: m["totals_ms"].__setitem__(0, m["totals_ms"][0] + 1))
        self.assertEqual(self.reason(self.rows()), "the manifest of spec is not the partition of its own weights")

    def test_weights_that_do_not_add_up_to_the_unknown_list(self):
        # A test claimed unknown is costed at the 1000 ms default on rebuild, whatever else the manifest says.
        def claim_unknown(manifest):
            manifest["weights_ms"]["TestSpec0"] = 5000
            manifest["unknown"] = ["TestSpec0"]
        for shard in ("spec-1-of-3", "spec-2-of-3", "spec-3-of-3"):
            edit_manifest(self.reports[shard], claim_unknown)
        self.assertEqual(self.reason(self.rows()), "the manifest of spec is not the partition of its own weights")

    def test_an_executed_set_that_does_not_cover_the_discovered_tests(self):
        rows = self.rows()
        report = rows[0][0]
        shortened = dict(report, tests=[t for t in report["tests"] if t["name"].split("/")[0] != report["tests"][0]["name"]])
        self.assertEqual(self.reason([(shortened, rows[0][1])] + rows[1:]),
                         "the executed top-level tests of spec do not cover the discovered tests exactly once")

    def test_the_same_test_executed_in_two_shards(self):
        rows = self.rows()
        first, second = rows[0][0], rows[1][0]
        doubled = dict(second, tests=second["tests"] + [t for t in first["tests"] if "/" not in t["name"]][:1])
        self.assertEqual(self.reason([rows[0], (doubled, rows[1][1])] + rows[2:]),
                         "the executed top-level tests of spec do not cover the discovered tests exactly once")

    def test_shards_that_disagree_about_how_many_there_are(self):
        rows = self.rows()
        rows[1] = (dict(rows[1][0], shard=shards.shard_entry("spec", 1, 2)), rows[1][1])
        self.assertEqual(self.reason(rows), "shards of spec disagree about the shard count")

    def test_a_claimed_shard_count_costs_nothing(self):
        rows = self.rows()
        rows[0] = (dict(rows[0][0], shard=shards.shard_entry("spec", 0, 10 ** 12)), rows[0][1])
        rows[1] = (dict(rows[1][0], shard=shards.shard_entry("spec", 1, 10 ** 12)), rows[1][1])
        rows[2] = (dict(rows[2][0], shard=shards.shard_entry("spec", 2, 10 ** 12)), rows[2][1])
        self.assertEqual(self.reason(rows), "incomplete shard set: 3 of 1000000000000 shards of spec")

    def raw_rows(self, reports):
        """The reports and manifests as they lie on disk, without verified_rows' own checks."""
        return [(shards.read_json(path), shards.read_json(path.parent / "manifest.json")) for path in reports.values()]

    def test_malformed_reports(self):
        rows = self.rows()
        for label, bad in {
            "a baseline report": (dict(rows[0][0], mode="baseline"), rows[0][1]),
            "no manifest": (rows[0][0], None),
            "a shard index that is a bool": (dict(rows[0][0], shard={**rows[0][0]["shard"], "index": False}), rows[0][1]),
            "an index outside the shards": (dict(rows[0][0], shard={**rows[0][0]["shard"], "index": 3}), rows[0][1]),
            "a shard name that is not the entry's": (dict(rows[0][0], shard={**rows[0][0]["shard"], "shard": "spec-9-of-3"}), rows[0][1]),
            "an unknown group": (dict(rows[0][0], group="other", shard={**rows[0][0]["shard"], "group": "other"}), rows[0][1]),
            "no identity": ({k: v for k, v in rows[0][0].items() if k != "identity"}, rows[0][1]),
        }.items():
            with self.subTest(label):
                self.assertEqual(self.reason([bad] + rows[1:]), "run set holds something other than a well-formed shard report with its manifest")

    def test_malformed_manifests(self):
        malformed, not_its_own = "the manifest of spec is malformed", "the manifest of spec is not the partition of its own weights"
        for label, change, message in (
                ("no weights", lambda m: m.pop("weights_ms"), malformed),
                ("weights that are not a mapping", lambda m: m.update(weights_ms=[]), malformed),
                ("no unknown list", lambda m: m.pop("unknown"), malformed),
                ("obsolete weights that are not names", lambda m: m.update(obsolete_weights=[1]), not_its_own),
                ("obsolete weights that are discovered tests", lambda m: m.update(obsolete_weights=["TestSpec0"]), not_its_own),
                ("another package", lambda m: m.update(packages=["example/other"]), "the manifest of spec does not name its fixed package")):
            fresh = write_run(self.root / ("m-" + label.replace(" ", "-")))
            for shard in ("spec-1-of-3", "spec-2-of-3", "spec-3-of-3"):
                edit_manifest(fresh[shard], change)
            with self.subTest(label):
                self.assertEqual(self.reason(self.raw_rows(fresh)), message)

    def test_a_manifest_of_another_group(self):
        for shard in ("cmd-1-of-2", "cmd-2-of-2"):
            edit_manifest(self.reports[shard], lambda m: m.update(group="spec"))
        self.assertEqual(self.reason(self.rows()), "the manifest of cmd belongs to another group")

    def test_the_rest_group_must_have_its_shape(self):
        rows = self.rows()
        rest = next(i for i, row in enumerate(rows) if row[0]["group"] == "rest")
        rows[rest] = (rows[rest][0], dict(rows[rest][1], shards=[["TestX"]]))
        self.assertEqual(self.reason(rows), "invalid rest manifest")

    def test_a_name_read_from_a_download_is_never_echoed(self):
        hostile = "TestEvil\n::error::injected"
        for shard in ("spec-1-of-3", "spec-2-of-3", "spec-3-of-3"):
            edit_manifest(self.reports[shard], lambda m: m["discovered"].__setitem__(0, hostile))
        message = self.reason(self.raw_rows(self.reports))
        self.assertNotIn("injected", message)
        self.assertNotIn("\n", message)

    def test_a_single_shard_group_is_a_complete_set_of_one(self):
        single = write_run(self.root / "single", counts={"spec": 1})
        run_set = run_set_of(single)
        self.assertEqual(run_set["groups"]["spec"]["total"], 1)
        self.assertEqual(run_set["groups"]["spec"]["manifest"]["weights_hash"], None)


class WeightsFromShardSetsTests(unittest.TestCase):
    """AC1: the weights writer takes the shard reports of complete runs, which is what CI produces."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def seconds(self, base):
        return {name: float(base + index) for index, name in enumerate([*SPEC_NAMES, *CMD_NAMES])}

    def paths(self, *runs):
        return [path for reports in runs for path in reports.values()]

    def produce(self, *runs, order=None):
        output = self.root / "weights.json"
        paths = self.paths(*runs)
        code, out, err = cli("weights", "--output", output, *(paths if order is None else order(paths)))
        return code, out, err, output

    def test_a_complete_shard_set_gives_the_weights_of_every_test(self):
        # The same input on the base commit is rejected with "weights require a clean, full baseline";
        # here it is the way the weights are produced.
        run = write_run(self.root / "a", elapsed=self.seconds(10))
        code, out, err, output = self.produce(run)
        self.assertEqual((code, err), (0, ""), err)
        self.assertIn("verified reports", out)
        value = shards.read_json(output)
        self.assertEqual(value["weights"][SPEC], {name: (10 + index) * 1000 for index, name in enumerate(SPEC_NAMES)})
        self.assertEqual(value["weights"][CMD], {name: (19 + index) * 1000 for index, name in enumerate(CMD_NAMES)})
        self.assertEqual(sorted(value["weights"]), sorted([SPEC, CMD]), "the rest group has no weights")
        self.assertEqual(value["sources"], [{k: v for k, v in run_identity().items() if k in shards.PROVENANCE}])
        self.assertEqual(shards.load_weights(output), value["weights"])

    def test_the_weights_cover_what_the_run_planned_so_nothing_is_unknown(self):
        run = write_run(self.root / "a", elapsed=self.seconds(10))
        _, _, _, output = self.produce(run)
        for package, names in ((SPEC, SPEC_NAMES), (CMD, CMD_NAMES)):
            plan = shards.partition(names, 3, shards.load_weights(output)[package])
            self.assertEqual((plan["unknown"], plan["obsolete_weights"]), ([], []))

    def test_the_median_of_several_runs_and_a_test_that_is_in_only_some(self):
        times = {"a": 10.0, "b": 20.0, "c": 90.0}
        runs = []
        for number, (label, seconds) in enumerate(times.items()):
            names = SPEC_NAMES + (["TestSpecNew"] if label != "a" else [])
            elapsed = {**{name: 1.0 for name in names}, "TestSpec0": seconds, "TestSpecNew": 4.0 if label == "b" else 6.0}
            runs.append(write_run(self.root / label, run_id=str(200 + number), names={"spec": names}, elapsed=elapsed,
                                  measured={SPEC: {n: 1000 for n in names}, CMD: {n: 1000 for n in CMD_NAMES}}))
        code, _, err, output = self.produce(*runs)
        self.assertEqual((code, err), (0, ""), err)
        value = shards.read_json(output)["weights"][SPEC]
        self.assertEqual(value["TestSpec0"], 20000, "the median of 10, 20 and 90 seconds")
        self.assertEqual(value["TestSpec1"], 1000)
        self.assertEqual(value["TestSpecNew"], 5000, "the median of the two samples there are")

    def test_one_source_per_run_and_attempt_in_a_stable_order(self):
        runs = [write_run(self.root / str(n), run_id=str(300 + n), revision=str(n) * 40, tree=str(n) * 40) for n in (3, 1, 2)]
        outputs = []
        for label, order in {"as given": None, "reversed": lambda paths: list(reversed(paths)),
                             "sorted by name": lambda paths: sorted(paths, key=str)}.items():
            code, _, err, output = self.produce(*runs, order=order)
            self.assertEqual((code, err), (0, ""), err)
            outputs.append((label, output.read_bytes()))
        self.assertEqual(len({data for _, data in outputs}), 1, "the output must not depend on the order of the reports")
        sources = shards.read_json(self.root / "weights.json")["sources"]
        self.assertEqual([s["run_id"] for s in sources], ["301", "302", "303"])
        shards.load_weights(self.root / "weights.json")

    def test_the_same_reports_given_twice_are_refused_not_counted_twice(self):
        run = write_run(self.root / "a", elapsed=self.seconds(10))
        rows = shards.verified_rows(self.paths(run))
        with self.assertRaisesRegex(ValueError, "duplicate shard index in spec"):
            shards.weights([r for r, _ in rows * 2], [m for _, m in rows * 2])

    def test_baseline_reports_of_one_run_are_one_source(self):
        # A spec baseline and a cmd baseline of the same run used to be two copies of one source.
        identity = run_identity("500")
        reports = []
        for group, package, names in (("spec", SPEC, ["TestA", "TestB"]), ("cmd", CMD, ["TestC"])):
            events = [{"Action": "start", "Package": package}]
            for name in names:
                events += [{"Action": "run", "Package": package, "Test": name}, {"Action": "pass", "Package": package, "Test": name, "Elapsed": 2.0}]
            write_stream(self.root / f"{group}.jsonl", events + [{"Action": "pass", "Package": package, "Elapsed": 3.0}])
            reports.append({"schema_version": 1, "mode": "baseline", "group": group, "identity": identity,
                            **shards.events_report(self.root / f"{group}.jsonl")})
        result = shards.weights(reports)
        self.assertEqual([s["run_id"] for s in result["sources"]], ["500"])
        self.assertEqual(result["weights"][SPEC], {"TestA": 2000, "TestB": 2000})
        path = self.root / "baseline-weights.json"
        shards.write_json(path, result)
        shards.load_weights(path)

    def test_the_rest_group_reports_are_validated_and_ignored(self):
        run = write_run(self.root / "a")
        rows = shards.verified_rows(self.paths(run))
        self.assertEqual(sorted(shards.weights([r for r, _ in rows], [m for _, m in rows])["weights"]), sorted([SPEC, CMD]))

    # Each way a set can be incomplete or inconsistent is refused, with its own reason, and no weights file is written.
    def rejected(self, expected, *runs, select=lambda path: True):
        output = self.root / "never.json"
        code, out, err = cli("weights", "--output", output, *[p for p in self.paths(*runs) if select(p)])
        self.assertEqual((code, out), (2, ""), err)
        self.assertEqual(err, "Go CI evidence rejected: " + expected + "\n")
        self.assertFalse(output.exists())

    def test_a_missing_shard_is_refused(self):
        run = write_run(self.root / "a")
        self.rejected("incomplete shard set: 2 of 3 shards of spec", run, select=lambda p: p.parent.name != "spec-2-of-3")

    def test_a_duplicate_shard_is_refused(self):
        run = write_run(self.root / "a")
        self.rejected("duplicate shard index in cmd", run, {"cmd-2-of-2-again": run["cmd-2-of-2"]})

    def test_shards_of_two_runs_are_not_one_set(self):
        first, second = write_run(self.root / "a", run_id="1"), write_run(self.root / "b", run_id="2")
        # Run 1 supplies spec-1 and all of cmd, run 2 the other two spec shards: neither run is complete.
        mixed = {name: first[name] for name in ("spec-1-of-3", "cmd-1-of-2", "cmd-2-of-2")}
        mixed.update({name: second[name] for name in ("spec-2-of-3", "spec-3-of-3")})
        self.rejected("incomplete shard set: 1 of 3 shards of spec", mixed)

    def test_a_missing_group_is_refused(self):
        run = write_run(self.root / "a")
        self.rejected("incomplete run set: no shards of cmd", run, select=lambda p: not p.parent.name.startswith("cmd"))

    def test_a_dirty_candidate_is_refused(self):
        run = write_run(self.root / "a")
        edit_json(run["cmd-1-of-2"], lambda r: r["identity"].update(dirty=True))
        self.rejected("dirty candidate identity in a run set", run)

    def test_shards_with_different_manifests_are_refused(self):
        run = write_run(self.root / "a")
        edit_manifest(run["spec-3-of-3"], lambda m: m.update(weights_hash="9" * 64))
        self.rejected("shards of spec disagree about the full partition", run)

    def test_a_failed_shard_is_refused(self):
        run = write_run(self.root / "a")
        edit_json(run["spec-2-of-3"], lambda r: r.update(exit_code=1, success=False))
        output = self.root / "never.json"
        code, _, err = cli("weights", "--output", output, *self.paths(run))
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("Go CI evidence rejected: unsuccessful report: "), err)
        self.assertFalse(output.exists())

    def test_events_that_do_not_match_their_report_are_refused(self):
        run = write_run(self.root / "a")
        edit_json(run["spec-1-of-3"], lambda r: r["tests"][0].update(elapsed_seconds=99))
        output = self.root / "never.json"
        code, _, err = cli("weights", "--output", output, *self.paths(run))
        self.assertEqual(code, 2)
        self.assertIn("does not match actual events", err)

    def test_a_shard_report_without_its_manifest_is_still_not_a_baseline(self):
        run = write_run(self.root / "a")
        report = shards.verified_rows([run["spec-1-of-3"]])[0][0]
        with self.assertRaisesRegex(ValueError, "weights require a clean, full baseline"):
            shards.weights([report])
        dirty = dict(report, mode="baseline", identity={**report["identity"], "dirty": True})
        with self.assertRaisesRegex(ValueError, "clean, full baseline"):
            shards.weights([dirty])

    def test_a_hostile_name_cannot_reach_the_weights_file(self):
        run = write_run(self.root / "a")
        rows = shards.verified_rows(self.paths(run))
        row = {"package": SPEC, "name": "TestX\n::error::injected", "elapsed_seconds": 1.0, "runs": 1, "verdict": "pass", "skip_reason": ""}
        reports = [r for r, _ in rows]
        # Through a shard set the run no longer covers its discovered tests ...
        stretched = [dict(reports[0], tests=[*reports[0]["tests"], row])] + reports[1:]
        with self.assertRaises(ValueError) as caught:
            shards.weights(stretched, [m for _, m in rows])
        self.assertNotIn("injected", str(caught.exception))
        # ... and through a baseline the name itself is refused, without being echoed.
        baseline = {"mode": "baseline", "identity": run_identity(), "tests": [row]}
        with self.assertRaisesRegex(ValueError, "^invalid top-level test name$"):
            shards.weights([baseline])

    def test_load_weights_refuses_a_run_listed_twice(self):
        run = write_run(self.root / "a")
        _, _, _, output = self.produce(run)
        value = shards.read_json(output)
        shards.load_weights(output)
        value["sources"].append(dict(value["sources"][0]))
        duplicate = self.root / "dup.json"
        shards.write_json(duplicate, value)
        with self.assertRaisesRegex(ValueError, "same run and attempt more than once"):
            shards.load_weights(duplicate)
        # Another attempt of the same run is another measurement.
        value["sources"][1]["run_attempt"] = "2"
        shards.write_json(duplicate, value)
        self.assertEqual(shards.load_weights(duplicate), value["weights"])

    def test_the_committed_weights_have_one_source_per_run(self):
        sources = shards.read_json(shards.WEIGHTS)["sources"]
        self.assertGreaterEqual(len(sources), shards.REFRESH_MIN_RUNS)
        self.assertEqual(len({(s["run_id"], s["run_attempt"]) for s in sources}), len(sources))
        shards.load_weights(shards.WEIGHTS)


class StaleWeightsGuardTests(unittest.TestCase):
    """The guard: how much measured time ran without a committed weight, as a warning and as a main-only failure."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def stale_run(self, unknown, seconds=None, heavy=None, name="run"):
        """A spec run planned without weights for `unknown` spec tests; every spec test takes `seconds` (the rest 1 s)."""
        elapsed = {n: seconds or 10.0 for n in SPEC_NAMES}
        elapsed.update(heavy or {})
        measured = {SPEC: {n: 1000 for n in SPEC_NAMES if n not in unknown}, CMD: {n: 1000 for n in CMD_NAMES}}
        return write_run(self.root / name, elapsed=elapsed, measured=measured)

    def test_the_numbers_of_a_stale_run(self):
        reports = self.stale_run(["TestSpec0", "TestSpec1"], heavy={"TestSpec0": 130.0})
        stats = shards.freshness(run_set_of(reports))["groups"]
        self.assertEqual(sorted(stats), ["cmd", "spec"])
        spec = stats["spec"]
        self.assertEqual((spec["shards"], spec["tests"], spec["unknown_tests"]), (3, 9, 2))
        self.assertEqual((spec["top_level_seconds"], spec["unknown_seconds"]), (210.0, 140.0))
        self.assertAlmostEqual(spec["unknown_percent"], 66.6667, places=3)
        self.assertEqual(spec["heaviest_unknown"], [{"name": "TestSpec0", "seconds": 130.0}, {"name": "TestSpec1", "seconds": 10.0}])
        manifest = shards.read_json(reports["spec-1-of-3"].parent / "manifest.json")
        self.assertEqual([row["planned_seconds"] for row in spec["per_shard"]], [t / 1000 for t in manifest["totals_ms"]])
        self.assertEqual(sum(row["actual_seconds"] for row in spec["per_shard"]), 210.0, "sub-tests are not counted twice")
        self.assertEqual(sum(row["unknown_seconds"] for row in spec["per_shard"]), 140.0)
        self.assertEqual((stats["cmd"]["unknown_tests"], stats["cmd"]["unknown_seconds"], stats["cmd"]["unknown_percent"]), (0, 0.0, 0.0))

    def test_a_group_with_one_shard_has_no_number(self):
        reports = write_run(self.root / "one", counts={"spec": 1})
        self.assertEqual(sorted(shards.freshness(run_set_of(reports))["groups"]), ["cmd"])

    def test_the_thresholds_are_applied_exactly_at_the_limit(self):
        def stats(unknown, top=100.0, heaviest=()):
            return {"top_level_seconds": top, "unknown_seconds": float(unknown), "heaviest_unknown": [{"name": "TestX", "seconds": s} for s in heaviest]}
        # D4 of kjelly/pilot#553: the failure limit is 15%, compared exactly (14.99 passes, 15.0 fails); 17.5% (spec on main on 2026-12-06)
        # passed while the limit was 20%.
        for unknown, warns, enforces in ((0, False, False), (9, False, False), (9.99, False, False), (10, True, False), (11, True, False),
                                         (14, True, False), (14.99, True, False), (15, True, True), (15.01, True, True), (17.5, True, True),
                                         (20, True, True), (21, True, True), (100, True, True)):
            with self.subTest(unknown=unknown):
                self.assertEqual((shards.freshness_warns(stats(unknown)), shards.unknown_at_least(stats(unknown), shards.ENFORCE_UNKNOWN_PERCENT)),
                                 (warns, enforces))
        self.assertEqual((shards.WARN_UNKNOWN_PERCENT, shards.ENFORCE_UNKNOWN_PERCENT, shards.WARN_UNKNOWN_TEST_SECONDS), (10, 15, 120))
        for seconds, warns in ((119.9, False), (120.0, True), (120.1, True), (500.0, True)):
            with self.subTest(seconds=seconds):
                self.assertEqual(shards.freshness_warns(stats(1, top=1000.0, heaviest=[seconds])), warns)
        self.assertFalse(shards.freshness_warns(stats(0, top=0.0)), "no measured time is not a stale share")
        self.assertFalse(shards.unknown_at_least(stats(0, top=0.0), 15))

    def test_a_single_heavy_test_without_a_weight_warns_by_itself(self):
        # 125 s without a weight among 1600 s of weighted time: 7%, under the share limit, over the per-test limit.
        reports = self.stale_run(["TestSpec0"], seconds=200.0, heavy={"TestSpec0": 125.0})
        stats = shards.freshness(run_set_of(reports))
        self.assertLess(stats["groups"]["spec"]["unknown_percent"], shards.WARN_UNKNOWN_PERCENT)
        lines = shards.freshness_annotations(stats)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("::warning title=Go shard weights are stale::spec: 7.2% of the measured top-level test time"), lines[0])
        self.assertIn("TestSpec0 125 s", lines[0])
        self.assertIn("make ci-go-weights-refresh", lines[0])

    def test_a_fresh_run_has_nothing_to_say(self):
        stats = shards.freshness(run_set_of(self.stale_run([])))
        self.assertEqual(shards.freshness_annotations(stats), [])

    def test_a_name_that_could_start_a_workflow_command_is_refused(self):
        hostile = "TestEvil\n::error::injected"
        run_set = {"groups": {"spec": {"total": 3, "manifest": {"unknown": [hostile], "discovered": [hostile], "totals_ms": [1, 1, 1]},
                                       "reports": [{"tests": [{"name": hostile, "elapsed_seconds": 500.0}]}, {"tests": []}, {"tests": []}]}}}
        with self.assertRaisesRegex(ValueError, "^invalid top-level test name$"):
            shards.freshness(run_set)

    def test_the_warning_lines_are_single_workflow_commands(self):
        stats = shards.freshness(run_set_of(self.stale_run(["TestSpec0", "TestSpec1", "TestSpec2"])))
        lines = shards.freshness_annotations(stats)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].count("\n"), 0)
        self.assertEqual(lines[0].count("::"), 2, "only the command's own two :: markers")
        self.assertTrue(re.fullmatch(r"::warning title=Go shard weights are stale::spec: [0-9.]+% of the measured .*", lines[0]), lines[0])


class VerifiedRunFixture(unittest.TestCase):
    """A scratch directory, a configuration of 3 spec and 2 cmd shards and verify() to run `verify-run` over a run written by
    write_run; it has no tests of its own."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = self.root / "config.json"
        configuration = shards.load_config()
        configuration["groups"]["spec"]["shards"] = 3
        configuration["groups"]["cmd"]["shards"] = 2
        shards.write_json(self.config, configuration)
        self.identity = run_identity("700")
        self.inventory = {"spec": [SPEC], "cmd": [CMD], "rest": ["example/other"]}
        patcher = patch.object(shards, "package_inventory", return_value=self.inventory)
        patcher.start()
        self.addCleanup(patcher.stop)
        identity_patch = patch.object(shards, "identity", return_value=self.identity)
        identity_patch.start()
        self.addCleanup(identity_patch.stop)

    def verify(self, unknown, name="artifacts", seconds=10.0, elapsed=None):
        """Verify a run planned without weights for `unknown` spec tests: (exit code, stdout, stderr, summary path).

        Every spec test takes `seconds` and every cmd test 1 s unless `elapsed` ({test: seconds}) says otherwise."""
        measured = {SPEC: {n: 1000 for n in SPEC_NAMES if n not in unknown}, CMD: {n: 1000 for n in CMD_NAMES}}
        weights = self.root / (name + "-weights.json")
        shards.write_json(weights, {"schema_version": 1, "unit": "milliseconds", "sources": [{k: v for k, v in self.identity.items() if k in shards.PROVENANCE}],
                                    "weights": measured})
        write_run(self.root / name, run_id="700", measured=measured, elapsed={**{n: seconds for n in SPEC_NAMES}, **(elapsed or {})},
                  config_hash=shards.file_hash(self.config), weights_hash=shards.file_hash(weights))
        summary = self.root / (name + "-summary.json")
        code, out, err = cli("verify-run", self.root / name, "--config", self.config, "--weights", weights, "--output", summary)
        return code, out, err, summary


class StaleWeightsGuardCliTests(VerifiedRunFixture):
    """verify-run only warns (every run, PRs included); enforce-freshness is the main-only failure."""

    def test_a_fresh_run_passes_both(self):
        code, out, err, summary = self.verify([])
        self.assertEqual((code, err), (0, ""), err)
        self.assertNotIn("::warning", out)
        self.assertIn("Go spec weights: 0.0% of the measured top-level test time had no committed weight", out)
        self.assertEqual(cli("enforce-freshness", summary), (0, "", ""))

    def test_between_the_limits_it_warns_and_still_passes(self):
        # One of nine equal tests (11.1%) has no weight: over 10%, under 15%.
        code, out, err, summary = self.verify(["TestSpec0"])
        self.assertEqual((code, err), (0, ""))
        warnings = [line for line in out.splitlines() if line.startswith("::warning")]
        self.assertEqual(len(warnings), 1)
        self.assertIn("spec: 11.1%", warnings[0])
        self.assertEqual(cli("enforce-freshness", summary), (0, "", ""))

    def test_a_run_that_is_far_too_stale_still_does_not_fail_verify_run(self):
        # Staleness is not any one run's fault, so verify-run (which PRs run too) never fails for it ...
        code, out, err, summary = self.verify(SPEC_NAMES[:5])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("::warning title=Go shard weights are stale::spec: 55.6%", out)
        # ... only the separate step that main pushes run does, naming the group, share, limit and the refresh command.
        code, out, err = cli("enforce-freshness", summary)
        self.assertEqual(code, 1)
        self.assertIn("spec 55.6%", err)
        self.assertIn("limit 15%", err)
        self.assertIn("make ci-go-weights-refresh", err)
        self.assertEqual(out.count("::error title=Go shard weights are stale::"), 1)
        self.assertNotIn("cmd 0.0%", err)

    def test_the_failure_boundary_through_the_real_summary(self):
        # Two of nine (22.2%) fail; one of nine (11.1%) does not.
        self.assertEqual(cli("enforce-freshness", self.verify(["TestSpec0", "TestSpec1"], name="two")[3])[0], 1)
        self.assertEqual(cli("enforce-freshness", self.verify(["TestSpec0"], name="one")[3])[0], 0)

    def test_the_boundary_is_exact(self):
        summary = self.root / "summary.json"
        # 17.5 is the spec share of 2026-12-06 that the old limit of 20% let through.
        for unknown, want in ((14.0, 0), (14.99, 0), (15.0, 1), (15.01, 1), (17.5, 1), (20.0, 1)):
            shards.write_json(summary, {"freshness": {"groups": {"spec": {"top_level_seconds": 100.0, "unknown_seconds": unknown}}}})
            with self.subTest(unknown=unknown):
                self.assertEqual(cli("enforce-freshness", summary)[0], want)

    def test_a_summary_that_cannot_be_read_fails_closed_with_its_own_exit_code(self):
        summary = self.root / "summary.json"
        for label, value in {"no freshness at all": {"samples": []}, "not an object": [], "no groups": {"freshness": {}},
                             "a number that is a string": {"freshness": {"groups": {"spec": {"top_level_seconds": "100", "unknown_seconds": 1.0}}}},
                             "a bool": {"freshness": {"groups": {"spec": {"top_level_seconds": 100.0, "unknown_seconds": True}}}},
                             "a negative number": {"freshness": {"groups": {"spec": {"top_level_seconds": 100.0, "unknown_seconds": -1.0}}}},
                             "a group that is not an object": {"freshness": {"groups": {"spec": 5}}}}.items():
            shards.write_json(summary, value)
            with self.subTest(label):
                code, out, err = cli("enforce-freshness", summary)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("Go CI evidence rejected: "), err)
        code, out, err = cli("enforce-freshness", self.root / "missing.json")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("Go CI evidence rejected: "))

    def test_no_weighted_group_means_nothing_to_enforce(self):
        summary = self.root / "summary.json"
        shards.write_json(summary, {"freshness": {"groups": {}}})
        self.assertEqual(cli("enforce-freshness", summary), (0, "", ""))

    def test_verify_run_still_rejects_what_it_rejected(self):
        # The guard is added to the same function: an incomplete run is still refused, with the same exit code.
        self.verify([], name="gone")
        shutil.rmtree(self.root / "gone" / "spec-3-of-3")
        code, out, err = cli("verify-run", self.root / "gone", "--config", self.config,
                             "--weights", self.root / "gone-weights.json", "--output", self.root / "never.json")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("missing spec-3-of-3", err)
        self.assertFalse((self.root / "never.json").exists())


# Real captures (2026-12-03) of `gh api repos/kjelly/pilot/actions/workflows/ci.yml/runs?branch=main&event=push&status=completed`,
# reduced to the fields select_runs reads; and of `gh api --paginate --slurp .../actions/runs/47070730250/artifacts`, reduced to
# name and expired. Nothing was changed. The two failures are real runs: 47088937739 is main at the base commit of issue #453,
# whose spec-1-of-2 shard report is unsuccessful (exit code 1, "package did not succeed": the 45m go test timeout), and
# 46733220135 is an older failed main run. Also real, checked against GitHub on 2026-12-03: the `status` query parameter
# matches a run's status OR its conclusion, so `status=success` never lists a failed run and `status=completed` lists both.
REAL_RUN_FIELDS = {"head_repository": {"full_name": "kjelly/pilot"}, "repository": {"full_name": "kjelly/pilot"},
                   "event": "push", "head_branch": "main", "status": "completed", "path": ".github/workflows/ci.yml", "run_attempt": 1}
REAL_RUNS = [{**REAL_RUN_FIELDS, "id": i, "conclusion": c, "head_sha": s, "created_at": t} for i, c, s, t in (
    (47088937739, "failure", "fca418ef9faf978a102f6529f1b5131a294b9483", "2026-12-03T10:43:46Z"),
    (47070730250, "success", "f3831e04d59d4e847b4902d42ec467a190dcb135", "2026-12-03T08:53:52Z"),
    (47033685975, "success", "97ce59276f5423a88cbd3d79db6101051ced334a", "2026-12-03T04:14:01Z"),
    (46806710035, "success", "e09f5c3bbb3e5541492f9f195cd6e6f8f2d49aca", "2026-12-02T04:00:29Z"),
    (46773637723, "success", "07ba81213604185ad1d417668ec0abd00aaaf42f", "2026-12-01T23:51:15Z"),
    (46749755606, "success", "c77384187b7654d7e8faed3388d580e2d31e68c1", "2026-12-01T21:31:14Z"),
    (46733220135, "failure", "fb5758e99448015358e768fb4b49e999ac2d9c6e", "2026-12-01T20:02:48Z"))]
REAL_ARTIFACT_LISTING_47070730250 = [{"total_count": 7, "artifacts": [{"name": name, "expired": False} for name in (
    "kjelly~pilot~K2VYH1.dockerbuild", "go-shards-summary-1", "go-shard-1-spec-1-of-2", "go-shard-1-cmd-2-of-2",
    "go-shard-1-spec-2-of-2", "go-shard-1-cmd-1-of-2", "go-shard-1-rest")]}]


class SelectRunsTests(unittest.TestCase):
    """Only a completed push of this workflow on main of this repository, succeeded or failed, may feed the weights: they decide how everyone's CI is partitioned.

    A failed run is selectable on purpose (fetch_run decides from its artifacts whether it is usable), because the enforce step
    turns a run red exactly when the weights have to be refreshed. Every other gate below is tested for a failed run as well, so
    that accepting failures did not open any of them.
    """

    def select(self, runs, **kwargs):
        return shards.select_runs({"workflow_runs": runs}, **kwargs)

    def test_the_real_listing_gives_the_completed_pushes_newest_first_failures_included(self):
        selected = self.select(REAL_RUNS)
        self.assertEqual([run["id"] for run in selected], [47088937739, 47070730250, 47033685975, 46806710035, 46773637723, 46749755606, 46733220135])
        self.assertEqual(selected[0], {"id": 47088937739, "attempt": 1, "sha": "fca418ef9faf978a102f6529f1b5131a294b9483", "created_at": "2026-12-03T10:43:46Z"})
        self.assertEqual(selected[1], {"id": 47070730250, "attempt": 1, "sha": "f3831e04d59d4e847b4902d42ec467a190dcb135", "created_at": "2026-12-03T08:53:52Z"})

    def test_order_does_not_depend_on_the_listing_order(self):
        self.assertEqual(self.select(list(reversed(REAL_RUNS))), self.select(REAL_RUNS))

    def test_only_narrows_the_choice(self):
        self.assertEqual([r["id"] for r in self.select(REAL_RUNS, only={46749755606, 47033685975})], [47033685975, 46749755606])
        self.assertEqual([r["id"] for r in self.select(REAL_RUNS, only={47088937739})], [47088937739], "a failed run can be asked for by id")
        cancelled = {**REAL_RUNS[0], "conclusion": "cancelled"}
        self.assertEqual(self.select([cancelled], only={47088937739}), [], "a cancelled run stays out even when asked for")
        self.assertEqual(self.select(REAL_RUNS, only=set()), [])

    def test_the_nightly_run_on_main_is_selected_like_a_push(self):
        # Only main's own workflow can schedule a run, so a nightly run is no more an outsider's run than a push.
        nightly = {**REAL_RUNS[1], "event": "schedule"}
        self.assertEqual([r["id"] for r in self.select([nightly])], [nightly["id"]])
        self.assertEqual(self.select([{**nightly, "head_branch": "issue/x"}]), [])

    def test_a_run_an_outsider_can_cause_or_one_that_is_not_over_is_never_selected(self):
        good = REAL_RUNS[1]
        self.assertEqual([r["id"] for r in self.select([good])], [good["id"]], "the control: this entry is selected as it is")
        for label, change in {
            "a pull request": {"event": "pull_request"},
            "a merge group": {"event": "merge_group"},
            "a manual run": {"event": "workflow_dispatch"},
            "another branch": {"head_branch": "issue/453-spec-shard-weights-and-count"},
            "a branch named like main": {"head_branch": "main-x"},
            "a cancellation": {"conclusion": "cancelled"},
            "a run still going": {"status": "in_progress", "conclusion": None},
            "success without being completed": {"status": "queued"},
            "no conclusion": {"conclusion": None},
            "another workflow": {"path": ".github/workflows/release.yml"},
            "a workflow of the same name elsewhere": {"path": "ci.yml"},
            "a fork head": {"head_repository": {"full_name": "someone/pilot"}},
            "a head with no repository": {"head_repository": None},
            "another repository": {"repository": {"full_name": "someone/pilot"}},
            "a sha that is not a commit id": {"head_sha": "main"},
            "an id that is text": {"id": "47070730250"},
            "an id that is a bool": {"id": True},
            "an attempt of zero": {"run_attempt": 0},
            "no creation time": {"created_at": None},
        }.items():
            # Each gate rejects a successful run and, now that failures can be selected, a failed one just the same.
            for conclusion in ("success", "failure"):
                with self.subTest(label, conclusion=conclusion):
                    self.assertEqual(self.select([{**good, "conclusion": conclusion, **change}]), [])
                    if "conclusion" not in change:
                        self.assertEqual([r["id"] for r in self.select([{**good, "conclusion": conclusion}])], [good["id"]], "the paired control")

    def test_a_failed_run_is_selected_like_a_successful_one(self):
        good = REAL_RUNS[1]
        for conclusion in ("success", "failure"):
            with self.subTest(conclusion):
                self.assertEqual(self.select([{**good, "conclusion": conclusion}]),
                                 [{"id": good["id"], "attempt": 1, "sha": good["head_sha"], "created_at": good["created_at"]}])

    def test_only_a_success_or_a_failure_is_a_conclusion_that_counts(self):
        good = REAL_RUNS[1]
        for conclusion in ("cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", "stale", None, "", "Failure", "SUCCESS", 1):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(self.select([{**good, "conclusion": conclusion}]), [])
        for status in ("in_progress", "queued", "waiting", "pending", "requested", None):
            for conclusion in ("success", "failure"):
                with self.subTest(status=status, conclusion=conclusion):
                    self.assertEqual(self.select([{**good, "status": status, "conclusion": conclusion}]), [], "a run that is not completed is never selected")

    def test_the_repository_is_a_parameter_not_an_assumption(self):
        self.assertEqual(self.select(REAL_RUNS, repository="someone/pilot"), [])

    def test_a_run_listed_twice_counts_once_and_a_tie_goes_to_the_larger_id(self):
        a, b = {**REAL_RUNS[1]}, {**REAL_RUNS[2], "created_at": REAL_RUNS[1]["created_at"]}
        self.assertEqual([r["id"] for r in self.select([a, a, b])], [47070730250, 47033685975])

    def test_a_listing_that_is_not_one_is_refused(self):
        for listing in ([], {}, {"workflow_runs": {}}, {"workflow_runs": [1]}, {"workflow_runs": [None]}, "x", None):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                shards.select_runs(listing)


class ShardArtifactNamesTests(unittest.TestCase):
    def test_the_real_listing_gives_the_spec_and_cmd_shards_of_the_attempt(self):
        self.assertEqual(shards.shard_artifact_names(REAL_ARTIFACT_LISTING_47070730250, 1),
                         ["go-shard-1-cmd-1-of-2", "go-shard-1-cmd-2-of-2", "go-shard-1-spec-1-of-2", "go-shard-1-spec-2-of-2"])
        self.assertEqual(shards.shard_artifact_names(REAL_ARTIFACT_LISTING_47070730250, 2), [], "another attempt's artifacts are not this one's")

    def test_an_expired_artifact_is_gone(self):
        pages = [{"total_count": 2, "artifacts": [{"name": "go-shard-1-spec-1-of-3", "expired": True}, {"name": "go-shard-1-spec-2-of-3", "expired": False}]}]
        self.assertEqual(shards.shard_artifact_names(pages, 1), ["go-shard-1-spec-2-of-3"])

    def test_only_names_of_the_exact_shape_are_ever_downloaded(self):
        noise = ["go-shard-1-spec-1-of-3/../../x", "go-shard-1-spec-1-of-3\n::error::x", "go-shard-1-spec-1-of-3 ", "go-shard-1-../spec", "go-shard-1-specs",
                 "go-shard-1-spec-0-of-3", "go-shard-1-spec-1-of-0", "go-shard-1-rest", "go-shard-1-", "go-shard-01-spec-1-of-3", "-n", "../go-shard-1-spec"]
        pages = [{"total_count": len(noise) + 1, "artifacts": [{"name": n, "expired": False} for n in [*noise, "go-shard-1-spec"]]}]
        self.assertEqual(shards.shard_artifact_names(pages, 1), ["go-shard-1-spec"])

    def test_an_incomplete_listing_is_refused(self):
        pages = [{"total_count": 9, "artifacts": REAL_ARTIFACT_LISTING_47070730250[0]["artifacts"]}]
        with self.assertRaisesRegex(ValueError, "incomplete"):
            shards.shard_artifact_names(pages, 1)
        for bad in ([], {}, [{"total_count": 1}], [{"total_count": 1, "artifacts": [{"name": 1}]}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                shards.shard_artifact_names(bad, 1)


FAKE_GH = """#!__PYTHON__
import json, os, shutil, sys, time, urllib.parse
fix = os.environ["FAKE_GH_DIR"]
args = sys.argv[1:]
with open(os.path.join(fix, "calls.log"), "a") as log:
    log.write(json.dumps(args) + "\\n")
behavior = json.load(open(os.path.join(fix, "behavior.json")))
def serve(name):
    path = os.path.join(fix, name)
    if not os.path.exists(path):
        sys.stderr.write("gh: HTTP 404 (" + name + ")\\n")
        sys.exit(1)
    sys.stdout.write(open(path).read())
if args[0] == "api":
    url = args[-1]
    if "/actions/workflows/" in url:
        mode = behavior.get("listing", "ok")
        if mode == "fail":
            sys.stderr.write("gh: HTTP 502: Bad Gateway\\n::error::injected\\n")
            sys.exit(1)
        if mode == "hang":
            time.sleep(60)
        # As GitHub does (checked against the real API): `status` matches a run's status OR its conclusion. The branch and
        # event parameters are deliberately NOT applied, so the tests can show that select_runs does not rely on them.
        wanted = urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("status", [None])[0]
        listing = json.load(open(os.path.join(fix, "runs.json")))
        listing["workflow_runs"] = [run for run in listing["workflow_runs"] if wanted in (None, run.get("status"), run.get("conclusion"))]
        sys.stdout.write(json.dumps(listing))
    else:
        serve("artifacts-" + url.split("/runs/")[1].split("/")[0] + ".json")
elif args[:2] == ["run", "download"]:
    run, name, dest = args[2], args[args.index("-n") + 1], args[args.index("-D") + 1]
    mode = behavior.get("download", {}).get(run, "ok")
    if mode == "fail":
        sys.stderr.write("gh: HTTP 500\\n")
        sys.exit(1)
    if mode == "hang":
        time.sleep(60)
    if mode == "short":
        os.makedirs(dest)
        sys.exit(0)
    source = os.path.join(fix, "dl", run, name)
    if not os.path.isdir(source):
        sys.stderr.write("no artifact matches any of the names or patterns provided\\n")
        sys.exit(1)
    shutil.copytree(source, dest)
else:
    sys.stderr.write("unexpected gh call\\n")
    sys.exit(3)
"""


class FakeGh:
    """A gh that answers from files: the runs listing, each run's artifact listing and downloads; every call is logged."""

    def __init__(self, root):
        self.dir = Path(root) / "gh-fixture"
        (self.dir / "dl").mkdir(parents=True)
        self.bin = Path(root) / "bin"
        self.bin.mkdir()
        self.path = self.bin / "gh"
        self.path.write_text(FAKE_GH.replace("__PYTHON__", sys.executable))
        self.path.chmod(0o755)
        self.runs = []
        self.behavior = {"listing": "ok", "download": {}}

    def sha(self, run_id):
        return f"{run_id:040x}"

    def add(self, run_id, created, attempt=1, artifacts="listed", elapsed=None, belongs_to=None, measured=None, test_names=None, failed=(), missing=(), **change):
        """A run of the listing. artifacts: listed, expired (listed as expired) or none (no shard artifact at all).

        `failed` names shards whose report is unsuccessful, as the real one of a shard that failed or timed out;
        `missing` names shards that never uploaded an artifact. `measured` is what the run was planned with and
        `test_names` the tests it ran ({group: names}).
        """
        entry = {**REAL_RUN_FIELDS, "id": run_id, "conclusion": "success", "head_sha": self.sha(run_id), "created_at": created, "run_attempt": attempt, **change}
        self.runs.append(entry)
        shard_names = ("spec-1-of-3", "spec-2-of-3", "spec-3-of-3", "cmd-1-of-2", "cmd-2-of-2", "rest")
        names = [f"go-shard-{attempt}-{shard}" for shard in shard_names if shard not in missing]
        listed = [{"name": "owner~repo~ABCDEF.dockerbuild", "expired": False}, {"name": f"go-shards-summary-{attempt}", "expired": False}]
        if artifacts != "none":
            listed += [{"name": name, "expired": artifacts == "expired"} for name in names]
            sha = self.sha(belongs_to or run_id)
            write_run(self.dir / "dl" / str(run_id), run_id=str(belongs_to or run_id), attempt=str(attempt), revision=sha, tree=sha,
                      elapsed=elapsed, measured=measured, names=test_names, prefix=f"go-shard-{attempt}-")
            for shard in missing:
                shutil.rmtree(self.dir / "dl" / str(run_id) / f"go-shard-{attempt}-{shard}")
            for shard in failed:
                fail_shard(self.dir / "dl" / str(run_id) / f"go-shard-{attempt}-{shard}" / "report.json")
        (self.dir / f"artifacts-{run_id}.json").write_text(json.dumps([{"total_count": len(listed), "artifacts": listed}]))

    def publish(self):
        (self.dir / "runs.json").write_text(json.dumps({"total_count": len(self.runs), "workflow_runs": self.runs}))
        (self.dir / "behavior.json").write_text(json.dumps(self.behavior))

    def calls(self):
        log = self.dir / "calls.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


class RefreshWeightsTests(unittest.TestCase):
    """The refresh path end to end against a fake gh: selection, bounded downloads, verification, and what a failure leaves behind."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gh = FakeGh(self.root)
        env = patch.dict(os.environ, {"FAKE_GH_DIR": str(self.gh.dir)})
        env.start()
        self.addCleanup(env.stop)
        self.output = self.root / "weights.json"
        self.output.write_text("previous weights\n")
        self.log = []

    def refresh(self, **kwargs):
        self.gh.publish()
        kwargs.setdefault("gh", str(self.gh.path))
        return shards.refresh_weights(self.root / "downloads", self.output, log=self.log.append, **kwargs)

    def add_runs(self, count=6, **kwargs):
        for number in range(count):
            self.gh.add(1000 + number, f"2026-12-01T{number:02d}:00:00Z", **kwargs)

    def downloads(self):
        return [call for call in self.gh.calls() if call[:2] == ["run", "download"]]

    def touched_runs(self):
        """The run ids gh was asked about, from artifact listings and downloads."""
        return {call[2] for call in self.downloads()} | {call[-1].split("/runs/")[1].split("/")[0] for call in self.gh.calls() if call[0] == "api" and "/runs/" in call[-1]}

    def test_the_newest_usable_runs_become_the_weights(self):
        self.add_runs(6)
        summary = self.refresh(runs=5, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1005, 1004, 1003, 1002, 1001])
        value = shards.read_json(self.output)
        self.assertEqual([s["run_id"] for s in value["sources"]], ["1001", "1002", "1003", "1004", "1005"])
        self.assertEqual(shards.load_weights(self.output), value["weights"])
        self.assertEqual(summary["tests"], {CMD: 6, SPEC: 9})
        self.assertEqual(summary["sha256"], shards.file_hash(self.output))
        self.assertEqual(sorted(p.name for p in (self.root / "downloads").iterdir()), ["1001", "1002", "1003", "1004", "1005"])
        self.assertTrue(any("used run 1005 attempt 1" in line for line in self.log))
        self.assertFalse(self.log[-1].startswith("::"))

    def test_every_gh_call_is_one_of_three_bounded_shapes_and_only_spec_and_cmd_are_downloaded(self):
        self.add_runs(3)
        self.refresh(runs=3, minimum=3)
        calls = self.gh.calls()
        self.assertEqual(calls[0], ["api", "repos/kjelly/pilot/actions/workflows/ci.yml/runs?branch=main&status=completed&per_page=100"])
        for call in calls[1:]:
            self.assertIn(call[:3] if call[0] == "api" else call[:2], (["api", "--paginate", "--slurp"], ["run", "download"]), call)
        names = sorted({call[call.index("-n") + 1] for call in self.downloads()})
        self.assertEqual(names, ["go-shard-1-cmd-1-of-2", "go-shard-1-cmd-2-of-2", "go-shard-1-spec-1-of-3", "go-shard-1-spec-2-of-3", "go-shard-1-spec-3-of-3"])
        for call in self.downloads():
            self.assertEqual(call[call.index("-R") + 1], "kjelly/pilot")

    def test_runs_an_outsider_can_cause_are_never_fetched(self):
        self.add_runs(4)
        self.gh.add(9001, "2026-12-09T00:00:00Z", event="pull_request", head_branch="issue/x")
        self.gh.add(9002, "2026-12-09T01:00:00Z", head_repository={"full_name": "someone/pilot"})
        self.gh.add(9003, "2026-12-09T02:00:00Z", conclusion="cancelled")
        self.gh.add(9004, "2026-12-09T03:00:00Z", head_branch="not-main")
        self.gh.add(9005, "2026-12-09T04:00:00Z", conclusion="timed_out")
        # Accepting failed runs must not have opened the other gates for them.
        self.gh.add(9006, "2026-12-09T05:00:00Z", conclusion="failure", event="pull_request", head_branch="issue/x")
        self.gh.add(9007, "2026-12-09T06:00:00Z", conclusion="failure", head_repository={"full_name": "someone/pilot"})
        self.gh.add(9008, "2026-12-09T07:00:00Z", conclusion="failure", path=".github/workflows/release.yml")
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1003, 1002, 1001, 1000])
        self.assertEqual(self.touched_runs() & {str(number) for number in range(9001, 9009)}, set(),
                         "no listing or download may ever be made for an ineligible run")

    def test_an_expired_run_is_skipped_and_the_next_one_is_used(self):
        self.add_runs(5)
        self.gh.add(1100, "2026-12-02T00:00:00Z", artifacts="expired")
        self.gh.add(1101, "2026-12-02T01:00:00Z", artifacts="none")
        summary = self.refresh(runs=5, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1004, 1003, 1002, 1001, 1000])
        self.assertEqual(summary["skipped"], ["run 1101: no unexpired Go shard artifacts of attempt 1", "run 1100: no unexpired Go shard artifacts of attempt 1"])

    # A run's conclusion does not decide whether its evidence is usable: its shard artifacts do (fetch_run). enforce-freshness
    # turns a run red exactly when the weights have to be refreshed, so a refresh that refused failed runs could not run then.
    def test_a_run_that_went_red_after_every_shard_passed_is_used(self):
        self.add_runs(4)
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure")
        summary = self.refresh(runs=5, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1100, 1003, 1002, 1001, 1000])
        self.assertEqual(summary["skipped"], [])
        self.assertIn("1100", [source["run_id"] for source in shards.read_json(self.output)["sources"]])
        self.assertTrue(any("used run 1100 attempt 1" in line for line in self.log))

    def test_a_failed_run_is_listed_because_the_query_asks_for_completed_runs(self):
        # The fake answers `status` like GitHub: a status=success query would never list this run, as the real API does not.
        self.add_runs(3)
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure")
        self.refresh(runs=3, minimum=3)
        url = self.gh.calls()[0][1]
        self.assertIn("&status=completed&", url)
        self.assertNotIn("status=success", url)
        self.assertIn("1100", self.touched_runs())

    def test_a_failed_run_with_a_failed_shard_is_skipped_and_the_next_one_is_used(self):
        self.add_runs(4)
        broken = {1100: "cmd-1-of-2", 1101: "cmd-2-of-2", 1102: "spec-1-of-3", 1103: "spec-2-of-3", 1104: "spec-3-of-3"}
        for run_id, shard in broken.items():
            self.gh.add(run_id, f"2026-12-02T0{run_id - 1100}:00:00Z", conclusion="failure", failed=[shard])
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1003, 1002, 1001, 1000])
        self.assertEqual(len(summary["skipped"]), 5)
        for line, (run_id, shard) in zip(summary["skipped"], sorted(broken.items(), reverse=True)):
            self.assertRegex(line, rf"^run {run_id}: unsuccessful report: .*go-shard-1-{shard}/report\.json$")
            self.assertIn(f"refresh-weights: skipped {line}", self.log)
        self.assertEqual({source["run_id"] for source in shards.read_json(self.output)["sources"]}, {"1000", "1001", "1002", "1003"})

    def test_a_failed_run_with_a_shard_that_never_uploaded_is_skipped(self):
        self.add_runs(4)
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure", missing=["spec-3-of-3"])
        self.gh.add(1101, "2026-12-02T01:00:00Z", conclusion="failure", missing=["cmd-1-of-2", "cmd-2-of-2"])
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1003, 1002, 1001, 1000])
        self.assertEqual(summary["skipped"], ["run 1101: incomplete run set: no shards of cmd", "run 1100: incomplete shard set: 2 of 3 shards of spec"])

    def test_a_failed_shard_outside_the_weighted_groups_does_not_matter(self):
        # The rest group has no weights; its artifact is never downloaded, so it cannot make a run unusable.
        self.add_runs(3)
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure", failed=["rest"])
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1100, 1002, 1001, 1000])
        self.assertFalse([call for call in self.downloads() if call[call.index("-n") + 1].endswith("-rest")])

    def test_the_run_the_guard_turns_red_is_the_run_the_refresh_learns_from(self):
        # The recovery path of enforce-freshness, end to end: three heavy tests arrive that the committed weights do not know,
        # their run is red (the enforce step fails, every shard passed), and refreshing from it gives them a weight.
        planned = {SPEC: {name: 1000 for name in SPEC_NAMES[:6]}, CMD: {name: 1000 for name in CMD_NAMES}}
        heavy = {name: 900.0 for name in SPEC_NAMES[6:]}
        self.add_runs(3, test_names={"spec": SPEC_NAMES[:6]})
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure", measured=planned, elapsed=heavy)
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1100, 1002, 1001, 1000])
        rows = shards.verified_rows(sorted((self.root / "downloads" / "1100").glob("*/report.json")))
        run_summary = self.root / "summary.json"
        shards.write_json(run_summary, {"freshness": shards.freshness(shards.complete_run_set(rows, shards.WEIGHT_GROUPS))})
        with patch("sys.stdout"), patch("sys.stderr"):
            self.assertEqual(shards.enforce_freshness(run_summary), 1, "the run is red because of the weights")
        measured = shards.load_weights(self.output)
        self.assertEqual(set(measured[SPEC]), set(SPEC_NAMES))
        self.assertEqual([measured[SPEC][name] for name in SPEC_NAMES[6:]], [900_000] * 3, "each has the one sample it was measured with")
        self.assertEqual(shards.partition(SPEC_NAMES, 3, measured[SPEC])["unknown"], [], "the next run plans every test with a weight")

    def test_only_can_name_a_failed_run_and_is_refused_for_a_failed_shard(self):
        self.add_runs(3)
        self.gh.add(1100, "2026-12-02T00:00:00Z", conclusion="failure")
        self.gh.add(1101, "2026-12-02T01:00:00Z", conclusion="failure", failed=["spec-1-of-3"])
        self.assertEqual([run["id"] for run in self.refresh(runs=1, minimum=1, only={1100})["runs"]], [1100])
        written = self.output.read_bytes()
        with self.assertRaisesRegex(shards.RefreshError, r"^only 0 usable runs, at least 1 are required; run 1101: unsuccessful report: .*go-shard-1-spec-1-of-3/report\.json$"):
            self.refresh(runs=1, minimum=1, only={1101})
        self.assertEqual(self.output.read_bytes(), written)
        path = str(self.gh.bin) + os.pathsep + os.environ["PATH"]
        with patch.dict(os.environ, {"PATH": path}):
            code, out, err = cli("refresh-weights", "--run", "1100", "--runs", "1", "--min-runs", "1", "--directory", self.root / "cli", "--output", self.output)
        self.assertEqual((code, err), (0, ""), err)
        self.assertIn("refresh-weights: used run 1100 attempt 1", out)

    # What a failure half way through leaves behind: the file CI reads is replaced whole or not at all.
    def other_files(self):
        return sorted(path.name for path in self.root.iterdir() if path.name.startswith("weights"))

    def test_a_write_that_fails_half_way_leaves_the_old_weights_and_no_temporary_file(self):
        self.add_runs(3)
        before = self.output.read_bytes()

        def full_disk(path, value):
            Path(path).write_text('{"schema_version": 1, "unit": ')
            raise OSError(errno.ENOSPC, "No space left on device")

        with patch.object(shards, "write_json", full_disk):
            with self.assertRaisesRegex(OSError, "No space left on device"):
                self.refresh(runs=3, minimum=3)
            self.assertEqual(self.output.read_bytes(), before)
            self.assertEqual(self.other_files(), ["weights.json"])
            self.gh.publish()
            path = str(self.gh.bin) + os.pathsep + os.environ["PATH"]
            with patch.dict(os.environ, {"PATH": path}):
                code, out, err = cli("refresh-weights", "--runs", "3", "--min-runs", "3", "--directory", self.root / "cli", "--output", self.output)
        self.assertEqual((code, out), (2, ""))
        self.assertRegex(err, r"^refresh-weights: failed: .*No space left on device\n$")
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(self.other_files(), ["weights.json"])

    def test_weights_that_do_not_load_are_never_moved_into_place(self):
        self.add_runs(3)
        before = self.output.read_bytes()
        real = shards.weights
        for label, damage in {"no sources": {"sources": []}, "no weights": {"weights": {}}, "a weight of zero": {"weights": {SPEC: {"TestSpec0": 0}}}}.items():
            with self.subTest(label), patch.object(shards, "weights", lambda reports, manifests=None, damage=damage: {**real(reports, manifests), **damage}):
                with self.assertRaisesRegex(ValueError, "^(invalid measured weights metadata|missing measured weights|invalid measured weights)$"):
                    self.refresh(runs=3, minimum=3)
                self.assertEqual(self.output.read_bytes(), before)
                self.assertEqual(self.other_files(), ["weights.json"])
        with patch.object(shards, "weights", lambda reports, manifests=None: {**real(reports, manifests), "sources": []}):
            self.gh.publish()
            path = str(self.gh.bin) + os.pathsep + os.environ["PATH"]
            with patch.dict(os.environ, {"PATH": path}):
                code, out, err = cli("refresh-weights", "--runs", "3", "--min-runs", "3", "--directory", self.root / "cli", "--output", self.output)
        self.assertEqual((code, out, err), (2, "", "refresh-weights: failed: invalid measured weights metadata\n"))
        self.assertEqual(self.output.read_bytes(), before)

    def test_a_rename_that_fails_leaves_the_old_weights_and_no_temporary_file(self):
        self.add_runs(3)
        before = self.output.read_bytes()
        with patch("os.replace", side_effect=OSError(errno.EXDEV, "Invalid cross-device link")):
            with self.assertRaisesRegex(OSError, "Invalid cross-device link"):
                self.refresh(runs=3, minimum=3)
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(self.other_files(), ["weights.json"])

    def test_fewer_than_the_minimum_is_an_explicit_failure_that_leaves_the_weights_alone(self):
        self.add_runs(2)
        self.gh.add(1100, "2026-12-02T00:00:00Z", artifacts="expired")
        with self.assertRaisesRegex(shards.RefreshError, r"^only 2 usable runs, at least 3 are required; run 1100: no unexpired"):
            self.refresh(runs=5, minimum=3)
        self.assertEqual(self.output.read_text(), "previous weights\n")
        self.assertEqual(list(self.root.glob("weights.json.tmp")), [])

    def test_fewer_than_the_wanted_runs_is_fine_down_to_the_minimum(self):
        self.add_runs(3)
        self.assertEqual(len(self.refresh(runs=5, minimum=3)["runs"]), 3)

    def test_no_run_at_all(self):
        self.gh.runs = []
        with self.assertRaisesRegex(shards.RefreshError, "^only 0 usable runs, at least 3 are required$"):
            self.refresh()
        self.assertEqual(self.output.read_text(), "previous weights\n")

    def test_the_scan_limit_bounds_how_many_runs_are_tried(self):
        self.add_runs(4, artifacts="expired")
        for number in range(3):
            self.gh.add(2000 + number, f"2026-11-01T0{number}:00:00Z")
        with self.assertRaisesRegex(shards.RefreshError, "^only 0 usable runs"):
            self.refresh(runs=3, minimum=3, scan=4)
        self.assertEqual(self.touched_runs(), {"1000", "1001", "1002", "1003"}, "the older runs are never tried")
        self.assertFalse(self.downloads())

    def test_evidence_of_another_run_is_not_used(self):
        self.add_runs(4)
        self.gh.add(1100, "2026-12-02T00:00:00Z", belongs_to=555)
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1003, 1002, 1001, 1000])
        self.assertEqual(summary["skipped"], ["run 1100: the artifacts do not belong to the run they were downloaded from"])

    def test_evidence_that_does_not_verify_is_skipped_and_never_echoes_what_it_found(self):
        self.add_runs(4)
        self.gh.add(1100, "2026-12-02T00:00:00Z")
        target = self.gh.dir / "dl" / "1100" / "go-shard-1-spec-2-of-3"
        # A test that started and never finished, with a name that tries to start a workflow command.
        with (target / "events.jsonl").open("a") as stream:
            stream.write(json.dumps({"Action": "run", "Package": SPEC, "Test": "TestEvil\n::error::injected"}) + "\n")
        summary = self.refresh(runs=4, minimum=3)
        self.assertEqual([run["id"] for run in summary["runs"]], [1003, 1002, 1001, 1000])
        self.assertEqual(len(summary["skipped"]), 1)
        self.assertNotIn("\n", summary["skipped"][0])
        self.assertFalse([line for line in self.log if line.startswith("::")], self.log)

    def test_a_short_download_stops_the_refresh(self):
        self.add_runs(4)
        self.gh.behavior["download"]["1003"] = "short"
        with self.assertRaisesRegex(shards.RefreshError, "^short download of run 1003"):
            self.refresh(runs=3, minimum=3)
        self.assertEqual(self.output.read_text(), "previous weights\n")

    def test_a_failing_download_stops_the_refresh_with_gh_s_reason(self):
        self.add_runs(4)
        self.gh.behavior["download"]["1002"] = "fail"
        with self.assertRaisesRegex(shards.RefreshError, "^gh run failed with exit code 1: gh: HTTP 500$"):
            self.refresh(runs=4, minimum=3)
        self.assertEqual(self.output.read_text(), "previous weights\n")

    def test_a_failing_listing_stops_the_refresh_and_what_gh_says_is_one_sanitized_line(self):
        self.gh.behavior["listing"] = "fail"
        with self.assertRaises(shards.RefreshError) as caught:
            self.refresh()
        self.assertEqual(str(caught.exception), "gh api failed with exit code 1: gh: HTTP 502: Bad Gateway?::error::injected")
        self.assertNotIn("\n", str(caught.exception))
        self.assertFalse(self.gh.calls()[1:], "nothing is fetched after the listing failed")

    def test_a_gh_that_hangs_is_killed_at_its_time_bound(self):
        self.gh.behavior["listing"] = "hang"
        started = time.monotonic()
        with self.assertRaisesRegex(shards.RefreshError, "^gh api did not answer within 1 s$"):
            self.refresh(seconds=1)
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(self.output.read_text(), "previous weights\n")

    def test_a_download_that_hangs_is_killed_at_its_time_bound(self):
        self.add_runs(3)
        self.gh.behavior["download"]["1002"] = "hang"
        started = time.monotonic()
        with self.assertRaisesRegex(shards.RefreshError, "^gh run did not answer within 3 s$"):
            self.refresh(runs=3, minimum=3, seconds=3)
        self.assertLess(time.monotonic() - started, 15)

    def test_a_missing_gh_is_a_clear_failure(self):
        with self.assertRaisesRegex(shards.RefreshError, "^cannot run "):
            self.refresh(gh=str(self.root / "no-such-gh"))

    def test_the_downloads_of_an_earlier_refresh_are_not_mixed_in(self):
        self.add_runs(3)
        stale = self.root / "downloads" / "1002" / "left-over"
        stale.mkdir(parents=True)
        self.refresh(runs=3, minimum=3)
        self.assertFalse(stale.exists())

    def test_only_reproduces_a_refresh_from_the_runs_it_names(self):
        self.add_runs(6)
        summary = self.refresh(runs=3, minimum=3, only={1001, 1003, 1005})
        self.assertEqual([run["id"] for run in summary["runs"]], [1005, 1003, 1001])

    def test_limits_that_make_no_sense_are_refused_before_any_call(self):
        for runs, minimum, scan in ((2, 3, 30), (5, 0, 30), (5, 3, 4)):
            with self.subTest(runs=runs, minimum=minimum, scan=scan), self.assertRaisesRegex(ValueError, "invalid refresh limits"):
                self.refresh(runs=runs, minimum=minimum, scan=scan)
        self.assertEqual(self.gh.calls(), [])

    def test_the_command_line(self):
        self.add_runs(3)
        self.gh.publish()
        directory = self.root / "cli-downloads"
        path = str(self.gh.bin) + os.pathsep + os.environ["PATH"]
        with patch.dict(os.environ, {"PATH": path}):
            code, out, err = cli("refresh-weights", "--runs", "3", "--min-runs", "3", "--directory", directory, "--output", self.output)
            self.assertEqual((code, err), (0, ""), err)
            self.assertIn("refresh-weights: wrote ", out)
            self.assertEqual(len(shards.read_json(self.output)["sources"]), 3)
            self.gh.behavior["listing"] = "fail"
            self.gh.publish()
            before = self.output.read_bytes()
            code, out, err = cli("refresh-weights", "--runs", "3", "--min-runs", "3", "--directory", directory, "--output", self.output)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "refresh-weights: failed: gh api failed with exit code 1: gh: HTTP 502: Bad Gateway?::error::injected\n")
        self.assertEqual(self.output.read_bytes(), before)

    def test_the_make_target_passes_its_limits_through(self):
        done = subprocess.run(["make", "--no-print-directory", "-n", "ci-go-weights-refresh", "GO_WEIGHTS_RUNS=7", "GO_WEIGHTS_MIN_RUNS=4"],
                              cwd=shards.ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "python3 scripts/ci-go-test-shards.py refresh-weights --runs 7 --min-runs 4")
        default = subprocess.run(["make", "--no-print-directory", "-n", "ci-go-weights-refresh"], cwd=shards.ROOT, capture_output=True, text=True)
        self.assertEqual(default.stdout.strip(), "python3 scripts/ci-go-test-shards.py refresh-weights --runs 5 --min-runs 3")


# The planned-budget invariant (AGENTS.md 5.7: the shard count in scripts/ci-go-test-shards.json and the -timeout in
# the Makefile are one decision recorded in two places). It runs the REAL partition() over the committed weights, so it
# says what the committed numbers plan, not what a copy of the algorithm would. Honest limit: the committed weights are
# one measurement, and the shards of a real run vary around what they plan (a busy runner, tests that have no weight
# yet): the 75% is the room left for that. So it locks the shard-count decision made with fresh weights; it is not the
# regression test of the stale-weights root cause (the guard tests above are), and refreshing the weights is exactly
# what turns it red when the count has to grow (#547: the refreshed weights planned the largest of 3 spec shards at
# 79% of the timeout; 4 shards plan 59%). Its failure names the fewest shards that fit (min_shards_within_budget),
# and the shard count it may ask for is bounded by MAX_SHARDS_PER_GROUP in the script, which load_config enforces:
# test_the_fewest_shards_that_fit_are_accepted_and_one_fewer_is_not keeps the two from drifting apart (#547: the
# count was raised in the config but load_config still refused anything above 3). It also covers a group set back to
# one shard: nothing is partitioned then, but the whole group has to fit the same budget.
# The share (shards.PLANNED_SHARE_OF_TIMEOUT) and the Makefile reader (shards.go_test_timeout_seconds) are defined in the script:
# the stale-weights alert reads the same ones.
def planned_budget_problems(configuration, measured, timeout_seconds, share=shards.PLANNED_SHARE_OF_TIMEOUT):
    problems = []
    for group in shards.WEIGHT_GROUPS:
        package = shards.PACKAGES[group]
        names = sorted(measured[package])
        worst = shards.largest_planned_shard_seconds(names, measured[package], configuration["groups"][group]["shards"])
        if worst > share * timeout_seconds:
            needed = shards.min_shards_within_budget(names, measured[package], timeout_seconds, share)
            what = (f"raise `shards` for {group} in scripts/ci-go-test-shards.json to {needed} (the fewest that fit)" if needed is not None else
                    f"over the limit: not even {shards.MAX_SHARDS_PER_GROUP} shards, the most a group may have (MAX_SHARDS_PER_GROUP in "
                    f"scripts/ci-go-test-shards.py), fit, and load_config refuses more; first look at the slowest {group} tests, or raise "
                    "MAX_SHARDS_PER_GROUP on purpose")
            problems.append(f"{group}: the largest planned shard is {worst:.0f} s, {100 * worst / timeout_seconds:.0f}% of the {timeout_seconds} s "
                            f"go test timeout (limit {100 * share:.0f}%): {what}; "
                            "a longer -timeout in the Makefile needs the job budgets in ci.yml to grow with it (TESTING.md 1.1)")
    return problems


class PlannedBudgetTests(unittest.TestCase):
    def setUp(self):
        self.configuration = shards.load_config()
        self.measured = shards.load_weights(shards.WEIGHTS)
        self.timeout = shards.go_test_timeout_seconds((shards.ROOT / "Makefile").read_text())

    def test_the_committed_decision_fits_the_timeout(self):
        # The timeout comes from the Makefile and is not repeated here: changing -timeout on purpose changes what this checks,
        # not whether it runs. Its job budgets are locked by TestCIGoTestTimeoutFiresBeforeJobLimit.
        self.assertGreater(self.timeout, 0)
        self.assertEqual(planned_budget_problems(self.configuration, self.measured, self.timeout), [])

    def test_a_failure_says_what_to_change(self):
        configuration = copy.deepcopy(self.configuration)
        configuration["groups"]["spec"]["shards"] = 2
        message = planned_budget_problems(configuration, self.measured, self.timeout)[0]
        self.assertIn("raise `shards` for spec in scripts/ci-go-test-shards.json", message)
        self.assertIn("-timeout in the Makefile needs the job budgets in ci.yml to grow", message)

    def test_it_uses_the_real_partition(self):
        with patch.object(shards, "partition", wraps=shards.partition) as real:
            planned_budget_problems(self.configuration, self.measured, self.timeout)
        self.assertEqual([call.args[1] for call in real.call_args_list], [self.configuration["groups"][g]["shards"] for g in shards.WEIGHT_GROUPS])

    def test_fewer_shards_than_the_weights_need_are_caught(self):
        for group, count in (("spec", 2), ("spec", 1), ("cmd", 1)):
            configuration = copy.deepcopy(self.configuration)
            configuration["groups"][group]["shards"] = count
            with self.subTest(group=group, shards=count):
                problems = planned_budget_problems(configuration, self.measured, self.timeout)
                self.assertEqual([p.split(":")[0] for p in problems], [group])
                self.assertIn("the largest planned shard is", problems[0])

    def test_a_shorter_timeout_is_caught(self):
        # No timeout is hard-coded. A group fits a timeout when its largest planned shard (the committed config's shard count,
        # the real partition) is at most shards.PLANNED_SHARE_OF_TIMEOUT x the timeout, so each group has a smallest whole-second
        # timeout it fits. Between cmd's and spec's, spec is caught and cmd is not; one second under cmd's both are caught;
        # at spec's neither is. If the data stops having a whole second between the two, the premise below says so.
        fits_from = {}
        for group in shards.WEIGHT_GROUPS:
            package = shards.PACKAGES[group]
            worst = shards.largest_planned_shard_seconds(sorted(self.measured[package]), self.measured[package],
                                                         self.configuration["groups"][group]["shards"])
            fits_from[group] = math.ceil(worst / shards.PLANNED_SHARE_OF_TIMEOUT)
        self.assertLess(fits_from["cmd"], fits_from["spec"],
                        "premise: spec's largest planned shard is bigger than cmd's by more than a whole second of timeout, "
                        f"so some timeout catches spec and not cmd (smallest fitting timeouts: {fits_from})")
        self.assertGreater(fits_from["cmd"], 1)

        def caught(timeout):
            return [p.split(":")[0] for p in planned_budget_problems(self.configuration, self.measured, timeout)]

        self.assertEqual(caught((fits_from["cmd"] + fits_from["spec"] - 1) // 2), ["spec"])
        self.assertEqual(caught(fits_from["cmd"] - 1), ["spec", "cmd"])
        self.assertEqual(caught(fits_from["spec"]), [])

    def test_a_weight_that_grew_is_caught(self):
        # Grow the heaviest spec test by just what puts it over the share of the timeout on its own: whichever shard it lands
        # in is then over the limit, so no growth is hard-coded and the case does not depend on the shard count or on how the
        # partition places the other tests. The group's other weights stay as they are.
        grown = copy.deepcopy(self.measured)
        heaviest = max(grown[SPEC], key=lambda name: (grown[SPEC][name], name))
        limit_ms = int(shards.PLANNED_SHARE_OF_TIMEOUT * self.timeout * 1000)
        grown[SPEC][heaviest] = limit_ms + 1
        self.assertGreater(grown[SPEC][heaviest], self.measured[SPEC][heaviest], "the growth is real, not a no-op")
        self.assertEqual([p.split(":")[0] for p in planned_budget_problems(self.configuration, grown, self.timeout)], ["spec"])
        self.assertEqual(planned_budget_problems(self.configuration, self.measured, self.timeout), [], "the copy was what changed")

    def test_the_fewest_shards_that_fit_are_accepted_and_one_fewer_is_not(self):
        # Per group: the fewest count the committed weights need, found by the script and re-checked here with the real
        # partition() (it fits, and one fewer does not). That count must load, make a matrix and plan within the budget;
        # one fewer must be reported with this very number. On a script whose load_config refuses the count (#547: spec
        # needs 4 and the limit was 3) the load below fails.
        budget = shards.PLANNED_SHARE_OF_TIMEOUT * self.timeout
        with tempfile.TemporaryDirectory() as directory:
            for group in shards.WEIGHT_GROUPS:
                package = shards.PACKAGES[group]
                names = sorted(self.measured[package])
                needed = shards.min_shards_within_budget(names, self.measured[package], self.timeout, shards.PLANNED_SHARE_OF_TIMEOUT)
                with self.subTest(group=group, needed=needed):
                    self.assertIsNotNone(needed, f"{group} does not fit even {shards.MAX_SHARDS_PER_GROUP} shards")
                    self.assertLessEqual(max(shards.partition(names, needed, self.measured[package])["totals_ms"]) / 1000, budget)
                    if needed > 1:
                        self.assertGreater(max(shards.partition(names, needed - 1, self.measured[package])["totals_ms"]) / 1000, budget)
                    configuration = copy.deepcopy(self.configuration)
                    configuration["groups"][group]["shards"] = needed
                    path = Path(directory) / f"{group}.json"
                    shards.write_json(path, configuration)
                    loaded = shards.load_config(path)
                    entries = shards.matrix(loaded)["include"]
                    self.assertEqual([e["total"] for e in entries if e["group"] == group], [needed] * needed)
                    code, out, err = cli("matrix", "--config", path, "--github-output")
                    self.assertEqual((code, err), (0, ""))
                    self.assertIn(f"max_parallel={len(entries)}", out)
                    self.assertEqual([p for p in planned_budget_problems(loaded, self.measured, self.timeout) if p.startswith(group + ":")], [])
                    if needed > 1:
                        configuration["groups"][group]["shards"] = needed - 1
                        problems = [p for p in planned_budget_problems(configuration, self.measured, self.timeout) if p.startswith(group + ":")]
                        self.assertEqual(len(problems), 1)
                        self.assertIn(f"raise `shards` for {group} in scripts/ci-go-test-shards.json to {needed} (the fewest that fit)", problems[0])

    def test_the_shard_count_limit_is_one_named_constant(self):
        # Both sides of the limit, for each group that is partitioned: the limit passes, one more is refused and the refusal
        # says where the limit is. rest never takes more than one shard.
        self.assertIsInstance(shards.MAX_SHARDS_PER_GROUP, int)
        self.assertGreater(shards.MAX_SHARDS_PER_GROUP, 3, "the limit must leave room above the 3 shards that were once the ceiling")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for group in shards.WEIGHT_GROUPS:
                for count, accepted in ((1, True), (shards.MAX_SHARDS_PER_GROUP, True), (shards.MAX_SHARDS_PER_GROUP + 1, False), (0, False)):
                    configuration = copy.deepcopy(self.configuration)
                    configuration["groups"][group]["shards"] = count
                    shards.write_json(path, configuration)
                    with self.subTest(group=group, shards=count):
                        if accepted:
                            self.assertEqual(len(shards.matrix(shards.load_config(path))["include"]),
                                             sum(g["shards"] for g in configuration["groups"].values()))
                        else:
                            with self.assertRaises(ValueError) as refused:
                                shards.load_config(path)
                            self.assertIn(f"invalid shard count for {group}", str(refused.exception))
                            self.assertIn("MAX_SHARDS_PER_GROUP", str(refused.exception))
                            code, out, err = cli("matrix", "--config", path)
                            self.assertEqual((code, out), (2, ""))
                            self.assertIn("MAX_SHARDS_PER_GROUP", err)
            configuration = copy.deepcopy(self.configuration)
            configuration["groups"]["rest"]["shards"] = 2
            shards.write_json(path, configuration)
            with self.assertRaisesRegex(ValueError, "invalid shard count for rest: it takes 1 to 1 shards .rest is always one shard"):
                shards.load_config(path)

    def test_a_group_that_needs_more_than_the_limit_says_so_instead_of_being_cut_down(self):
        # One test alone is over the budget, so no number of shards fits: the helper says None (never the limit) and the
        # failure points at the tests and the constant, not at a bigger `shards`.
        measured = {"TestHuge": int(self.timeout * 1000), "TestSmallA": 1_000, "TestSmallB": 1_000}
        names = sorted(measured)
        self.assertIsNone(shards.min_shards_within_budget(names, measured, self.timeout, shards.PLANNED_SHARE_OF_TIMEOUT))
        configuration = copy.deepcopy(self.configuration)
        configuration["groups"]["spec"]["shards"] = 2
        problems = planned_budget_problems(configuration, {**self.measured, SPEC: measured}, self.timeout)
        self.assertEqual([p.split(":")[0] for p in problems], ["spec"])
        self.assertIn("over the limit", problems[0])
        self.assertIn("MAX_SHARDS_PER_GROUP", problems[0])
        self.assertNotRegex(problems[0], r"raise `shards` for spec in scripts/ci-go-test-shards.json to \d")

    def test_the_fewest_shards_helper_on_a_known_case(self):
        # Six tests of 100 s: 600 s on one shard, 300 s on two, 200 s on three; the budget is share x timeout = 250 s.
        measured = {f"TestSix{i}": 100_000 for i in range(6)}
        names = sorted(measured)
        for share, timeout, limit, want in ((0.5, 500, None, 3),      # 250 s: three shards (200 s) fit, two (300 s) do not
                                            (0.5, 400, None, 3),      # 200 s: exactly the planned 200 s fits (at most, not under)
                                            (0.5, 399, None, 6),      # just under 200 s: only one test per shard (100 s) fits
                                            (0.5, 1200, None, 1),     # 600 s: one shard already fits
                                            (0.5, 399, 5, None),      # one test per shard needs 6, the limit is 5: reported, not cut down
                                            (0.5, 1, None, None)):    # nothing fits
            with self.subTest(share=share, timeout=timeout, limit=limit):
                self.assertEqual(shards.min_shards_within_budget(names, measured, timeout, share, limit), want)
        with self.assertRaises(ValueError):
            shards.min_shards_within_budget([], {}, 500, 0.5)

    def test_the_makefile_recipe_is_found_and_a_missing_one_is_not_guessed(self):
        self.assertEqual(shards.go_test_timeout_seconds("\tgo test -race -count=1 -timeout 50m ./...\n"), 3000)
        for text in ("", "\tgo test -count=1 -timeout 45m ./...\n", "\tgo test -race -count=1 -timeout 45m a\n\tgo test -race -count=1 -timeout 30m b\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                shards.go_test_timeout_seconds(text)
        # Without an argument it reads this checkout's Makefile: the same number the tests above get from its text.
        self.assertEqual(shards.go_test_timeout_seconds(), self.timeout)


# The stale-weights alert (kjelly/pilot#553, D1): the Issue that tells people the committed weights have gone stale. It is
# the one place that writes to GitHub from this script, so it gets the strictest tests: every condition has a case that passes
# and one that triggers at its exact boundary, every unusable input is refused, and the delivery runs against a fake gh that
# keeps real Issue state (what is listed, created, edited and read back), never a hand-made answer.
ALERT_REVISION = "a" * 40
ALERT_TIMEOUT = 2700
ALERT_LIMIT_MS = int(shards.PLANNED_SHARE_OF_TIMEOUT * ALERT_TIMEOUT * 1000)
ALERT_RUN = {"GITHUB_REPOSITORY": shards.REPOSITORY, "GITHUB_RUN_ID": "700", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": ALERT_REVISION}


def alert_group(top=1000.0, unknown=0.0, heaviest=(), count=3):
    """A group of a verify-run summary's freshness: its measured seconds, how many of them had no weight, the heaviest of those."""
    return {"shards": count, "tests": 100, "unknown_tests": 1 if unknown else 0, "top_level_seconds": top, "unknown_seconds": unknown,
            "unknown_percent": shards.percent(unknown, top), "heaviest_unknown": [{"name": name, "seconds": seconds} for name, seconds in heaviest]}


def alert_planned(spec_ms=1_000_000, cmd_ms=900_000):
    return {"spec": {"shards": 6, "largest_shard_ms": spec_ms}, "cmd": {"shards": 3, "largest_shard_ms": cmd_ms}}


def alert_summary(spec=None, cmd=None, planned=None, run_id="700", attempt="1", revision=ALERT_REVISION):
    identity = {"run_id": run_id, "run_attempt": attempt, "revision": revision}
    return {"schema_version": 1, "samples": [{"group": "spec", "identity": dict(identity)}, {"group": "cmd", "identity": dict(identity)}],
            "freshness": {"groups": {"spec": spec or alert_group(), "cmd": cmd or alert_group()},
                          "planned_budget": planned if planned is not None else alert_planned()}}


class AlertFakeGh:
    """A gh that keeps the Issues of one repository in a file and answers like the REST API: the label, the paginated issue
    listing, create, edit and read-back. Every call is logged. `behavior` makes it fail, hang, answer with something else
    or read back something else, one thing at a time."""

    SCRIPT = """#!__PYTHON__
import json, os, sys, time
fix = os.environ["FAKE_GH_DIR"]
args = sys.argv[1:]
with open(os.path.join(fix, "calls.log"), "a") as log:
    log.write(json.dumps(args) + "\\n")
behavior = json.load(open(os.path.join(fix, "behavior.json")))
state = os.path.join(fix, "issues.json")
issues = json.load(open(state))
def stop(message, code=1):
    sys.stderr.write(message + "\\n")
    sys.exit(code)
if args[:1] != ["api"]:
    stop("unexpected gh call", 3)
method, endpoint, fields, rest = "GET", None, [], args[1:]
while rest:
    arg = rest.pop(0)
    if arg == "--method":
        method = rest.pop(0)
    elif arg == "-f":
        fields.append(rest.pop(0))
    elif arg in ("--paginate", "--slurp"):
        pass
    else:
        endpoint = arg
base = "repos/kjelly/pilot/"
if endpoint is None or not endpoint.startswith(base):
    stop("unexpected endpoint " + repr(endpoint), 3)
path = endpoint[len(base):]
def show(value):
    sys.stdout.write(json.dumps(value))
def find(number):
    return next((i for i in issues if i["number"] == number), None)
def save():
    json.dump(issues, open(state, "w"))
def behaves(key):
    mode = behavior.get(key, "ok")
    if mode == "fail":
        stop("gh: HTTP 500: Server Error\\n::error::injected")
    if mode == "hang":
        time.sleep(60)
    return mode
if path.startswith("labels/"):
    behaves("label")
    name = path[len("labels/"):]
    if name in behavior.get("missing_labels", []):
        stop("gh: Not Found (HTTP 404)")
    show({"name": name})
elif path.startswith("issues?"):
    mode = behaves("list")
    if mode == "garbage":
        sys.stdout.write("not json")
        sys.exit(0)
    if mode == "not-pages":
        show({"message": "unexpected"})
        sys.exit(0)
    if mode == "no-pages":
        show([])
        sys.exit(0)
    if mode == "page-not-a-list":
        show([[], 5])
        sys.exit(0)
    if mode == "raw":
        show([issues])
        sys.exit(0)
    listed = [i for i in issues if i["state"] == "open" or behavior.get("list_includes_closed")]
    size = behavior.get("page_size", 100)
    show([listed[k:k + size] for k in range(0, len(listed), size)] or [[]])
elif path == "issues" and method == "POST":
    mode = behaves("create")
    fields = [f.split("=", 1) for f in fields]
    number = max([i["number"] for i in issues], default=99) + 1
    labels = [] if behavior.get("drop_labels") else [{"name": v} for k, v in fields if k == "labels[]"]
    issue = {"number": number, "title": dict(fields)["title"], "body": dict(fields)["body"], "state": "open",
             "user": {"login": behavior.get("author", "github-actions[bot]")}, "labels": labels,
             "html_url": "https://github.com/kjelly/pilot/issues/%d" % number}
    issues.append(issue)
    save()
    if mode == "lost":
        stop("gh: connection reset by peer")
    if mode == "noanswer":
        show({"message": "created"})
        sys.exit(0)
    show({**issue, "html_url": "not a url"} if mode == "nonurl" else issue)
elif path.startswith("issues/"):
    issue = find(int(path.split("/")[1]))
    if issue is None:
        stop("gh: Not Found (HTTP 404)")
    if method == "PATCH":
        mode = behaves("patch")
        fields = dict(f.split("=", 1) for f in fields)
        if mode != "ignored":
            issue["body"] = fields["body"]
            save()
        if mode == "otherissue":
            show(find(behavior["other_number"]))
            sys.exit(0)
        show(issue)
    else:
        behaves("readback")
        show({**issue, **behavior.get("readback_as", {})})
else:
    stop("unexpected gh call " + path, 3)
"""

    def __init__(self, root):
        self.dir = Path(root) / "alert-gh"
        self.dir.mkdir()
        self.bin = Path(root) / "alert-bin"
        self.bin.mkdir()
        self.path = self.bin / "gh"
        self.path.write_text(self.SCRIPT.replace("__PYTHON__", sys.executable))
        self.path.chmod(0o755)
        self.behavior = {}
        self.issues = []
        self.publish()

    def publish(self):
        (self.dir / "behavior.json").write_text(json.dumps(self.behavior))
        if not (self.dir / "issues.json").exists():
            (self.dir / "issues.json").write_text(json.dumps(self.issues))

    def set(self, **behavior):
        self.behavior.update(behavior)
        self.publish()

    def seed(self, number, title=shards.ALERT_TITLE, user=shards.ALERT_AUTHOR, state="open", labels=shards.ALERT_LABELS, body="an old alert\n",
             pull_request=False):
        issues = self.load()
        issue = {"number": number, "title": title, "body": body, "state": state, "user": {"login": user},
                 "labels": [{"name": name} for name in labels], "html_url": f"https://github.com/kjelly/pilot/issues/{number}"}
        if pull_request:
            issue["pull_request"] = {"url": f"https://api.github.com/repos/kjelly/pilot/pulls/{number}"}
        issues.append(issue)
        (self.dir / "issues.json").write_text(json.dumps(issues))

    def load(self):
        return json.loads((self.dir / "issues.json").read_text())

    def issue(self, number):
        return next(issue for issue in self.load() if issue["number"] == number)

    def open_alerts(self):
        return [i["number"] for i in self.load() if i["state"] == "open" and i["title"] == shards.ALERT_TITLE and "pull_request" not in i
                and i["user"]["login"] == shards.ALERT_AUTHOR]

    def calls(self):
        log = self.dir / "calls.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def writes(self):
        return [call for call in self.calls() if "--method" in call]


class AlertEnvironment(unittest.TestCase):
    """A scratch directory, the fake gh on PATH and the environment of run 700 attempt 1 on this repository."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.gh = AlertFakeGh(self.root)
        environment = patch.dict(os.environ, {**ALERT_RUN, "FAKE_GH_DIR": str(self.gh.dir), "PATH": str(self.gh.bin) + os.pathsep + os.environ["PATH"]})
        environment.start()
        self.addCleanup(environment.stop)

    def write_summary(self, summary, name="summary.json"):
        path = self.root / name
        shards.write_json(path, summary)
        return path


class StaleWeightsAlertTests(unittest.TestCase):
    """stale_weights_alert: the three conditions, each at its exact boundary, and every summary it will not read."""

    def alert(self, summary, timeout=ALERT_TIMEOUT):
        return shards.stale_weights_alert(summary, timeout)

    def test_a_run_with_nothing_to_report_writes_nothing(self):
        self.assertIsNone(self.alert(alert_summary()))
        # Close to every limit at once, but over none of them.
        near = alert_summary(spec=alert_group(top=10000.0, unknown=999.0, heaviest=[("TestSlow", 119.9)]),
                             cmd=alert_group(top=10000.0, unknown=999.0, heaviest=[("TestSlow", 119.9)]),
                             planned=alert_planned(ALERT_LIMIT_MS, ALERT_LIMIT_MS))
        self.assertIsNone(self.alert(near))

    def test_the_unweighted_share_triggers_at_ten_percent_exactly(self):
        # 999 of 10000 s is 9.99%: no. 1000 is 10.0%: yes. The comparison is exact, not rounded.
        for unknown, triggers in ((0.0, False), (999.0, False), (999.9, False), (1000.0, True), (1000.1, True), (10000.0, True)):
            with self.subTest(unknown=unknown):
                alert = self.alert(alert_summary(spec=alert_group(top=10000.0, unknown=unknown)))
                if not triggers:
                    self.assertIsNone(alert)
                    continue
                self.assertEqual(list(alert["unweighted"]), ["spec"], "the group that is stale, and only it")
                self.assertEqual(alert["unweighted"]["spec"]["reasons"], ["share"])
                self.assertEqual(alert["planned"], {})
                self.assertAlmostEqual(alert["unweighted"]["spec"]["unknown_percent"], 100 * unknown / 10000.0)

    def test_the_other_group_is_judged_on_its_own(self):
        alert = self.alert(alert_summary(cmd=alert_group(top=500.0, unknown=60.0, count=2)))
        self.assertEqual((list(alert["unweighted"]), alert["unweighted"]["cmd"]["shards"]), (["cmd"], 2))

    def test_one_unweighted_test_triggers_at_120_seconds_exactly(self):
        for seconds, triggers in ((0.0, False), (119.0, False), (119.9, False), (120.0, True), (120.1, True), (500.0, True)):
            with self.subTest(seconds=seconds):
                # 0.1% of the measured time is unweighted, so only the test can trigger it.
                alert = self.alert(alert_summary(spec=alert_group(top=100000.0, unknown=100.0 + seconds, heaviest=[("TestSlow", seconds), ("TestFast", 1.0)])))
                if not triggers:
                    self.assertIsNone(alert)
                    continue
                self.assertEqual(alert["unweighted"]["spec"]["reasons"], ["test"])
                self.assertEqual(alert["unweighted"]["spec"]["heaviest_unknown"][0], {"name": "TestSlow", "seconds": seconds})

    def test_a_planned_shard_triggers_when_it_is_over_75_percent_of_the_timeout(self):
        self.assertEqual(ALERT_LIMIT_MS, 2_025_000, "75% of the 45 minute go test timeout")
        for milliseconds, triggers in ((0, False), (ALERT_LIMIT_MS - 1000, False), (ALERT_LIMIT_MS - 1, False), (ALERT_LIMIT_MS, False),
                                       (ALERT_LIMIT_MS + 1, True), (ALERT_LIMIT_MS + 1000, True), (ALERT_TIMEOUT * 1000, True)):
            with self.subTest(milliseconds=milliseconds):
                alert = self.alert(alert_summary(planned=alert_planned(cmd_ms=milliseconds)))
                if not triggers:
                    self.assertIsNone(alert, "exactly at the limit is within it")
                    continue
                self.assertEqual((alert["unweighted"], list(alert["planned"])), ({}, ["cmd"]))
                row = alert["planned"]["cmd"]
                self.assertEqual((row["shards"], row["largest_shard_seconds"]), (3, milliseconds / 1000))
                self.assertAlmostEqual(row["percent_of_timeout"], 100 * milliseconds / 1000 / ALERT_TIMEOUT)

    def test_the_limit_follows_the_timeout_it_is_given(self):
        for timeout in (600, 2700, 3000):
            limit = int(shards.PLANNED_SHARE_OF_TIMEOUT * timeout * 1000)
            with self.subTest(timeout=timeout):
                self.assertIsNone(self.alert(alert_summary(planned=alert_planned(spec_ms=limit, cmd_ms=1)), timeout))
                self.assertEqual(list(self.alert(alert_summary(planned=alert_planned(spec_ms=limit + 1, cmd_ms=1)), timeout)["planned"]), ["spec"])

    def test_every_condition_at_once_is_reported_for_its_group(self):
        spec = alert_group(top=1000.0, unknown=300.0, heaviest=[("TestSlow", 200.0)])
        alert = self.alert(alert_summary(spec=spec, planned=alert_planned(spec_ms=ALERT_LIMIT_MS + 1)))
        self.assertEqual(alert["unweighted"]["spec"]["reasons"], ["share", "test"])
        self.assertEqual(list(alert["planned"]), ["spec"])
        self.assertEqual(alert["run"], {"id": "700", "attempt": "1", "revision": ALERT_REVISION})
        self.assertEqual(alert["timeout_seconds"], ALERT_TIMEOUT)

    def test_a_group_with_a_single_shard_is_judged_by_its_planned_budget_alone(self):
        summary = alert_summary(planned={"spec": {"shards": 1, "largest_shard_ms": ALERT_LIMIT_MS + 1}})
        del summary["freshness"]["groups"]["spec"]
        alert = self.alert(summary)
        self.assertEqual((alert["unweighted"], alert["planned"]["spec"]["shards"]), ({}, 1))

    def test_a_summary_that_cannot_be_read_is_refused_not_passed(self):
        def with_(change):
            def edit(summary):
                change(summary)
                return summary
            return lambda: edit(alert_summary())
        def groups(summary):
            return summary["freshness"]["groups"]
        def planned(summary):
            return summary["freshness"]["planned_budget"]
        cases = {
            "not an object": lambda: [],
            "no freshness": with_(lambda s: s.pop("freshness")),
            "freshness is not an object": with_(lambda s: s.update(freshness=[])),
            "no groups": with_(lambda s: s["freshness"].pop("groups")),
            "no planned budget": with_(lambda s: s["freshness"].pop("planned_budget")),
            "planned budget is a list": with_(lambda s: s["freshness"].update(planned_budget=[])),
            "a measure that is a string": with_(lambda s: groups(s)["spec"].update(top_level_seconds="1000")),
            "a measure that is a bool": with_(lambda s: groups(s)["spec"].update(unknown_seconds=True)),
            "a negative measure": with_(lambda s: groups(s)["spec"].update(unknown_seconds=-1.0)),
            "a measure that is not finite": with_(lambda s: groups(s)["spec"].update(top_level_seconds=float("inf"))),
            "a measure that is NaN": with_(lambda s: groups(s)["cmd"].update(unknown_seconds=float("nan"))),
            "no measure": with_(lambda s: groups(s)["spec"].pop("top_level_seconds")),
            "a group that is not an object": with_(lambda s: groups(s).update(spec=5)),
            "a shard count that is a bool": with_(lambda s: groups(s)["spec"].update(shards=True)),
            "a shard count of zero": with_(lambda s: groups(s)["spec"].update(shards=0)),
            "heaviest tests that are not a list": with_(lambda s: groups(s)["spec"].update(heaviest_unknown={})),
            "more heaviest tests than are ever listed": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": f"TestA{i}", "seconds": 1.0} for i in range(6)])),
            "a heaviest test that is not an object": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=["TestA"])),
            "a test name that starts a workflow command": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": "TestEvil\n::error::injected", "seconds": 1.0}])),
            "a name that is not a test name": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": "not a test", "seconds": 1.0}])),
            "a name that mentions someone": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": "TestA@someone", "seconds": 1.0}])),
            "a name that is not a string": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": 5, "seconds": 1.0}])),
            "a heaviest test with string seconds": with_(lambda s: groups(s)["spec"].update(heaviest_unknown=[{"name": "TestA", "seconds": "5"}])),
            "a planned group that is not weighted": with_(lambda s: planned(s).update(rest={"shards": 1, "largest_shard_ms": 1})),
            "a planned entry that is not an object": with_(lambda s: planned(s).update(spec=5)),
            "a planned shard count of zero": with_(lambda s: planned(s)["spec"].update(shards=0)),
            "a planned size that is a float": with_(lambda s: planned(s)["spec"].update(largest_shard_ms=1.5)),
            "a planned size that is a bool": with_(lambda s: planned(s)["spec"].update(largest_shard_ms=True)),
            "a planned size that is negative": with_(lambda s: planned(s)["spec"].update(largest_shard_ms=-1)),
            "a planned size that is a string": with_(lambda s: planned(s)["spec"].update(largest_shard_ms="1")),
            "no samples": with_(lambda s: s.pop("samples")),
            "empty samples": with_(lambda s: s.update(samples=[])),
            "a sample without identity": with_(lambda s: s["samples"][0].pop("identity")),
            "two runs in one summary": with_(lambda s: s["samples"][1]["identity"].update(run_id="701")),
            "two revisions in one summary": with_(lambda s: s["samples"][1]["identity"].update(revision="b" * 40)),
            "a run id that is not a number": with_(lambda s: [x["identity"].update(run_id="abc") for x in s["samples"]]),
            "a run id of zero": with_(lambda s: [x["identity"].update(run_id="0") for x in s["samples"]]),
            "an attempt of zero": with_(lambda s: [x["identity"].update(run_attempt="0") for x in s["samples"]]),
            "a short revision": with_(lambda s: [x["identity"].update(revision="a" * 39) for x in s["samples"]]),
            "an upper case revision": with_(lambda s: [x["identity"].update(revision="A" * 40) for x in s["samples"]]),
        }
        for label, make in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.alert(make())
        for timeout in (0, -1, True, 2700.0, "2700", None):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                self.alert(alert_summary(), timeout)

    def test_the_text_holds_only_verified_numbers_and_quoted_test_names(self):
        spec = alert_group(top=1000.0, unknown=300.0, heaviest=[("TestSlow", 200.0), ("TestSlower", 130.4)])
        alert = self.alert(alert_summary(spec=spec, planned=alert_planned(cmd_ms=ALERT_LIMIT_MS + 1000)))
        body = shards.alert_issue_body(alert)
        self.assertIn("https://github.com/kjelly/pilot/actions/runs/700/attempts/1 (commit `" + ALERT_REVISION + "`)", body)
        self.assertIn("- `spec` (3 shards): 30.0% of the measured top-level test time (300 s of 1000 s) ran without a committed weight "
                      "(warning at 10%, failure on main at 15%); a test without a committed weight ran 120 s or more. "
                      "Heaviest without a weight: `TestSlow` 200 s, `TestSlower` 130 s.", body)
        self.assertIn("- `cmd`: the largest of 3 shards, planned from this run's own measurements, is 2026 s, 75.0% of the 2700 s go test timeout (limit 75%).", body)
        self.assertIn("shards` raised for its group", body, "a planned shard over the limit also says what to do about it")
        self.assertNotIn("@", body)
        self.assertTrue(body.endswith("\n"))
        # Without a planned shard over the limit, the text does not talk about shard counts.
        only_stale = shards.alert_issue_body(self.alert(alert_summary(spec=spec)))
        self.assertNotIn("raised for its group", only_stale)
        self.assertNotIn("go test timeout (limit", only_stale)

    def test_the_text_refuses_to_carry_an_at_sign(self):
        alert = self.alert(alert_summary(spec=alert_group(top=1000.0, unknown=300.0, heaviest=[("TestSlow", 200.0)])))
        alert["unweighted"]["spec"]["heaviest_unknown"][0]["name"] = "TestSlow@someone"
        with self.assertRaises(ValueError):
            shards.alert_issue_body(alert)


class PlannedBudgetSummaryTests(VerifiedRunFixture):
    """verify-run records the planned budget of the run it verifies, and it is the partition of the run's own weights."""

    def test_the_summary_carries_the_largest_planned_shard_of_each_weighted_group(self):
        elapsed = {**{name: 3.0 * (index + 1) for index, name in enumerate(SPEC_NAMES)}, **{name: 2.0 ** index for index, name in enumerate(CMD_NAMES)}}
        code, out, err, summary = self.verify([], elapsed=elapsed)
        self.assertEqual((code, err), (0, ""), err)
        planned = shards.read_json(summary)["freshness"]["planned_budget"]
        # The oracle is the weights file this very run would write, partitioned like the next run would partition it.
        reports = shards.verified_rows(sorted((self.root / "artifacts").glob("*/report.json")))
        written = shards.weights([report for report, _ in reports], [manifest for _, manifest in reports])["weights"]
        self.assertEqual(sorted(planned), ["cmd", "spec"])
        for group, names, count in (("spec", SPEC_NAMES, 3), ("cmd", CMD_NAMES, 2)):
            package = shards.PACKAGES[group]
            expected = shards.partition(names, count, written[package])
            with self.subTest(group=group):
                self.assertEqual(planned[group], {"shards": count, "largest_shard_ms": max(expected["totals_ms"])})
        # Not the plan the run was made with (every test at 1000 ms): the budget is recomputed from what the tests took.
        manifest = reports[0][1]
        self.assertNotEqual(planned["spec"]["largest_shard_ms"], max(manifest["totals_ms"]) if manifest["group"] == "spec" else None)
        self.assertGreater(planned["spec"]["largest_shard_ms"], 3000)

    def test_a_group_with_one_shard_has_its_whole_time_as_its_largest_shard(self):
        reports = write_run(self.root / "single", counts={"spec": 1}, elapsed={name: 2.5 for name in SPEC_NAMES})
        planned = shards.planned_budget(run_set_of(reports))
        self.assertEqual(planned["spec"], {"shards": 1, "largest_shard_ms": 2500 * len(SPEC_NAMES)})
        self.assertEqual(sorted(planned), ["cmd", "spec"])

    def test_a_weight_is_the_same_number_wherever_it_is_made(self):
        # A sub-millisecond test costs 1 ms, a half millisecond is rounded up, and the median is of the samples given.
        for samples, want in (([0.0004], 1), ([0.0], 1), ([1.0005], 1001), ([2.0], 2000), ([1.0, 3.0, 2.0], 2000), ([1.0, 3.0], 2000)):
            with self.subTest(samples=samples):
                self.assertEqual(shards.weight_ms(samples), want)
        reports = write_run(self.root / "run", elapsed={"TestSpec0": 0.0004, "TestSpec1": 1.0005, "TestSpec2": 7.0})
        run_set = run_set_of(reports)
        rows = shards.verified_rows(list(reports.values()))
        written = shards.weights([report for report, _ in rows], [manifest for _, manifest in rows])["weights"][SPEC]
        self.assertEqual((written["TestSpec0"], written["TestSpec1"], written["TestSpec2"]), (1, 1001, 7000))
        measured = {name: written[name] for name in SPEC_NAMES}
        self.assertEqual(shards.planned_budget(run_set)["spec"]["largest_shard_ms"], max(shards.partition(SPEC_NAMES, 3, measured)["totals_ms"]))

    def test_every_weight_counts_in_the_budget_of_a_group_with_one_shard(self):
        # With one shard the largest is the sum of all of them, so a conversion that rounds, floors or truncates differently
        # from weights() (0.0004 s, 1.0005 s and 2.0004 s are 1, 1001 and 2001 ms there) makes the budget differ from the file.
        elapsed = {"TestSpec0": 0.0004, "TestSpec1": 1.0005, "TestSpec2": 2.0004}
        reports = write_run(self.root / "single-weights", counts={"spec": 1}, elapsed=elapsed)
        rows = shards.verified_rows(list(reports.values()))
        written = shards.weights([report for report, _ in rows], [manifest for _, manifest in rows])["weights"][SPEC]
        self.assertEqual([written[name] for name in ("TestSpec0", "TestSpec1", "TestSpec2")], [1, 1001, 2001])
        planned = shards.planned_budget(run_set_of(reports))["spec"]
        self.assertEqual(planned, {"shards": 1, "largest_shard_ms": sum(written[name] for name in SPEC_NAMES)})
        self.assertEqual(planned["largest_shard_ms"], 1 + 1001 + 2001 + 6 * 1000)


class StaleWeightsAlertCliTests(VerifiedRunFixture):
    """alert-stale-weights through the real verify-run summary: what is printed, what is written, and which exit code."""

    def setUp(self):
        super().setUp()
        # The scratch directory of the verify fixture is the one the fake gh lives in.
        self.gh = AlertFakeGh(self.root)
        environment = patch.dict(os.environ, {**ALERT_RUN, "FAKE_GH_DIR": str(self.gh.dir), "PATH": str(self.gh.bin) + os.pathsep + os.environ["PATH"]})
        environment.start()
        self.addCleanup(environment.stop)

    def test_a_fresh_run_prints_a_notice_and_never_calls_gh(self):
        code, out, err, summary = self.verify([])
        self.assertEqual((code, err), (0, ""))
        code, out, err = cli("alert-stale-weights", summary)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("::notice title=Go shard weights::no stale-weights condition holds"), out)
        self.assertIn("nothing was written", out)
        self.assertEqual(self.gh.calls(), [])
        self.assertEqual(cli("alert-stale-weights", summary, "--dry-run"), (0, out, ""), "a dry run of a fresh run says the same")

    def test_a_stale_run_creates_the_issue_and_reads_it_back(self):
        # Three of nine equal spec tests (33%) had no weight: over every limit.
        code, out, err, summary = self.verify(["TestSpec0", "TestSpec1", "TestSpec2"])
        self.assertEqual((code, err), (0, ""))
        code, out, err = cli("alert-stale-weights", summary)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "alert-stale-weights: created https://github.com/kjelly/pilot/issues/100 and read it back\n")
        issue = self.gh.issue(100)
        self.assertEqual((issue["title"], issue["user"]["login"], [l["name"] for l in issue["labels"]], issue["state"]),
                         (shards.ALERT_TITLE, shards.ALERT_AUTHOR, ["tests-ci", "P3"], "open"))
        self.assertIn("- `spec` (3 shards): 33.3% of the measured top-level test time (30 s of 90 s) ran without a committed weight", issue["body"])
        self.assertIn("runs/700/attempts/1", issue["body"])

    def test_a_dry_run_prints_the_issue_and_never_calls_gh(self):
        code, out, err, summary = self.verify(["TestSpec0", "TestSpec1", "TestSpec2"])
        code, out, err = cli("alert-stale-weights", summary, "--dry-run")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith(f"title: {shards.ALERT_TITLE}\nlabels: tests-ci, P3\n\nWritten by CI"), out)
        self.assertIn("- `spec` (3 shards): 33.3%", out)
        self.assertEqual(self.gh.calls(), [])

    def test_a_planned_shard_over_the_limit_is_enough_by_itself(self):
        timeout = shards.go_test_timeout_seconds()
        limit = shards.PLANNED_SHARE_OF_TIMEOUT * timeout
        # One heavy test that has a weight (so nothing is unweighted): 1 ms over the limit is over, the limit itself is not.
        for seconds, triggers in ((limit - 1.0, False), (limit, False), (limit + 0.001, True), (timeout + 1.0, True)):
            with self.subTest(seconds=seconds):
                code, out, err, summary = self.verify([], name=f"planned-{seconds}", elapsed={"TestSpec0": seconds})
                self.assertEqual((code, err), (0, ""), err)
                self.assertEqual(shards.read_json(summary)["freshness"]["planned_budget"]["spec"]["largest_shard_ms"], shards.weight_ms([seconds]))
                code, out, err = cli("alert-stale-weights", summary, "--dry-run")
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(out.startswith("title: "), triggers, out)
                if triggers:
                    self.assertIn("- `spec`: the largest of 3 shards, planned from this run's own measurements,", out)
                    self.assertNotIn("without a committed weight", out)
                else:
                    self.assertIn("::notice", out)

    def test_a_summary_of_another_run_is_refused_whatever_it_says(self):
        code, out, err, summary = self.verify(["TestSpec0", "TestSpec1", "TestSpec2"])
        for name, value in (("GITHUB_RUN_ID", "701"), ("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_SHA", "b" * 40), ("GITHUB_REPOSITORY", "someone/pilot")):
            with self.subTest(name), patch.dict(os.environ, {name: value}):
                code, out, err = cli("alert-stale-weights", summary)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(f"alert-stale-weights: unusable input: the summary does not belong to this run: {name} differs", err)
        for name in ALERT_RUN:
            with self.subTest(unset=name):
                environment = {key: value for key, value in os.environ.items() if key != name}
                with patch.dict(os.environ, environment, clear=True):
                    code, out, err = cli("alert-stale-weights", summary, "--dry-run")
                self.assertEqual((code, out), (2, ""))
                self.assertIn(f"{name} is not set", err)
        self.assertEqual(self.gh.calls(), [])
        # A fresh run is checked the same way: a summary that is not this run's is no evidence that this run is fine.
        code, out, err, fresh = self.verify([], name="fresh")
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "701"}):
            self.assertEqual(cli("alert-stale-weights", fresh)[0], 2)

    def test_what_cannot_be_read_is_exit_2_and_never_a_pass_or_a_write(self):
        code, out, err, summary = self.verify(["TestSpec0", "TestSpec1", "TestSpec2"])
        old = shards.read_json(summary)
        del old["freshness"]["planned_budget"]
        without_planned = self.root / "old-summary.json"
        shards.write_json(without_planned, old)
        notjson = self.root / "not.json"
        notjson.write_text("not json")
        makefile = patch.object(shards, "go_test_timeout_seconds", side_effect=ValueError("expected exactly one recipe line"))
        for label, argv in (("no planned budget (a summary of another version)", [without_planned]), ("not json", [notjson]), ("missing file", [self.root / "missing.json"])):
            with self.subTest(label):
                code, out, err = cli("alert-stale-weights", *argv)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("alert-stale-weights: unusable input: "), err)
        with makefile:
            code, out, err = cli("alert-stale-weights", summary)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("expected exactly one recipe line", err)
        self.assertEqual(self.gh.calls(), [])


class StaleWeightsAlertDeliveryTests(AlertEnvironment):
    """The delivery of the one Issue against a gh that keeps real state."""

    BODY = "the numbers of this run\n"

    def deliver(self, body=None, seconds=20):
        return shards.deliver_stale_weights_alert(shards.ALERT_TITLE, self.BODY if body is None else body, gh=str(self.gh.path), seconds=seconds, log=self.logged.append)

    def setUp(self):
        super().setUp()
        self.logged = []

    def failure(self, **behavior):
        self.gh.set(**behavior)
        with self.assertRaises(shards.AlertError) as caught:
            self.deliver(seconds=2)
        return str(caught.exception)

    def test_it_creates_the_issue_with_both_labels_and_reads_it_back(self):
        self.assertEqual(self.deliver(), ("created", "https://github.com/kjelly/pilot/issues/100"))
        calls = self.gh.calls()
        self.assertEqual([c[1:] for c in calls[:2]], [["repos/kjelly/pilot/labels/tests-ci"], ["repos/kjelly/pilot/labels/P3"]], "both labels are checked first")
        self.assertEqual(calls[2], ["api", "--paginate", "--slurp", "repos/kjelly/pilot/issues?state=open&per_page=100"], "paginated REST, not search")
        self.assertEqual(calls[3], ["api", "--method", "POST", "repos/kjelly/pilot/issues", "-f", f"title={shards.ALERT_TITLE}", "-f", f"body={self.BODY}",
                                    "-f", "labels[]=tests-ci", "-f", "labels[]=P3"])
        self.assertEqual(calls[4], ["api", "repos/kjelly/pilot/issues/100"], "and it is read back")
        self.assertEqual(len(calls), 5)
        issue = self.gh.issue(100)
        self.assertEqual((issue["body"], [l["name"] for l in issue["labels"]]), (self.BODY, ["tests-ci", "P3"]))

    def test_it_updates_the_lowest_numbered_issue_that_is_ours(self):
        self.gh.seed(7, body="the numbers of an old run\n")
        self.assertEqual(self.deliver(), ("updated", "https://github.com/kjelly/pilot/issues/7"))
        self.assertEqual(self.gh.writes(), [["api", "--method", "PATCH", "repos/kjelly/pilot/issues/7", "-f", f"body={self.BODY}"]])
        self.assertEqual(self.gh.issue(7)["body"], self.BODY)
        self.assertEqual(self.gh.calls()[-1], ["api", "repos/kjelly/pilot/issues/7"])
        self.assertEqual(self.logged, [])

    def test_a_person_who_relabelled_it_is_not_overruled(self):
        # Labels are set when the Issue is created; afterwards they are the maintainers'. CI never removes or re-adds one.
        self.gh.seed(7, labels=["tests-ci", "P2"])
        self.assertEqual(self.deliver()[0], "updated")
        self.assertEqual([l["name"] for l in self.gh.issue(7)["labels"]], ["tests-ci", "P2"])
        self.assertEqual([c for c in self.gh.writes() if "labels" in " ".join(c)], [])

    def test_what_is_not_ours_is_never_edited(self):
        near = shards.ALERT_TITLE
        self.gh.set(list_includes_closed=True)
        self.gh.seed(3, pull_request=True)                                                   # a pull request with the title
        self.gh.seed(4, state="closed")                                                      # a closed Issue with the title
        self.gh.seed(5, user="kjelly")                                                       # opened by a person
        self.gh.seed(6, user="dependabot[bot]")                                              # another bot
        self.gh.seed(8, title=near + ".")                                                    # a near title
        self.gh.seed(9, title=near.lower())                                                  # another case
        self.gh.seed(10, title=" " + near)                                                   # a leading space
        before = {i["number"]: dict(i) for i in self.gh.load()}
        self.assertEqual(self.deliver(), ("created", "https://github.com/kjelly/pilot/issues/11"))
        self.assertEqual(len(self.gh.writes()), 1)
        self.assertEqual(self.gh.writes()[0][2], "POST")
        for number, issue in before.items():
            self.assertEqual(self.gh.issue(number), issue, f"issue {number} is not ours and was left alone")

    def test_two_that_are_ours_update_the_lowest_and_say_so(self):
        self.gh.seed(12, body="newer\n")
        self.gh.seed(5, body="older\n")
        self.assertEqual(self.deliver(), ("updated", "https://github.com/kjelly/pilot/issues/5"))
        self.assertEqual((self.gh.issue(5)["body"], self.gh.issue(12)["body"]), (self.BODY, "newer\n"))
        self.assertEqual(len(self.logged), 1)
        self.assertTrue(self.logged[0].startswith("::warning title=Several open stale-weights alerts::2 open Issues written by github-actions[bot] carry the alert title (#5, #12)"), self.logged)

    def test_it_looks_on_every_page_of_the_listing(self):
        self.gh.set(page_size=2)
        for number in (1, 2, 3, 4):
            self.gh.seed(number, title=f"another issue {number}", user="kjelly")
        self.gh.seed(5)
        self.assertEqual(self.deliver(), ("updated", "https://github.com/kjelly/pilot/issues/5"))
        self.assertEqual(self.gh.open_alerts(), [5])

    def test_two_runs_in_a_row_leave_one_open_issue(self):
        self.assertEqual(self.deliver("first run\n")[0], "created")
        self.assertEqual(self.deliver("second run\n"), ("updated", "https://github.com/kjelly/pilot/issues/100"))
        self.assertEqual(self.deliver("third run\n")[0], "updated")
        self.assertEqual(self.gh.open_alerts(), [100])
        self.assertEqual(self.gh.issue(100)["body"], "third run\n")
        self.assertEqual([c[2] for c in self.gh.writes()], ["POST", "PATCH", "PATCH"])

    def test_a_closed_alert_is_not_reopened_a_new_one_is_filed(self):
        self.gh.seed(5, state="closed")
        self.assertEqual(self.deliver()[0], "created")
        self.assertEqual((self.gh.issue(5)["state"], self.gh.open_alerts()), ("closed", [6]))

    def test_a_missing_label_writes_nothing(self):
        for missing in (["tests-ci"], ["P3"], ["tests-ci", "P3"]):
            with self.subTest(missing=missing):
                message = self.failure(missing_labels=missing)
                self.assertIn("cannot confirm that the label", message)
                self.assertIn("nothing was written", message)
                self.assertEqual(self.gh.writes(), [])
                self.assertEqual(self.gh.load(), [])

    def test_a_hung_listing_is_killed_and_nothing_is_written(self):
        started = time.monotonic()
        message = self.failure(list="hang")
        self.assertLess(time.monotonic() - started, 15, "the 60 s sleep of the fake gh was not waited for")
        self.assertIn("did not answer within 2 s", message)
        self.assertEqual(self.gh.writes(), [])

    def test_a_listing_that_is_not_a_listing_writes_nothing(self):
        # A listing with no page at all would read as "no open Issues", and file a second alert beside one that is there.
        self.gh.seed(5)
        for mode in ("fail", "garbage", "not-pages", "no-pages", "page-not-a-list"):
            with self.subTest(mode=mode):
                self.failure(list=mode)
                self.assertEqual(self.gh.writes(), [])
                self.assertEqual(self.gh.open_alerts(), [5])

    def test_a_listing_with_a_malformed_entry_writes_nothing(self):
        for label, entry in (("not an object", 5), ("no number", {"title": "x", "state": "open"}), ("a bool number", {"number": True, "title": "x", "state": "open"}),
                             ("no title", {"number": 4, "state": "open"}), ("no state", {"number": 4, "title": "x"})):
            with self.subTest(label):
                (self.gh.dir / "issues.json").write_text(json.dumps([entry]))
                self.assertIn("malformed", self.failure(list="raw"))
                self.assertEqual(self.gh.writes(), [])

    def test_a_creation_that_fails_or_hangs_is_not_delivered_and_the_next_run_finds_what_it_made(self):
        for mode in ("fail", "hang"):
            with self.subTest(mode=mode):
                self.assertIn("the creation did not complete (it may or may not have happened", self.failure(create=mode))
        self.gh.set(create="lost")                       # the Issue is made, the answer is lost
        self.assertIn("did not complete", self.failure(create="lost"))
        self.assertEqual(self.gh.open_alerts(), [100])
        self.gh.set(create="ok")
        self.assertEqual(self.deliver("next run\n"), ("updated", "https://github.com/kjelly/pilot/issues/100"))
        self.assertEqual(self.gh.open_alerts(), [100])

    def test_a_creation_that_answers_with_something_else_is_not_delivered(self):
        self.assertIn("with a URL that is not https://github.com/kjelly/pilot/issues/100", self.failure(create="nonurl"))
        (self.gh.dir / "issues.json").write_text("[]")      # the refused creation above did make an Issue: start again from none
        self.assertIn("gh did not answer with the created Issue", self.failure(create="noanswer"))

    def test_an_edit_that_answers_with_another_issue_is_not_delivered(self):
        # The answer is a real Issue, with its own URL, that is not the one that was edited: only its number says so.
        self.gh.seed(7)
        self.gh.seed(8, title="another issue", user="kjelly")
        self.assertIn("gh did not answer with the updated Issue", self.failure(patch="otherissue", other_number=8))

    def test_an_edit_that_fails_or_changes_nothing_is_not_delivered(self):
        self.gh.seed(7)
        self.assertIn("the update did not complete", self.failure(patch="fail"))
        self.assertIn("the update did not complete", self.failure(patch="hang"))
        self.assertIn("its body differ", self.failure(patch="ignored"))
        self.assertEqual(self.gh.issue(7)["body"], "an old alert\n")

    def test_what_is_read_back_has_to_be_what_was_written(self):
        # The read-back is the answer to "was it delivered": one field that differs is a failure, named, never a success.
        for label, readback, field in (("a title", {"title": "something else"}, "title"), ("labels", {"labels": [{"name": "tests-ci"}]}, "labels"),
                                       ("no labels", {"labels": []}, "labels"), ("a body", {"body": "another body"}, "body"),
                                       ("a closed Issue", {"state": "closed"}, "state"), ("another author", {"user": {"login": "kjelly"}}, "author"),
                                       ("another URL", {"html_url": "https://github.com/kjelly/pilot/issues/1"}, "url"),
                                       ("a pull request", {"pull_request": {}}, "pull request marker")):
            with self.subTest(label):
                self.gh.set(readback_as=readback)
                message = self.failure()
                self.assertIn(f"its {field}", message)
                self.assertIn("not known to be delivered", message)
                self.gh.set(readback_as={})
                self.gh.issues = []
                (self.gh.dir / "issues.json").write_text("[]")

    def test_a_readback_that_cannot_be_made_is_not_delivered(self):
        message = self.failure(readback="fail")
        self.assertIn("gh api failed", message)

    def test_line_endings_are_not_a_difference(self):
        self.gh.set(readback_as={"body": self.BODY.replace("\n", "\r\n")})
        self.assertEqual(self.deliver()[0], "created")

    def test_the_labels_that_were_not_applied_to_a_created_issue_fail_it(self):
        self.assertIn("its labels", self.failure(drop_labels=True))


class StaleWeightsAlertExitCodeTests(AlertEnvironment):
    """alert_stale_weights: what a failed delivery looks like to the job (exit 1, never a success message)."""

    def alert(self, summary, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shards.alert_stale_weights(self.write_summary(summary), gh=str(self.gh.path), seconds=kwargs.pop("seconds", 20), **kwargs)
        return code, out.getvalue(), err.getvalue()

    def stale(self):
        return alert_summary(spec=alert_group(top=1000.0, unknown=300.0, heaviest=[("TestSlow", 200.0)]))

    def test_a_delivered_alert_is_exit_0_and_says_what_was_done(self):
        code, out, err = self.alert(self.stale())
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "alert-stale-weights: created https://github.com/kjelly/pilot/issues/100 and read it back\n")

    def test_a_failed_delivery_is_exit_1_and_never_says_it_was_delivered(self):
        for behavior in ({"missing_labels": ["P3"]}, {"list": "fail"}, {"create": "fail"}, {"create": "nonurl"}, {"readback_as": {"title": "x"}}, {"drop_labels": True}):
            with self.subTest(**behavior):
                self.gh.set(missing_labels=[], list="ok", create="ok", readback_as={}, drop_labels=False)
                (self.gh.dir / "issues.json").write_text("[]")
                self.gh.set(**behavior)
                code, out, err = self.alert(self.stale(), seconds=2)
                self.assertEqual(code, 1)
                self.assertTrue(out.startswith("::error title=Go shard weights alert not delivered::the stale-weights alert is NOT known to be delivered: "), out)
                self.assertEqual(out.count("\n"), 1)
                self.assertTrue(err.startswith("alert-stale-weights: the stale-weights alert is NOT known to be delivered: "), err)
                self.assertNotIn("and read it back", out + err)

    def test_a_hung_gh_ends_the_job_in_exit_1_not_in_a_timeout(self):
        self.gh.set(list="hang")
        started = time.monotonic()
        code, out, err = self.alert(self.stale(), seconds=1)
        self.assertEqual(code, 1)
        self.assertLess(time.monotonic() - started, 20)
        self.assertIn("did not answer within 1 s", out)
        self.assertEqual(self.gh.writes(), [])

    def test_gh_missing_is_a_failed_delivery_too(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shards.alert_stale_weights(self.write_summary(self.stale()), gh=str(self.root / "no-such-gh"))
        self.assertEqual(code, 1)
        self.assertIn("cannot confirm that the label tests-ci exists", out.getvalue())

    def test_an_error_text_cannot_start_a_workflow_command(self):
        self.gh.set(list="fail")
        code, out, err = self.alert(self.stale(), seconds=2)
        self.assertEqual(code, 1)
        # The hostile text of gh's stderr is flattened into the one line of the command, where `::error::` is no command.
        self.assertEqual(out.count("\n"), 1)
        self.assertTrue(out.startswith("::error title=Go shard weights alert not delivered::"), out)
        self.assertIn("Server Error?::error::injected", out)
        self.assertNotIn("\n::", out + err)


REAL_ALERT_SUMMARIES = {
    "50930455755": {
        "identity": {"run_id": "50930455755", "run_attempt": "1", "revision": "3f46fe18eac0a7859a3d2a13fdb0b884b7b87c8b"},
        "groups": {
            "spec": {
                "shards": 6, "tests": 1065, "unknown_tests": 22, "top_level_seconds": 6291.11, "unknown_seconds": 52.45, "unknown_percent": 0.8337161486605703,
                "heaviest_unknown": [
                    {"name": "TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun", "seconds": 22.99},
                    {"name": "TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles", "seconds": 14.23},
                    {"name": "TestRegression_ThanosObjstoreFingerprintFollowsTheCA", "seconds": 9.5},
                    {"name": "TestRegression_DirectoryBindMountsDeclareHowTheirContentRestarts", "seconds": 2.33},
                    {"name": "TestRegression_PlaybooksNeverOptOutOfDynafileContainment", "seconds": 1.99},
                ],
            },
            "cmd": {
                "shards": 3, "tests": 1920, "unknown_tests": 32, "top_level_seconds": 2562.4, "unknown_seconds": 165.48, "unknown_percent": 6.458008117389947,
                "heaviest_unknown": [
                    {"name": "TestAgentControllerArtifactSHAIsOptionalAndResolvedFromTheSidecar", "seconds": 31.95},
                    {"name": "TestSiteYMLAgentControllerPartialLimit", "seconds": 23.52},
                    {"name": "TestSiteYMLAgentControllerUnassignedChangesNothing", "seconds": 23.33},
                    {"name": "TestSiteYMLAgentControllerTagsSelectItsTasksInAnsible", "seconds": 14.75},
                    {"name": "TestDiagnoseComponentSNMPKeepsContainerEnvironmentOutOfOutputAuditAndAnsibleLog", "seconds": 10.74},
                ],
            },
        },
    },
    "51004237796": {
        "identity": {"run_id": "51004237796", "run_attempt": "1", "revision": "fcd559ce5295a61f46f0861d3f226af7f18e1e14"},
        "groups": {
            "spec": {
                "shards": 6, "tests": 1065, "unknown_tests": 22, "top_level_seconds": 6258.610000000001, "unknown_seconds": 61.46, "unknown_percent": 0.9820071868993274,
                "heaviest_unknown": [
                    {"name": "TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun", "seconds": 27.73},
                    {"name": "TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles", "seconds": 16.47},
                    {"name": "TestRegression_ThanosObjstoreFingerprintFollowsTheCA", "seconds": 11.51},
                    {"name": "TestRegression_PlaybooksNeverOptOutOfDynafileContainment", "seconds": 2.66},
                    {"name": "TestRegression_DirectoryBindMountsDeclareHowTheirContentRestarts", "seconds": 1.94},
                ],
            },
            "cmd": {
                "shards": 3, "tests": 2002, "unknown_tests": 115, "top_level_seconds": 2979.07, "unknown_seconds": 687.35, "unknown_percent": 23.072636762479565,
                "heaviest_unknown": [
                    {"name": "TestRegression_LegitimateValuesAreWrittenIdenticallyByBothPolicies", "seconds": 137.9},
                    {"name": "TestRegression_ANameThatIsNotAPlainNameIsNeverWritten", "seconds": 97.11},
                    {"name": "TestRegression_RemoteEditStoresClientTextAsData", "seconds": 59.05},
                    {"name": "TestRegression_EveryTemplateShapeIsStoredAsData", "seconds": 31.49},
                    {"name": "TestLocalRawCommandIsNeverEvaluatedOnTheController", "seconds": 30.03},
                ],
            },
        },
    },
}


def real_alert_summary(run):
    """The verify-run summary of a real main run, reduced to what the alert reads (REAL_ALERT_SUMMARIES).

    Those two runs predate planned_budget, so a real one does not exist: the value below is the plan that today's committed
    weights make of each group (1070 s and 935 s, 40% and 35% of the timeout), within the limit, so what these two prove is the
    unweighted share and the unweighted tests; the planned shard is proved by the cases above."""
    fixture = REAL_ALERT_SUMMARIES[run]
    return {"schema_version": 1, "samples": [{"group": "spec", "identity": dict(fixture["identity"])}],
            "freshness": {"groups": copy.deepcopy(fixture["groups"]), "planned_budget": alert_planned(1_070_018, 934_634)}}


class RealRunAlertTests(AlertEnvironment):
    """The two real runs of main: one with nothing to say, one (cmd with 23% of its time unweighted, a test of 138 s) that
    had to say it. Run 51004237796 is also the run that failed `Enforce fresh Go shard weights`."""

    def environment(self, run):
        identity = REAL_ALERT_SUMMARIES[run]["identity"]
        return patch.dict(os.environ, {"GITHUB_RUN_ID": identity["run_id"], "GITHUB_RUN_ATTEMPT": identity["run_attempt"], "GITHUB_SHA": identity["revision"]})

    def test_the_run_with_6_5_percent_unweighted_writes_nothing(self):
        summary = self.write_summary(real_alert_summary("50930455755"))
        with self.environment("50930455755"):
            code, out, err = cli("alert-stale-weights", summary)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("::notice title=Go shard weights::no stale-weights condition holds"), out)
        self.assertEqual(self.gh.calls(), [])
        self.assertEqual(cli("enforce-freshness", summary), (0, "", ""), "and the enforce step passes it, at the new limit of 15%")

    def test_the_run_with_23_percent_unweighted_is_alerted(self):
        summary = self.write_summary(real_alert_summary("51004237796"))
        with self.environment("51004237796"):
            code, out, err = cli("alert-stale-weights", summary, "--dry-run")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Run: https://github.com/kjelly/pilot/actions/runs/51004237796/attempts/1 (commit `fcd559ce5295a61f46f0861d3f226af7f18e1e14`)", out)
            self.assertIn("- `cmd` (3 shards): 23.1% of the measured top-level test time (687 s of 2979 s) ran without a committed weight "
                          "(warning at 10%, failure on main at 15%); a test without a committed weight ran 120 s or more. Heaviest without a weight: "
                          "`TestRegression_LegitimateValuesAreWrittenIdenticallyByBothPolicies` 138 s, `TestRegression_ANameThatIsNotAPlainNameIsNeverWritten` 97 s", out)
            self.assertNotIn("- `spec`", out, "spec had 1% unweighted")
            self.assertEqual(self.gh.calls(), [])
            code, out, err = cli("alert-stale-weights", summary)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "alert-stale-weights: created https://github.com/kjelly/pilot/issues/100 and read it back\n")
        self.assertEqual(cli("enforce-freshness", summary)[0], 1, "the same run failed the enforce step, which the alert comes with")
        self.assertEqual(self.gh.open_alerts(), [100])

    def test_the_run_of_the_alert_does_not_fit_another_runs_environment(self):
        summary = self.write_summary(real_alert_summary("51004237796"))
        with self.environment("50930455755"):
            self.assertEqual(cli("alert-stale-weights", summary)[0], 2)


if __name__ == "__main__":
    unittest.main()

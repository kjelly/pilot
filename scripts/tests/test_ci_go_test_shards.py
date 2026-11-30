"""Fast evidence validation tests; no Go installation required."""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import shutil
import subprocess
import sys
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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Record and audit Go CI executions; raw streams stay in CI artifacts."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import time
import urllib.parse


SCHEMA = 1
GROUPS = ("spec", "cmd", "rest")
ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "scripts/ci-go-test-shards.json"
WEIGHTS = ROOT / "scripts/ci-go-test-weights.json"
PACKAGES = {"spec": "github.com/kjelly/pilot/internal/spec", "cmd": "github.com/kjelly/pilot/cmd/pilot/cmd", "rest": None}
# Artifact name of one shard of attempt N: ARTIFACT_BASE + "<N>-<shard>". The upload
# name, the download pattern and --artifact-prefix in ci.yml are written from it
# (cmd/pilot/cmd/ci_shards_test.go checks that); rerun_diagnosis parses with it.
ARTIFACT_BASE = "go-shard-"
ARTIFACT_NAME = re.compile(re.escape(ARTIFACT_BASE) + r"([1-9][0-9]{0,8})-(.+)")
# The one definition of "a top-level test name we are willing to partition, print or store".
TEST_NAME = re.compile(r"(?:Test|Example|Fuzz)\w*")
# Identity keys that must agree between the shards of one run (verify_run and complete_run_set).
IDENTITY_COMMON = ("revision", "tree", "dirty", "run_id", "run_attempt", "go_version", "platform", "go_environment", "goflags_hash")
# What the committed weights file records about each measured run (load_weights requires all of it).
PROVENANCE = ("dirty", "go_version", "platform", "revision", "run_attempt", "run_id", "tree")
# The groups whose partition reads measured weights: the ones with a fixed package.
WEIGHT_GROUPS = ("spec", "cmd")
# The most shards one spec or cmd group may have (load_config; rest is always one). Every shard
# is one Go job in each ansible lane (test and test-ansible-22), so a group that needs more than
# this many has first to be looked at (which tests take the time, can they be cut or sped up),
# not given one more job. The fewest shards a group needs for the go test -timeout is decided
# by scripts/tests/test_ci_go_test_shards.py::PlannedBudgetTests, whose failure names the number
# (min_shards_within_budget) and says so when even this many do not fit. Raise the limit here,
# deliberately, when that is the answer (TESTING.md 1.1).
MAX_SHARDS_PER_GROUP = 6
# Stale-weights guard (TESTING.md 1.1). U is the share of a group's measured top-level test
# time that ran without a committed weight when its partition was planned. verify-run warns
# at WARN_UNKNOWN_PERCENT or when one unweighted test ran WARN_UNKNOWN_TEST_SECONDS or more;
# enforce-freshness (main pushes and the nightly run) fails at ENFORCE_UNKNOWN_PERCENT; and
# alert-stale-weights (the same runs) files one Issue on the warn conditions or when the
# largest shard planned from the run's own measurements is over PLANNED_SHARE_OF_TIMEOUT of
# the go test timeout. With T the measured top-level time of a group and N its shards, the
# weighted tests spread evenly (T(1 - U)/N per shard) while the unweighted ones are planned at
# a default 1000 ms and can all land in one shard, so the largest shard is about
# T(1 + (N - 1)U)/N and runs slower on a busy runner. With the weights committed on
# 2026-12-23 (spec T about 6420 s over 6 shards, cmd T about 2804 s over 3) and the 45m
# (2700 s) go test timeout, that worst case is about 1873 s (69% of the timeout) for spec and
# 1215 s (45%) for cmd at U = 15%, against 2140 s (79%) and 1309 s (48%) at the 20% this was
# set to when spec had 3 shards, so 15% keeps both under PLANNED_SHARE_OF_TIMEOUT. The 15% is
# the maintainer's decision (kjelly/pilot#553, D4). Recompute it with this formula when T or
# N changes much, and change the value only on purpose. 10% is the early signal.
WARN_UNKNOWN_PERCENT = 10
ENFORCE_UNKNOWN_PERCENT = 15
WARN_UNKNOWN_TEST_SECONDS = 120
# The largest shard a partition plans may take at most this share of the go test -timeout; the
# rest is the room for a busy runner and for tests that have no weight yet. The one definition:
# the planned-budget tests, the shard counts of scripts/ci-go-test-shards.json and the alert
# read it here, and the timeout itself is read from the Makefile (go_test_timeout_seconds).
PLANNED_SHARE_OF_TIMEOUT = 0.75
HEAVIEST_UNKNOWN_LISTED = 5
# Refreshing the weights (refresh-weights). Only completed push runs of this workflow on main
# of this repository may feed them: a PR or a fork could otherwise skew the partition. A run
# that succeeded or failed qualifies; whether its evidence is usable is decided by the shard
# artifacts (fetch_run), not by the run's conclusion, because enforce-freshness turns a run
# red exactly when the weights have to be refreshed.
REFRESH_CONCLUSIONS = ("success", "failure")
REPOSITORY = "kjelly/pilot"
CI_WORKFLOW = "ci.yml"
CI_WORKFLOW_PATH = ".github/workflows/" + CI_WORKFLOW
REFRESH_RUNS = 5
REFRESH_MIN_RUNS = 3
REFRESH_SCAN_RUNS = 30
LISTED_RUNS = 100
# The runs on main whose shard evidence measures the weights: a push that ran the Go tests, and the
# nightly run. A push that reuses its pull request's validation (scripts/ci-validation-reuse.py) has
# no shard artifacts and is skipped as such, like an expired run.
REFRESH_EVENTS = frozenset({"push", "schedule"})
# Every gh call is bounded (AGENTS.md 5.8); a hung or failed call is an explicit failure.
GH_TIMEOUT_SECONDS = 120
# The stale-weights alert (alert-stale-weights, kjelly/pilot#553 D1): exactly one open Issue of this
# title, written by the Actions bot and labelled with ALERT_LABELS, holds the numbers of the latest
# run that showed a problem. Matching is exact on all three (an Issue a person retitled or opened
# is theirs and is never edited); CI never closes the Issue and never removes a label.
ALERT_TITLE = "CI: Go shard weights are stale or a planned shard is near the go test timeout"
ALERT_LABELS = ("tests-ci", "P3")
ALERT_AUTHOR = "github-actions[bot]"
ALERT_ISSUES_PER_PAGE = 100
REFRESH_DIRECTORY = ROOT / ".verification/go-weights"
# The shards of the groups the weights come from: spec-1-of-4, cmd-2-of-2, or spec when unsharded.
WEIGHT_SHARD = re.compile(r"(?:spec|cmd)(?:-[1-9][0-9]{0,2}-of-[1-9][0-9]{0,2})?")


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_config(path=CONFIG):
    value = read_json(path)
    if not isinstance(value, dict) or set(value) != {"schema_version", "groups"} or type(value["schema_version"]) is not int or value["schema_version"] != SCHEMA:
        raise ValueError("invalid shard configuration schema")
    groups = value["groups"]
    if not isinstance(groups, dict) or set(groups) != set(GROUPS):
        raise ValueError("configuration requires exactly spec, cmd and rest")
    for group, package in PACKAGES.items():
        row = groups[group]
        if not isinstance(row, dict) or set(row) != {"package", "shards"} or row["package"] != package:
            raise ValueError(f"invalid package for {group}")
        count = row["shards"]
        limit = 1 if group == "rest" else MAX_SHARDS_PER_GROUP
        if type(count) is not int or not 1 <= count <= limit:
            where = "rest is always one shard" if group == "rest" else "the limit is MAX_SHARDS_PER_GROUP in scripts/ci-go-test-shards.py"
            raise ValueError(f"invalid shard count for {group}: it takes 1 to {limit} shards ({where}; TESTING.md 1.1)")
    return value


def shard_entry(group, index, count):
    return {"shard": group if count == 1 else f"{group}-{index + 1}-of-{count}",
            "group": group, "index": index, "total": count}


def matrix(configuration):
    return {"include": [
        shard_entry(group, index, count)
        for group in GROUPS
        for count in [configuration["groups"][group]["shards"]]
        for index in range(count)]}


def package_inventory():
    groups = {}
    for group in GROUPS:
        output = subprocess.check_output(["bash", str(ROOT / "scripts/ci-go-test-packages.sh"), group], text=True)
        groups[group] = output.split()
        if not groups[group] or len(set(groups[group])) != len(groups[group]):
            raise ValueError(f"empty or duplicate package list for {group}")
        if group != "rest" and groups[group] != [PACKAGES[group]]:
            raise ValueError(f"unexpected {group} package set")
    all_packages = subprocess.check_output(["go", "list", "-race", "./..."], text=True).split()
    combined = sum(groups.values(), [])
    if len(set(combined)) != len(combined) or sorted(combined) != sorted(all_packages):
        raise ValueError("package groups do not cover the module exactly once")
    return groups


def discover(command, package, target):
    """Use the same race build/flags and TestMain as execution, capturing Go's list output."""
    path = Path(target) / "discovery.jsonl"
    with path.open("wb") as stdout, (Path(target) / "discovery.stderr.log").open("wb") as stderr:
        completed = subprocess.run([*command, "-list=^(Test|Example|Fuzz)"], stdout=stdout, stderr=stderr, check=False)
    if completed.returncode != 0:
        raise ValueError(f"Go discovery failed: exit {completed.returncode}")
    return discovered_names(path, package)


def discovered_names(path, package):
    # Also validate the package-level stream and its terminal success.
    parsed = events_report(path)
    if set(parsed["packages"]) != {package} or parsed["tests"]:
        raise ValueError("discovery returned unexpected packages or executed tests")
    names = []
    with Path(path).open(encoding="utf-8") as stream:
        for line in stream:
            event = strict_json(line)
            if event["Action"] != "output":
                continue
            output = event.get("Output", "")
            for name in output.splitlines():
                if TEST_NAME.fullmatch(name):
                    if name == "TestMain":
                        raise ValueError("TestMain is not a runnable test")
                    names.append(name)
                elif not (name == "PASS" or name.startswith(("ok\t", "ok  ", "?\t", "?   "))):
                    raise ValueError(f"unrecognized discovery output: {name[:200]}")
    if not names or len(set(names)) != len(names):
        raise ValueError("empty or duplicate test discovery")
    return sorted(names)


def partition(names, total, measured):
    if type(total) is not int or total < 1 or len(names) < total or len(set(names)) != len(names):
        raise ValueError("invalid or empty partition")
    if any(not isinstance(n, str) or not TEST_NAME.fullmatch(n) or n == "TestMain" for n in names):
        raise ValueError("invalid top-level test name")
    if not isinstance(measured, dict) or any(type(v) is not int or v <= 0 for v in measured.values()):
        raise ValueError("weights must be positive integer milliseconds")
    unknown = sorted(set(names) - measured.keys())
    obsolete = sorted(measured.keys() - set(names))
    costs = {name: measured.get(name, 1000) for name in sorted(names)}
    bins = [[] for _ in range(total)]
    totals = [0] * total
    for name in sorted(names, key=lambda n: (-costs[n], n)):
        index = min(range(total), key=lambda i: (totals[i], i))
        bins[index].append(name)
        totals[index] += costs[name]
    bins = [sorted(bucket) for bucket in bins]
    flat = sum(bins, [])
    if any(not bucket for bucket in bins) or sorted(flat) != sorted(names) or len(set(flat)) != len(flat):
        raise ValueError("partition does not cover every test exactly once")
    return {"discovered": sorted(names), "shards": bins, "weights_ms": costs,
            "totals_ms": totals, "unknown": unknown, "obsolete_weights": obsolete}


def go_test_timeout_seconds(makefile=None):
    """The go test -timeout of the Makefile's race recipe, in seconds: the Makefile is the one place that says it (AGENTS.md 5.7).

    `makefile` is the file's text (default: this checkout's Makefile). A recipe that changed shape is
    an error and a timeout is never guessed.
    """
    text = (ROOT / "Makefile").read_text(encoding="utf-8") if makefile is None else makefile
    found = re.findall(r"^\t.*\bgo test -race -count=1 -timeout ([0-9]+)m\b", text, re.M)
    if len(found) != 1:
        raise ValueError(f"expected exactly one `go test -race -count=1 -timeout <N>m` recipe line in the Makefile, found {found}; "
                         "if the recipe changed shape, teach go_test_timeout_seconds the new one (a timeout is never guessed)")
    return int(found[0]) * 60


def largest_planned_shard_seconds(names, measured, count):
    """The planned seconds of the largest of `count` shards: the real partition(), not a copy of it."""
    return max(partition(names, count, measured)["totals_ms"]) / 1000


def min_shards_within_budget(names, measured, timeout_seconds, share, limit=None):
    """The fewest shards (1..limit, default MAX_SHARDS_PER_GROUP) whose largest planned shard is at most share x timeout_seconds.

    None means that not even `limit` shards fit (nor one shard per test, when the group has fewer
    tests than `limit`): the answer is then not a bigger number, it is to look at the tests or to
    raise MAX_SHARDS_PER_GROUP on purpose. Nothing is ever cut down to the limit. partition() is
    not guaranteed to get better with every extra shard, so this is the fewest that fits, which is
    what the caller reports, not a claim about larger counts.
    """
    limit = MAX_SHARDS_PER_GROUP if limit is None else limit
    if not names:
        raise ValueError("invalid or empty partition")
    for count in range(1, min(limit, len(names)) + 1):
        if largest_planned_shard_seconds(names, measured, count) <= share * timeout_seconds:
            return count
    return None


def load_weights(path):
    value = read_json(path)
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value.get("schema_version") != SCHEMA or value.get("unit") != "milliseconds" or not value.get("sources"):
        raise ValueError("invalid measured weights metadata")
    if not isinstance(value["sources"], list):
        raise ValueError("weights sources must be a list")
    runs = set()
    for source in value["sources"]:
        if (not isinstance(source, dict) or source.get("dirty") is not False
                or any(not isinstance(source.get(key), str) or not re.fullmatch(r"[0-9a-f]{40}", source[key]) for key in ("revision", "tree"))
                or any(not isinstance(source.get(key), str) or not source[key] for key in ("run_id", "run_attempt", "go_version", "platform"))):
            raise ValueError("weights must identify their clean measured candidate and toolchain")
        # One entry per measured run: a run listed twice reads as two samples of the same measurement.
        if (source["run_id"], source["run_attempt"]) in runs:
            raise ValueError("weights sources list the same run and attempt more than once")
        runs.add((source["run_id"], source["run_attempt"]))
    measured = value.get("weights")
    if not isinstance(measured, dict) or not measured:
        raise ValueError("missing measured weights")
    for package, rows in measured.items():
        if not isinstance(package, str) or not isinstance(rows, dict) or any(type(v) is not int or v <= 0 for v in rows.values()):
            raise ValueError("invalid measured weights")
    return measured


def selector(names):
    if not names:
        raise ValueError("empty selector")
    return "^(" + "|".join(re.escape(name) for name in names) + ")$"


def verify_selection(parsed, manifest, index):
    if set(parsed["packages"]) != set(manifest["packages"]):
        raise ValueError("actual packages do not match the manifest")
    if manifest["group"] != "rest":
        actual = sorted(row["name"] for row in parsed["tests"] if "/" not in row["name"])
        if actual != manifest["shards"][index]:
            raise ValueError("actual top-level tests do not match the selected shard")


def prepare(command, target, group, index, config_path=CONFIG, weight_path=WEIGHTS):
    configuration = load_config(config_path)
    entries = matrix(configuration)["include"]
    entry = next((e for e in entries if e["group"] == group and e["index"] == index), None)
    if type(index) is not int or entry is None:
        raise ValueError("invalid shard index")
    packages = package_inventory()[group]
    manifest = {"schema_version": SCHEMA, "group": group, "packages": packages,
                "config_hash": file_hash(config_path), "weights_hash": None}
    if group != "rest":
        names = discover(command, packages[0], target)
        measured = {}
        if entry["total"] > 1:
            measured = load_weights(weight_path).get(packages[0], {})
            if not measured:
                raise ValueError(f"no measured weights for {packages[0]}")
            manifest["weights_hash"] = file_hash(weight_path)
        manifest.update(partition(names, entry["total"], measured))
        if entry["total"] > 1:
            command = [*command, "-run=" + selector(manifest["shards"][index])]
    else:
        manifest["shards"] = [None]
    write_json(Path(target) / "manifest.json", manifest)
    return command, manifest, entry


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def write_json(path, value):
    Path(path).write_text(canonical(value) + "\n", encoding="utf-8")


def strict_json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid number: {value}")))


def read_json(path):
    return strict_json(Path(path).read_text(encoding="utf-8"))


def events_report(path):
    """Validate package/test lifecycles, including legitimate skips and no-test packages."""
    with Path(path).open(encoding="utf-8") as stream:
        return _events_report(stream)


def _events_report(stream):
    packages = {}
    tests = {}
    for number, line in enumerate(stream, 1):
        if not line.endswith("\n"):
            raise ValueError(f"truncated JSON at line {number}")
        event = strict_json(line)
        if not isinstance(event, dict):
            raise ValueError(f"invalid event at line {number}")
        action, package, test = (event.get(k) for k in ("Action", "Package", "Test"))
        if action in {"build-output", "build-fail"}:
            if not isinstance(event.get("ImportPath"), str) or not event["ImportPath"]:
                raise ValueError("build event without ImportPath")
            if action == "build-fail":
                raise ValueError(f"build failure: {event['ImportPath']}")
            continue
        if not isinstance(package, str) or not package or not isinstance(action, str):
            raise ValueError(f"event without package/action at line {number}")
        if action not in {"start", "run", "pause", "cont", "pass", "skip", "fail", "output", "build-output", "build-fail"}:
            raise ValueError(f"unknown event action: {action}")
        if test is not None:
            if not isinstance(test, str) or not test:
                raise ValueError("invalid test name")
            key = (package, test)
            if key not in tests:
                if action != "run":
                    raise ValueError(f"test event before run: {key}")
                tests[key] = {"runs": 0, "verdict": None, "elapsed_seconds": None, "skip_reason": ""}
            row = tests[key]
            if row["verdict"] is not None:
                raise ValueError(f"test event after terminal: {key}")
            if action == "run":
                row["runs"] += 1
                if row["runs"] != 1:
                    raise ValueError(f"duplicate test run: {key}")
            elif action == "output":
                output = event.get("Output", "")
                if not isinstance(output, str):
                    raise ValueError("invalid test output")
                # Keep the last diagnostic, not Go's final '--- SKIP' marker.
                if output.strip() and not output.lstrip().startswith(("===", "---")):
                    row["skip_reason"] = output.strip()[:1000]
            elif action in {"pass", "skip", "fail"}:
                elapsed = event.get("Elapsed", 0)
                if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed) or elapsed < 0:
                    raise ValueError("invalid test elapsed time")
                row.update(verdict=action, elapsed_seconds=elapsed)
                if action != "skip":
                    row["skip_reason"] = ""
            elif action not in {"pause", "cont"}:
                raise ValueError(f"invalid test lifecycle action: {action}")
        else:
            row = packages.setdefault(package, {"started": False, "verdict": None, "elapsed_seconds": None})
            if row["verdict"] is not None:
                raise ValueError(f"package event after terminal: {package}")
            if action == "start":
                if row["started"]:
                    raise ValueError(f"duplicate package start: {package}")
                row["started"] = True
            elif action in {"pass", "skip", "fail"}:
                if not row["started"]:
                    raise ValueError(f"package terminal without start: {package}")
                elapsed = event.get("Elapsed", 0)
                if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed) or elapsed < 0:
                    raise ValueError("invalid package elapsed time")
                row.update(verdict=action, elapsed_seconds=elapsed)
            elif action != "output":
                raise ValueError(f"invalid package lifecycle action: {action}")
    if not packages:
        raise ValueError("empty Go event stream")
    for package, row in packages.items():
        if row["verdict"] not in {"pass", "skip"}:
            raise ValueError(f"package did not succeed: {package}")
    for (package, test), row in tests.items():
        if package not in packages or row["verdict"] not in {"pass", "skip"}:
            raise ValueError(f"test did not complete successfully: {package}/{test}")
    return {"packages": packages,
            "tests": [{"package": p, "name": n, **row} for (p, n), row in sorted(tests.items())]}


def identity():
    def output(*args):
        return subprocess.check_output(args, text=True, stderr=subprocess.PIPE).strip()
    return {"revision": output("git", "rev-parse", "HEAD"),
            "tree": output("git", "rev-parse", "HEAD^{tree}"),
            "dirty": bool(output("git", "status", "--porcelain", "--untracked-files=no")),
            "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
            "go_version": output("go", "version"),
            "go_environment": strict_json(output("go", "env", "-json", "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT")),
            "goflags_hash": hashlib.sha256(os.environ.get("GOFLAGS", "").encode()).hexdigest(),
            "platform": platform.system() + "/" + platform.machine()}


def record(command, directory, group, index=None, config_path=CONFIG, weight_path=WEIGHTS):
    """Run the unchanged suite with JSON enabled; never hide the child's exit status."""
    if not command or command[0:2] != ["go", "test"] or "-json" not in command:
        raise ValueError("record requires go test with -json")
    if "-race" not in command or "-count=1" not in command:
        raise ValueError("baseline requires -race -count=1")
    forbidden = {"run", "skip", "short", "bench", "fuzz", "list", "args"}
    # Go accepts one/two dashes and the test.* aliases in argv and GOFLAGS.
    # Check external options before prepare() adds our own shard selector.
    options = (arg.split("=", 1)[0].lstrip("-").removeprefix("test.")
               for arg in command[2:] + shlex.split(os.environ.get("GOFLAGS", ""))
               if arg.startswith("-"))
    if any(option in forbidden for option in options):
        raise ValueError("baseline must not filter the full suite")
    if group not in GROUPS:
        raise ValueError("unknown baseline group")
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=False)
    report = {"schema_version": SCHEMA, "mode": "baseline" if index is None else "shard", "group": group,
              "identity": identity(), "command": command,
              "started_at": datetime.now(timezone.utc).isoformat(), "success": False}
    started = time.monotonic()
    code = 2
    try:
        manifest = None
        if index is not None:
            command, manifest, entry = prepare(command, target, group, index, config_path, weight_path)
            report.update(command=command, shard=entry, manifest_digest=digest(manifest))
        with (target / "events.jsonl").open("wb") as stdout, (target / "stderr.log").open("wb") as stderr:
            code = subprocess.run(command, stdout=stdout, stderr=stderr, check=False).returncode
        report["exit_code"] = code
        parsed = events_report(target / "events.jsonl")
        if manifest is not None:
            verify_selection(parsed, manifest, index)
        report.update(parsed)
        report["success"] = code == 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        report["wall_seconds"] = time.monotonic() - started
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        write_json(target / "report.json", report)
    passed = sum(t["verdict"] == "pass" for t in report.get("tests", []))
    skipped = sum(t["verdict"] == "skip" for t in report.get("tests", []))
    print(f"Go {group}: exit={code}, verified={report['success']}, pass={passed}, skip={skipped}, seconds={report['wall_seconds']:.3f}", flush=True)
    if not report["success"]:
        # Keep failure diagnosis visible without flooding successful CI logs.
        for name in ("stderr.log", "events.jsonl"):
            path = target / name
            if path.exists():
                for line in path.read_text(errors="replace").splitlines()[-30:]:
                    print(line, file=sys.stderr)
        if "error" in report:
            print(report["error"], file=sys.stderr)
    return code if code > 0 else (128 - code if code < 0 else (0 if report["success"] else 2))


def verified_rows(paths):
    """Re-read every report's raw events; a shard report comes with its checked manifest (else None)."""
    rows = []
    for path in paths:
        path = Path(path)
        report = read_json(path)
        if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report.get("schema_version") != SCHEMA or report.get("success") is not True or report.get("exit_code") != 0:
            raise ValueError(f"unsuccessful report: {path}")
        parsed = events_report(path.parent / "events.jsonl")
        if parsed["packages"] != report.get("packages") or parsed["tests"] != report.get("tests"):
            raise ValueError(f"report does not match actual events: {path}")
        manifest = None
        if report.get("mode") == "shard":
            manifest = read_json(path.parent / "manifest.json")
            if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != SCHEMA:
                raise ValueError("invalid manifest schema")
            if report.get("manifest_digest") != digest(manifest):
                raise ValueError("manifest digest mismatch")
            verify_selection(parsed, manifest, report["shard"]["index"])
            if manifest["group"] != "rest" and discovered_names(path.parent / "discovery.jsonl", manifest["packages"][0]) != manifest["discovered"]:
                raise ValueError("manifest does not match actual discovery")
        rows.append((report, manifest))
    if not rows:
        raise ValueError("no reports supplied")
    return rows


def verified_reports(paths):
    return [report for report, _ in verified_rows(paths)]


def complete_run_set(rows, required_groups=()):
    """Check that the shard reports of ONE run are the complete, consistent run, and nothing else.

    `rows` is [(report, manifest)] from verified_rows. This is the part of verify_run that does
    not depend on the checkout it runs in (HEAD, the current configuration, the weights file
    and the module inventory), so it also holds for a historical run: the same identity, per
    group exactly the shard indexes 0..total-1 once, one manifest for the whole group, the
    partition rebuilt from that manifest's own weights, and the executed top-level tests
    equal to the discovered set exactly once. Failures say which rule broke and name only
    constants (groups, counts), never a name read from the downloaded reports.
    """
    if not rows:
        raise ValueError("no reports supplied")
    for report, manifest in rows:
        shard = report.get("shard")
        if (report.get("mode") != "shard" or not isinstance(report.get("identity"), dict) or not isinstance(manifest, dict)
                or not isinstance(shard, dict) or shard.get("group") not in GROUPS or report.get("group") != shard["group"]
                or type(shard.get("index")) is not int or type(shard.get("total")) is not int
                or not 0 <= shard["index"] < shard["total"] or shard != shard_entry(shard["group"], shard["index"], shard["total"])):
            raise ValueError("run set holds something other than a well-formed shard report with its manifest")
    first = rows[0][0]["identity"]
    for report, _ in rows:
        identity = report["identity"]
        if identity.get("dirty") is not False:
            raise ValueError("dirty candidate identity in a run set")
        if any(identity.get(key) != first.get(key) for key in ("run_id", "run_attempt")):
            raise ValueError("mixed run or attempt in a run set")
        if any(identity.get(key) != first.get(key) for key in IDENTITY_COMMON):
            raise ValueError("mixed candidate or toolchain identity in a run set")
    by_group = {}
    for report, manifest in rows:
        by_group.setdefault(report["shard"]["group"], []).append((report, manifest))
    for group in required_groups:
        if group not in by_group:
            raise ValueError(f"incomplete run set: no shards of {group}")
    groups = {}
    for group in GROUPS:
        if group not in by_group:
            continue
        members = sorted(by_group[group], key=lambda row: row[0]["shard"]["index"])
        counts = {report["shard"]["total"] for report, _ in members}
        if len(counts) != 1:
            raise ValueError(f"shards of {group} disagree about the shard count")
        total = counts.pop()
        indexes = [report["shard"]["index"] for report, _ in members]
        if len(set(indexes)) != len(indexes):
            raise ValueError(f"duplicate shard index in {group}")
        # Bounded by the reports supplied, whatever `total` a report claims.
        if indexes != list(range(len(indexes))) or len(indexes) != total:
            raise ValueError(f"incomplete shard set: {len(indexes)} of {total} shards of {group}")
        manifest = members[0][1]
        if any(other != manifest for _, other in members):
            raise ValueError(f"shards of {group} disagree about the full partition")
        if manifest.get("group") != group:
            raise ValueError(f"the manifest of {group} belongs to another group")
        if group != "rest":
            if manifest.get("packages") != [PACKAGES[group]]:
                raise ValueError(f"the manifest of {group} does not name its fixed package")
            try:
                unknown = set(manifest["unknown"])
                measured = {name: weight for name, weight in manifest["weights_ms"].items() if name not in unknown}
                rebuilt = partition(manifest["discovered"], total, measured)
                obsolete = manifest["obsolete_weights"]
                # The manifest's own `obsolete_weights` came from the weights file of that run, which
                # is not part of it, so only its shape is checked; every other field is rebuilt.
                same = all(rebuilt[key] == manifest[key] for key in rebuilt if key != "obsolete_weights")
                same = same and isinstance(obsolete, list) and all(isinstance(name, str) for name in obsolete) \
                    and obsolete == sorted(obsolete) and not set(obsolete) & set(manifest["discovered"])
            except (KeyError, TypeError, AttributeError):
                raise ValueError(f"the manifest of {group} is malformed") from None
            if not same:
                raise ValueError(f"the manifest of {group} is not the partition of its own weights")
            names = [row["name"] for report, _ in members for row in report["tests"] if "/" not in row["name"]]
            if len(names) != len(set(names)) or sorted(names) != manifest["discovered"]:
                raise ValueError(f"the executed top-level tests of {group} do not cover the discovered tests exactly once")
        elif manifest.get("shards") != [None] or not manifest.get("packages"):
            raise ValueError("invalid rest manifest")
        groups[group] = {"total": total, "manifest": manifest, "reports": [report for report, _ in members]}
    return {"identity": first, "groups": groups}


def directory_set_error(root, wanted):
    """Name what is wrong with the downloaded directory set; the rejection itself is unchanged.

    The text only carries matrix-derived names and counts: a name found in the
    download is never echoed, because the log would read it as a workflow command.
    """
    message = "artifact directory set does not match the expected matrix"
    if not root.is_dir():
        return message + ": the artifact directory does not exist"
    present = {p.name: p for p in root.iterdir()}
    details = []
    missing = sorted(wanted - present.keys())
    if missing:
        details.append("missing " + ", ".join(missing))
    unexpected = len(present.keys() - wanted)
    if unexpected:
        details.append(f"{unexpected} unexpected")
    not_directories = sorted(name for name in wanted & present.keys() if not present[name].is_dir())
    if not_directories:
        details.append("not a directory: " + ", ".join(not_directories))
    return message + (": " + "; ".join(details) if details else "")


def verify_run(directory, config_path=CONFIG, weight_path=WEIGHTS, expected_identity=None, prefix=""):
    """Gate image on the exact matrix artifacts, independently rechecking all event streams."""
    configuration = load_config(config_path)
    entries = matrix(configuration)["include"]
    root = Path(directory)
    if not re.fullmatch(r"[\w-]*", prefix):
        raise ValueError("invalid artifact prefix")
    wanted = {prefix + entry["shard"] for entry in entries}
    if not root.is_dir() or {p.name for p in root.iterdir()} != wanted or any(not p.is_dir() for p in root.iterdir()):
        raise ValueError(directory_set_error(root, wanted))
    reports = verified_reports([root / (prefix + e["shard"]) / "report.json" for e in entries])
    identities = [r["identity"] for r in reports]
    expected_identity = expected_identity or identities[0]
    for ident in identities:
        if ident.get("dirty") is not False or any(ident.get(k) != expected_identity.get(k) for k in IDENTITY_COMMON):
            raise ValueError("mixed or dirty candidate/run/toolchain identity")
    per_group = {}
    manifests = []
    for entry, report in zip(entries, reports):
        if report.get("mode") != "shard" or report.get("group") != entry["group"] or report.get("shard") != entry:
            raise ValueError("artifact shard identity does not match the matrix")
        manifest = read_json(root / (prefix + entry["shard"]) / "manifest.json")
        manifests.append(manifest)
        if manifest["group"] != entry["group"] or manifest["config_hash"] != file_hash(config_path):
            raise ValueError("artifact uses the wrong configuration")
        expected_hash = file_hash(weight_path) if entry["total"] > 1 else None
        if manifest["weights_hash"] != expected_hash:
            raise ValueError("artifact uses the wrong weights")
        if entry["group"] in per_group and manifest != per_group[entry["group"]]:
            raise ValueError("shards disagree about the full partition")
        per_group[entry["group"]] = manifest
    package_sets = []
    actual_inventory = package_inventory()
    for group, manifest in per_group.items():
        package_sets.extend(manifest["packages"])
        if manifest["packages"] != actual_inventory[group]:
            raise ValueError("manifest packages differ from the current module inventory")
        if group == "rest":
            if manifest["shards"] != [None] or not manifest["packages"]:
                raise ValueError("invalid rest manifest")
        else:
            if manifest["packages"] != [PACKAGES[group]]:
                raise ValueError("manifest changed a fixed package")
            measured = load_weights(weight_path).get(PACKAGES[group], {}) if configuration["groups"][group]["shards"] > 1 else {}
            rebuilt = partition(manifest["discovered"], configuration["groups"][group]["shards"], measured)
            for key in rebuilt:
                if rebuilt[key] != manifest[key]:
                    raise ValueError("invalid full partition")
    if len(package_sets) != len(set(package_sets)):
        raise ValueError("overlapping packages in artifacts")
    # The checkout-independent rules, shared with the weights writer: they must hold as well.
    run_set = complete_run_set(list(zip(reports, manifests)), GROUPS)
    summary = summarize(reports)
    summary["freshness"] = freshness(run_set)
    summary["freshness"]["planned_budget"] = planned_budget(run_set)
    return summary


def compare(directory, control_paths, config_path=CONFIG, weight_path=WEIGHTS, expected_identity=None, prefix=""):
    """Compare full and partitioned observations from the same immutable candidate."""
    summary = verify_run(directory, config_path, weight_path, expected_identity, prefix)
    entries = matrix(load_config(config_path))["include"]
    reports = verified_reports([Path(directory) / (prefix + e["shard"]) / "report.json" for e in entries])
    controls = verified_reports(control_paths)
    expected_identity = expected_identity or reports[0]["identity"]
    if sorted(r.get("group") for r in controls) != ["cmd", "spec"]:
        raise ValueError("comparison requires exactly one complete cmd and spec control")
    comparisons = []
    for control in controls:
        group = control["group"]
        if control.get("mode") != "baseline" or control["identity"] != expected_identity:
            raise ValueError("comparison control uses another candidate, run or environment")
        if set(control["packages"]) != {PACKAGES[group]}:
            raise ValueError("comparison control is not the complete target package")
        selected = [r for r in reports if r["group"] == group]
        def observations(rows):
            out = {}
            for row in rows:
                key = (row["package"], row["name"])
                if key in out:
                    raise ValueError(f"duplicate observation in comparison: {key}")
                out[key] = (row["verdict"], row["skip_reason"] if row["verdict"] == "skip" else "")
            return out
        full = observations(control["tests"])
        split = observations([t for r in selected for t in r["tests"]])
        if full != split:
            differences = sorted(key for key in set(full) | set(split) if full.get(key) != split.get(key))
            raise ValueError(f"full/shard verdict or skip mismatch: {differences[:10]}")
        longest = max(r["wall_seconds"] for r in selected)
        comparisons.append({"group": group, "observations": len(full), "full_seconds": control["wall_seconds"],
                            "max_shard_seconds": longest, "speedup": control["wall_seconds"] / longest if longest else None})
    return {"schema_version": SCHEMA, "identity": expected_identity, "comparisons": comparisons, "shards": summary}


# Why "this shard has no artifact of this attempt but an earlier attempt has one"
# means "this shard was not re-run in this attempt", the premise rerun_diagnosis rests
# on. ci.yml pins each link (cmd/pilot/cmd/ci_shards_test.go::TestCIGoShardEvidence):
#   - go-test-results has `needs: [changes, test]` and an `if:` with no status
#     function, so success() is implied: it only runs once every shard job succeeded;
#   - the shard upload is `if: always()` with `if-no-files-found: error`, so a shard
#     job that ran in attempt N always has an attempt-N artifact;
#   - so when go-test-results runs in attempt N, a shard without an attempt-N artifact
#     did not run in attempt N: GitHub's "Re-run failed jobs" carried its earlier
#     success over, and its evidence is only in the earlier attempt's artifact.
def artifact_listing(pages):
    """Validate `gh api --paginate --slurp .../artifacts`: the listed artifacts and whether the listing is whole."""
    if not isinstance(pages, list) or not pages:
        raise ValueError("invalid artifact listing: expected a list of pages")
    totals, listed = set(), []
    for page in pages:
        if not isinstance(page, dict) or type(page.get("total_count")) is not int or not isinstance(page.get("artifacts"), list):
            raise ValueError("invalid artifact listing page")
        totals.add(page["total_count"])
        for artifact in page["artifacts"]:
            if not isinstance(artifact, dict) or not isinstance(artifact.get("name"), str) or type(artifact.get("expired", False)) is not bool:
                raise ValueError("invalid artifact listing entry")
            listed.append(artifact)
    return listed, len(totals) == 1 and len(listed) == next(iter(totals))


def rerun_diagnosis(entries, attempt, pages):
    """Say why this attempt's shard artifacts are not the whole matrix. Pure, diagnosis only.

    `pages` is the JSON of `gh api --paginate --slurp .../runs/<id>/artifacts`: a
    list of {"total_count", "artifacts": [{"name", "expired"}]}. Nothing here
    reads an artifact or feeds verify_run, and nothing makes a rejected run pass:
    it only names the cause. A partial rerun is claimed only for attempt > 1, when
    at least one matrix shard has no unexpired artifact of this attempt and every
    such shard has one from an earlier attempt. The result is None when attempt > 1
    and every shard has an artifact of this attempt (nothing to explain), otherwise
    a dict whose "reason" is "partial-rerun" (the claim: "stale" maps each shard's
    highest earlier attempt to the matrix shards that stop there), or one of the
    no-claim reasons "incomplete-listing", "first-attempt", "no-earlier-artifacts".
    """
    if type(attempt) is not int or attempt < 1:
        raise ValueError("invalid run attempt")
    listed, complete = artifact_listing(pages)
    if not complete:
        # A listing that stops early could hide the very artifact that would
        # contradict a claim, so it supports none.
        return {"reason": "incomplete-listing"}
    shards = [entry["shard"] for entry in entries]
    attempts = {shard: set() for shard in shards}
    for artifact in listed:
        # Expired artifacts are gone; the summary, validation and buildx artifacts,
        # unknown shards and anything not exactly <base><attempt>-<shard> are noise.
        found = ARTIFACT_NAME.fullmatch(artifact["name"])
        if found and not artifact.get("expired", False) and found.group(2) in attempts:
            attempts[found.group(2)].add(int(found.group(1)))
    if attempt == 1:
        return {"reason": "first-attempt"}
    missing = [shard for shard in shards if attempt not in attempts[shard]]
    if not missing:
        return None
    earlier = {shard: max((n for n in attempts[shard] if n < attempt), default=None) for shard in missing}
    unexplained = [shard for shard in missing if earlier[shard] is None]
    if unexplained:
        return {"reason": "no-earlier-artifacts", "shards": unexplained}
    stale = {}
    for shard in missing:
        stale.setdefault(earlier[shard], []).append(shard)
    return {"reason": "partial-rerun", "stale": {n: stale[n] for n in sorted(stale)}}


def rerun_annotation(diagnosis, attempt, run_id=None):
    """The one workflow-command line for a diagnosis: an error only for a partial rerun."""
    reason = diagnosis["reason"] if diagnosis else None
    if reason == "partial-rerun":
        stale = "; ".join(f"shards {','.join(shards)} only have attempt {earlier} artifacts"
                          for earlier, shards in diagnosis["stale"].items())
        rerun = f"gh run rerun {run_id}" if isinstance(run_id, str) and re.fullmatch(r"[0-9]{1,20}", run_id) else "gh run rerun <run-id>"
        return (f'::error title=Partial rerun::partial rerun: {stale}; '
                f'use "Re-run all jobs" ({rerun} without --failed) or push a new commit')
    if reason == "incomplete-listing":
        return "::notice::no partial rerun claimed: this run's artifact listing is incomplete, so it cannot be told whether older attempts hold the missing shards"
    if reason == "first-attempt":
        return "::notice::no partial rerun: this is attempt 1, so no earlier attempt can hold a shard"
    if reason == "no-earlier-artifacts":
        return ("::notice::no partial rerun claimed: shards " + ",".join(diagnosis["shards"]) +
                f" have no attempt {attempt} artifact and no unexpired artifact of an earlier attempt (expired or never uploaded)")
    return f"::notice::no partial rerun: every shard has an attempt {attempt} artifact"


def explain_rerun(artifacts_path, attempt=None, config_path=CONFIG, environ=None):
    """Print the diagnosis for a run's artifact listing; exit 2 only when the input is unusable."""
    environ = os.environ if environ is None else environ
    try:
        attempt = attempt if attempt is not None else environ.get("GITHUB_RUN_ATTEMPT")
        if not isinstance(attempt, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", attempt):
            raise ValueError("invalid run attempt: pass --attempt or set GITHUB_RUN_ATTEMPT")
        attempt = int(attempt)
        entries = matrix(load_config(config_path))["include"]
        diagnosis = rerun_diagnosis(entries, attempt, read_json(artifacts_path))
    except (KeyError, ValueError, OSError, RecursionError) as error:
        # One line, no raw input: the log would read a line that starts with :: as a command.
        print("explain-rerun: " + re.sub(r"[^\w .,:;()=/'-]", "?", str(error))[:200], file=sys.stderr)
        return 2
    print(rerun_annotation(diagnosis, attempt, environ.get("GITHUB_RUN_ID")))
    return 0


def weight_ms(samples):
    """A top-level test's weight in milliseconds from its measured seconds: the median, rounded up, at least 1 ms.

    The one conversion of the weights file (weights) and of the planned budget of a run (planned_budget).
    """
    return max(1, math.ceil(statistics.median(samples) * 1000))


def provenance(identity):
    return {key: identity[key] for key in PROVENANCE if key in identity}


def weights(reports, manifests=None):
    """Measured top-level milliseconds per test, as the weights file records them.

    Two kinds of input, each only after verified_rows(): a clean full baseline report, or the
    shard reports of a run with their manifests (`manifests` is parallel to `reports`), which
    must be a complete run set (complete_run_set) holding every weighted group. Several runs
    can be given: each test takes the median of the samples it has (a test that is new has
    fewer), and `sources` lists each (run_id, run_attempt) once.
    """
    manifests = [None] * len(reports) if manifests is None else list(manifests)
    if len(manifests) != len(reports):
        raise ValueError("every report needs its manifest slot")
    samples = {}
    sources = {}
    runs = {}

    def sample(row):
        if "/" not in row["name"]:
            samples.setdefault((row["package"], row["name"]), []).append(row["elapsed_seconds"])

    for report, manifest in zip(reports, manifests):
        identity = report["identity"]
        if report.get("mode") == "baseline":
            if identity.get("dirty") is not False:
                raise ValueError("weights require a clean, full baseline")
            sources[canonical(provenance(identity))] = provenance(identity)
            for row in report["tests"]:
                sample(row)
        elif report.get("mode") == "shard" and manifest is not None:
            runs.setdefault((identity.get("run_id"), identity.get("run_attempt")), []).append((report, manifest))
        else:
            raise ValueError("weights require a clean, full baseline or the verified shard reports of a complete run")
    for rows in runs.values():
        run_set = complete_run_set(rows, WEIGHT_GROUPS)
        sources[canonical(provenance(run_set["identity"]))] = provenance(run_set["identity"])
        for group in WEIGHT_GROUPS:
            for report in run_set["groups"][group]["reports"]:
                for row in report["tests"]:
                    sample(row)
    if not samples:
        raise ValueError("the reports have no top-level tests")
    listed = sorted(sources.values(), key=lambda source: (str(source.get("run_id")), str(source.get("run_attempt")), canonical(source)))
    if len({(source.get("run_id"), source.get("run_attempt")) for source in listed}) != len(listed):
        raise ValueError("one run and attempt is recorded with two different identities")
    values = {}
    for (package, test), elapsed in sorted(samples.items()):
        if not TEST_NAME.fullmatch(test):
            raise ValueError("invalid top-level test name")
        values.setdefault(package, {})[test] = weight_ms(elapsed)
    return {"schema_version": SCHEMA, "unit": "milliseconds", "sources": listed, "weights": values}


def summarize(reports):
    return {"schema_version": SCHEMA, "samples": [
        {"group": r["group"], "identity": r["identity"], "wall_seconds": r["wall_seconds"],
         "package_count": len(r["packages"]),
         "top_level_count": sum("/" not in t["name"] for t in r["tests"]),
         "skips": [{"package": t["package"], "name": t["name"], "reason": t["skip_reason"]}
                   for t in r["tests"] if t["verdict"] == "skip"]} for r in reports]}


def percent(part, whole):
    return 100.0 * part / whole if whole > 0 else 0.0


def freshness(run_set):
    """How much of each weighted group's measured top-level time had no committed weight. Pure.

    `run_set` is complete_run_set()'s result, so this also works on a historical run and
    never looks at the checkout. A group with a single shard plans without weights and has no
    number. Names come out of the verified manifest only, and are checked again: they reach
    workflow-command lines (freshness_annotations).
    """
    groups = {}
    for group in WEIGHT_GROUPS:
        info = run_set["groups"].get(group)
        if info is None or info["total"] < 2:
            continue
        manifest = info["manifest"]
        unknown = set(manifest["unknown"])
        shards, heaviest = [], []
        for index, report in enumerate(info["reports"]):
            rows = [(row["name"], row["elapsed_seconds"]) for row in report["tests"] if "/" not in row["name"]]
            without = [(name, seconds) for name, seconds in rows if name in unknown]
            heaviest.extend(without)
            actual, missing = math.fsum(seconds for _, seconds in rows), math.fsum(seconds for _, seconds in without)
            shards.append({"index": index, "planned_seconds": manifest["totals_ms"][index] / 1000,
                           "actual_seconds": actual, "unknown_seconds": missing, "unknown_percent": percent(missing, actual)})
        heaviest.sort(key=lambda row: (-row[1], row[0]))
        listed = [{"name": name, "seconds": seconds} for name, seconds in heaviest[:HEAVIEST_UNKNOWN_LISTED]]
        if any(not TEST_NAME.fullmatch(row["name"]) for row in listed):
            raise ValueError("invalid top-level test name")
        total, missing = math.fsum(row["actual_seconds"] for row in shards), math.fsum(row["unknown_seconds"] for row in shards)
        groups[group] = {"shards": info["total"], "tests": len(manifest["discovered"]), "unknown_tests": len(unknown),
                         "top_level_seconds": total, "unknown_seconds": missing, "unknown_percent": percent(missing, total),
                         "per_shard": shards, "heaviest_unknown": listed}
    return {"thresholds": {"warn_unknown_percent": WARN_UNKNOWN_PERCENT, "enforce_unknown_percent": ENFORCE_UNKNOWN_PERCENT,
                           "warn_unknown_test_seconds": WARN_UNKNOWN_TEST_SECONDS},
            "groups": groups}


def planned_budget(run_set):
    """The largest planned shard of each weighted group, had this run's own measurements been its weights. Pure.

    `run_set` is complete_run_set()'s result. Each top-level test is costed as weights() would record it from
    this run alone (weight_ms), and the group's tests are partitioned over the shard count the run used by
    the real partition(): the shard a refresh from this run would plan with the committed configuration.
    Unlike freshness(), a group with one shard is included (its whole time is then the largest shard).
    """
    groups = {}
    for group in WEIGHT_GROUPS:
        info = run_set["groups"].get(group)
        if info is None:
            continue
        measured = {row["name"]: weight_ms([row["elapsed_seconds"]])
                    for report in info["reports"] for row in report["tests"] if "/" not in row["name"]}
        planned = partition(info["manifest"]["discovered"], info["total"], measured)
        groups[group] = {"shards": info["total"], "largest_shard_ms": max(planned["totals_ms"])}
    return groups


def unknown_at_least(stats, limit):
    """Whether the unweighted share of a group's measured time is `limit` percent or more (exact, no rounding)."""
    return stats["top_level_seconds"] > 0 and stats["unknown_seconds"] * 100 >= stats["top_level_seconds"] * limit


def unknown_share_warns(stats):
    return unknown_at_least(stats, WARN_UNKNOWN_PERCENT)


def unknown_test_warns(stats):
    return any(row["seconds"] >= WARN_UNKNOWN_TEST_SECONDS for row in stats["heaviest_unknown"])


def freshness_warns(stats):
    return unknown_share_warns(stats) or unknown_test_warns(stats)


def freshness_annotations(summary):
    """One ::warning per group whose weights have gone stale; every number and name is verified data."""
    lines = []
    for group in GROUPS:
        stats = summary["groups"].get(group)
        if stats is None or not freshness_warns(stats):
            continue
        heaviest = ", ".join(f"{row['name']} {row['seconds']:.0f} s" for row in stats["heaviest_unknown"])
        lines.append(f"::warning title=Go shard weights are stale::{group}: {stats['unknown_percent']:.1f}% of the measured "
                     f"top-level test time ({stats['unknown_seconds']:.0f} s of {stats['top_level_seconds']:.0f} s) ran without "
                     f"a committed weight; heaviest without one: {heaviest}; refresh them with make ci-go-weights-refresh "
                     f"(TESTING.md section 1.1)")
    return lines


def is_measure(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def enforce_freshness(path):
    """Exit 1 when a group ran with ENFORCE_UNKNOWN_PERCENT or more of its time unweighted; reads the summary only."""
    summary = read_json(path)
    fresh = summary.get("freshness") if isinstance(summary, dict) else None
    if not isinstance(fresh, dict) or not isinstance(fresh.get("groups"), dict):
        raise ValueError("the summary has no weight freshness data")
    stale = []
    for group in GROUPS:
        stats = fresh["groups"].get(group)
        if stats is None:
            continue
        if not isinstance(stats, dict) or not is_measure(stats.get("top_level_seconds")) or not is_measure(stats.get("unknown_seconds")):
            raise ValueError(f"unusable weight freshness data for {group}")
        if unknown_at_least(stats, ENFORCE_UNKNOWN_PERCENT):
            stale.append(f"{group} {percent(stats['unknown_seconds'], stats['top_level_seconds']):.1f}%")
    if not stale:
        return 0
    message = (f"Go shard weights are stale: {', '.join(stale)} of the measured top-level test time ran without a committed "
               f"weight (limit {ENFORCE_UNKNOWN_PERCENT}%). Refresh them with make ci-go-weights-refresh and commit "
               f"scripts/ci-go-test-weights.json (TESTING.md section 1.1)")
    print("::error title=Go shard weights are stale::" + message)
    print(message, file=sys.stderr)
    return 1


class AlertError(Exception):
    """The stale-weights alert could not be delivered, or could not be confirmed to be: a gh call failed or hung, or what it read back differs."""


def summary_run(summary):
    """(run id, attempt, revision) of the run a verify-run summary describes; every sample must agree. Pure."""
    samples = summary.get("samples") if isinstance(summary, dict) else None
    if not isinstance(samples, list) or not samples:
        raise ValueError("the summary has no samples to identify its run")
    runs = set()
    for sample in samples:
        identity = sample.get("identity") if isinstance(sample, dict) else None
        if not isinstance(identity, dict):
            raise ValueError("a summary sample has no identity")
        runs.add((identity.get("run_id"), identity.get("run_attempt"), identity.get("revision")))
    if len(runs) != 1:
        raise ValueError("the summary mixes runs, attempts or revisions")
    run_id, attempt, revision = next(iter(runs))
    if (not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id) or not isinstance(attempt, str)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", attempt) or not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision)):
        raise ValueError("the summary's run id, attempt or revision is malformed")
    return run_id, attempt, revision


def is_count(value, minimum=0):
    return type(value) is int and value >= minimum


def planned_over_budget(entry, timeout_seconds):
    """Whether the largest planned shard is above PLANNED_SHARE_OF_TIMEOUT of the go test timeout (exact: at the limit is within it)."""
    return entry["largest_shard_ms"] > PLANNED_SHARE_OF_TIMEOUT * timeout_seconds * 1000


def stale_weights_alert(summary, timeout_seconds):
    """What the stale-weights alert has to say about a verified run summary, or None when no condition holds. Pure.

    The conditions (kjelly/pilot#553 D1): a weighted group whose unweighted share U is at least
    WARN_UNKNOWN_PERCENT, an unweighted top-level test that ran WARN_UNKNOWN_TEST_SECONDS or more, a
    group whose largest planned shard (planned_budget, from the run's own measurements) is above
    PLANNED_SHARE_OF_TIMEOUT of `timeout_seconds`. The summary is read like enforce_freshness reads
    it: nothing is taken on trust, a number that is not a measure or a name that is not a test name
    is ValueError, and U is computed here from the seconds, not read.
    """
    if not isinstance(summary, dict):
        raise ValueError("the summary is not an object")
    fresh = summary.get("freshness")
    if not isinstance(fresh, dict) or not isinstance(fresh.get("groups"), dict) or not isinstance(fresh.get("planned_budget"), dict):
        raise ValueError("the summary has no weight freshness or planned budget data")
    if type(timeout_seconds) is not int or timeout_seconds < 1:
        raise ValueError("invalid go test timeout")
    run_id, attempt, revision = summary_run(summary)
    unweighted = {}
    for group in GROUPS:
        stats = fresh["groups"].get(group)
        if stats is None:
            continue
        if (not isinstance(stats, dict) or not is_measure(stats.get("top_level_seconds")) or not is_measure(stats.get("unknown_seconds"))
                or not is_count(stats.get("shards"), 1) or not isinstance(stats.get("heaviest_unknown"), list)
                or len(stats["heaviest_unknown"]) > HEAVIEST_UNKNOWN_LISTED):
            raise ValueError(f"unusable weight freshness data for {group}")
        for row in stats["heaviest_unknown"]:
            if (not isinstance(row, dict) or not isinstance(row.get("name"), str) or not TEST_NAME.fullmatch(row["name"])
                    or not is_measure(row.get("seconds"))):
                raise ValueError(f"unusable heaviest unweighted test of {group}")
        reasons = [reason for reason, holds in (("share", unknown_share_warns(stats)), ("test", unknown_test_warns(stats))) if holds]
        if reasons:
            unweighted[group] = {"reasons": reasons, "shards": stats["shards"], "unknown_percent": percent(stats["unknown_seconds"], stats["top_level_seconds"]),
                                 "top_level_seconds": stats["top_level_seconds"], "unknown_seconds": stats["unknown_seconds"],
                                 "heaviest_unknown": [{"name": row["name"], "seconds": row["seconds"]} for row in stats["heaviest_unknown"]]}
    planned = {}
    for group, entry in fresh["planned_budget"].items():
        if group not in WEIGHT_GROUPS or not isinstance(entry, dict) or not is_count(entry.get("shards"), 1) or not is_count(entry.get("largest_shard_ms")):
            raise ValueError("unusable planned budget data")
        if planned_over_budget(entry, timeout_seconds):
            planned[group] = {"shards": entry["shards"], "largest_shard_seconds": entry["largest_shard_ms"] / 1000,
                              "percent_of_timeout": percent(entry["largest_shard_ms"] / 1000, timeout_seconds)}
    if not unweighted and not planned:
        return None
    return {"run": {"id": run_id, "attempt": attempt, "revision": revision}, "timeout_seconds": timeout_seconds,
            "unweighted": unweighted, "planned": planned}


def alert_issue_body(alert, repository=REPOSITORY):
    """The Issue text for an alert: the numbers of stale_weights_alert and nothing read from anywhere else. Pure.

    Every name is a test name (backtick-quoted), every other value a number or a fixed word; there is no
    "@", so nothing it prints can mention anyone.
    """
    run = alert["run"]
    lines = [
        "Written by CI (job `go-weights-alert` of `.github/workflows/ci.yml`; TESTING.md section 1.1). CI keeps this one Issue up to date and never closes it: "
        "each later main push or nightly run in which a condition below still holds replaces this text with its own numbers, and a run in which none holds writes nothing. "
        "Close it once refreshed weights (or a higher shard count) are merged; a later run that sees the problem again opens a new one.",
        "",
        f"Run: https://github.com/{repository}/actions/runs/{run['id']}/attempts/{run['attempt']} (commit `{run['revision']}`)",
        "",
        "Conditions that held in this run:",
        "",
    ]
    for group in GROUPS:
        row = alert["unweighted"].get(group)
        if row is not None:
            what = []
            if "share" in row["reasons"]:
                what.append(f"{row['unknown_percent']:.1f}% of the measured top-level test time ({row['unknown_seconds']:.0f} s of {row['top_level_seconds']:.0f} s) "
                            f"ran without a committed weight (warning at {WARN_UNKNOWN_PERCENT}%, failure on main at {ENFORCE_UNKNOWN_PERCENT}%)")
            if "test" in row["reasons"]:
                what.append(f"a test without a committed weight ran {WARN_UNKNOWN_TEST_SECONDS} s or more")
            heaviest = ", ".join(f"`{test['name']}` {test['seconds']:.0f} s" for test in row["heaviest_unknown"])
            lines.append(f"- `{group}` ({row['shards']} shards): {'; '.join(what)}. Heaviest without a weight: {heaviest}.")
        row = alert["planned"].get(group)
        if row is not None:
            lines.append(f"- `{group}`: the largest of {row['shards']} shards, planned from this run's own measurements, is {row['largest_shard_seconds']:.0f} s, "
                         f"{row['percent_of_timeout']:.1f}% of the {alert['timeout_seconds']} s go test timeout (limit {100 * PLANNED_SHARE_OF_TIMEOUT:.0f}%).")
    todo = "refresh the weights with `make ci-go-weights-refresh` and commit `scripts/ci-go-test-weights.json`"
    if alert["planned"]:
        todo += ("; a planned shard over the limit also needs `shards` raised for its group in `scripts/ci-go-test-shards.json`, "
                 "as the planned-budget test (`make ci-workflow-test`) says")
    lines += ["", f"What to do: {todo} (TESTING.md section 1.1)."]
    body = "\n".join(lines) + "\n"
    if "@" in body:
        raise ValueError("the alert text would contain an at sign")
    return body


def job_timings(jobs, run):
    """Use authoritative Actions timestamps, keeping unavailable durations explicit."""
    def elapsed(start, end):
        if start is None or end is None:
            return None
        first = datetime.fromisoformat(start.replace("Z", "+00:00"))
        last = datetime.fromisoformat(end.replace("Z", "+00:00"))
        if first.tzinfo is None or last.tzinfo is None or last < first:
            raise ValueError("invalid Actions timestamp interval")
        return (last - first).total_seconds()
    if not isinstance(jobs.get("jobs"), list) or not jobs["jobs"]:
        raise ValueError("missing Actions jobs")
    if "total_count" in jobs and jobs["total_count"] != len(jobs["jobs"]):
        raise ValueError("incomplete Actions jobs pagination")
    seen = set()
    rows = []
    for job in jobs["jobs"]:
        if job.get("run_id") != run.get("id") or job.get("id") in seen:
            raise ValueError("mixed run or duplicate Actions job")
        seen.add(job["id"])
        # Skipped jobs allocate no runner; GitHub can even return reversed timestamps.
        skipped = job.get("conclusion") == "skipped"
        complete = job.get("status") == "completed" and not skipped
        execution = elapsed(job.get("started_at"), job.get("completed_at")) if complete else None
        test = next((s for s in job.get("steps", []) if s.get("name") == "go test"), {})
        build = next((s for s in job.get("steps", []) if s.get("name") == "go build"), {})
        rows.append({"id": job["id"], "name": job["name"], "status": job["status"], "conclusion": job.get("conclusion"),
                     "queue_seconds": elapsed(job.get("created_at"), job.get("started_at")) if not skipped else None,
                     "execution_seconds": execution,
                     "before_test_seconds": elapsed(job.get("started_at"), test.get("started_at")),
                     "build_step_seconds": elapsed(build.get("started_at"), build.get("completed_at")),
                     "test_step_seconds": elapsed(test.get("started_at"), test.get("completed_at")),
                     "after_test_seconds": elapsed(test.get("completed_at"), job.get("completed_at")) if complete else None})
    missing = [r["id"] for r in rows if r["execution_seconds"] is None and r["conclusion"] != "skipped"]
    workflow = elapsed(run.get("created_at"), run.get("updated_at")) if run.get("status") == "completed" else None
    return {"run_id": run["id"], "run_attempt": run["run_attempt"], "event": run["event"],
            "status": run["status"], "conclusion": run.get("conclusion"), "workflow_wall_seconds": workflow,
            "known_runner_minutes": sum(r["execution_seconds"] for r in rows if r["execution_seconds"] is not None) / 60,
            "runner_cost_complete": run.get("status") == "completed" and not missing, "missing_execution_durations": missing, "jobs": rows}


class RefreshError(Exception):
    """refresh-weights cannot go on: a gh call failed or hung, a download is short, or too few runs are usable."""


def one_line(text):
    """Text for a log line: one line, nothing that can start a workflow command or break the layout."""
    return re.sub(r"[^\w .,:;()=/'-]", "?", str(text).strip())[:200]


def select_runs(listing, repository=REPOSITORY, only=None):
    """The runs whose artifacts may feed the weights, newest first. Pure.

    `listing` is the JSON of `gh api repos/<repository>/actions/workflows/<file>/runs`. The
    query's own filters are not trusted: a run qualifies only when its own fields say it is a
    completed push or scheduled run of this workflow on main of `repository`, built from a commit of that
    repository, and its conclusion is success or failure. Pull requests, forks, other
    branches or workflows, cancellations, timeouts, skips, startup failures, neutral and
    action-required runs and runs still going are dropped: the weights decide how every later
    run is partitioned, so a run an outsider can cause must never feed them. `only` (a set of
    run ids) narrows the result further, for re-deriving a past refresh.

    A failed run is not excluded, on purpose. What makes a run's measurements usable is the
    verification of its shard artifacts (fetch_run: every shard's report succeeded and the
    set is complete and consistent), not the conclusion of the run. A run whose spec or cmd
    shard failed has a report that does not verify, so it is skipped there; a run that went
    red in enforce-freshness (every shard passed) or in a job unrelated to the Go tests has
    good evidence. The enforce step turns a run red exactly when the weights have to be
    refreshed, so refusing failed runs would leave nothing to refresh from.
    """
    if not isinstance(listing, dict) or not isinstance(listing.get("workflow_runs"), list):
        raise ValueError("invalid run listing: expected an object with workflow_runs")
    eligible = {}
    for run in listing["workflow_runs"]:
        if not isinstance(run, dict):
            raise ValueError("invalid run listing entry")
        head, base = run.get("head_repository"), run.get("repository")
        if (type(run.get("id")) is not int or run["id"] < 1 or type(run.get("run_attempt")) is not int or run["run_attempt"] < 1
                or run.get("event") not in REFRESH_EVENTS or run.get("head_branch") != "main" or run.get("status") != "completed"
                or run.get("conclusion") not in REFRESH_CONCLUSIONS or run.get("path") != CI_WORKFLOW_PATH
                or not isinstance(head, dict) or head.get("full_name") != repository
                or not isinstance(base, dict) or base.get("full_name") != repository
                or not isinstance(run.get("head_sha"), str) or not re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])
                or not isinstance(run.get("created_at"), str)):
            continue
        eligible[run["id"]] = {"id": run["id"], "attempt": run["run_attempt"], "sha": run["head_sha"], "created_at": run["created_at"]}
    ordered = sorted(eligible.values(), key=lambda run: (run["created_at"], run["id"]), reverse=True)
    return [run for run in ordered if only is None or run["id"] in only]


def shard_artifact_names(pages, attempt):
    """Names of the run's unexpired spec/cmd shard artifacts of this attempt. Pure; a partial listing is refused."""
    listed, complete = artifact_listing(pages)
    if not complete:
        raise ValueError("the artifact listing of the run is incomplete")
    names = set()
    for artifact in listed:
        found = ARTIFACT_NAME.fullmatch(artifact["name"])
        if found and found.group(1) == str(attempt) and not artifact.get("expired", False) and WEIGHT_SHARD.fullmatch(found.group(2)):
            names.add(artifact["name"])
    return sorted(names)


def gh_call(args, gh="gh", seconds=GH_TIMEOUT_SECONDS):
    """Run gh and return its stdout; it never runs longer than `seconds` and a failure is never an empty result."""
    try:
        process = subprocess.Popen([gh, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    except OSError as error:
        raise RefreshError(f"cannot run {one_line(gh)}: {one_line(error.strerror)}") from None
    try:
        out, err = process.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise RefreshError(f"gh {args[0]} did not answer within {seconds} s") from None
    if process.returncode != 0:
        raise RefreshError(f"gh {args[0]} failed with exit code {process.returncode}: {one_line(err)}")
    return out


def fetch_run(run, directory, gh, repository, seconds):
    """Download and verify one run's spec/cmd shard artifacts: its (report, manifest) rows.

    ValueError means this run's evidence cannot be used (nothing unexpired, or it does not
    verify); RefreshError means gh failed or the download is short, which stops the refresh.
    """
    pages = strict_json(gh_call(["api", "--paginate", "--slurp", f"repos/{repository}/actions/runs/{run['id']}/artifacts?per_page=100"], gh, seconds))
    names = shard_artifact_names(pages, run["attempt"])
    if not names:
        raise ValueError(f"no unexpired Go shard artifacts of attempt {run['attempt']}")
    target = Path(directory) / str(run["id"])
    if target.is_symlink():
        raise RefreshError("the download directory of a run is a symlink")
    if target.exists():
        shutil.rmtree(target)
    paths = []
    for name in names:
        gh_call(["run", "download", str(run["id"]), "-R", repository, "-n", name, "-D", str(target / name)], gh, seconds)
        paths.append(target / name / "report.json")
    try:
        rows = verified_rows(paths)
    except OSError as error:
        raise RefreshError(f"short download of run {run['id']}: {one_line(error.strerror)}") from None
    except (KeyError, TypeError, AttributeError):
        raise ValueError("the downloaded evidence is malformed") from None
    for report, _ in rows:
        identity = report.get("identity", {})
        if (identity.get("run_id"), identity.get("run_attempt"), identity.get("revision")) != (str(run["id"]), str(run["attempt"]), run["sha"]):
            raise ValueError("the artifacts do not belong to the run they were downloaded from")
    complete_run_set(rows, WEIGHT_GROUPS)
    return rows


def refresh_weights(directory, output, runs=REFRESH_RUNS, minimum=REFRESH_MIN_RUNS, scan=REFRESH_SCAN_RUNS, only=None,
                    gh="gh", repository=REPOSITORY, seconds=GH_TIMEOUT_SECONDS, log=print):
    """Rewrite the weights file from the newest completed main push or nightly runs whose evidence verifies.

    The newest `scan` eligible runs are tried newest first until `runs` of them are usable; a run
    whose evidence is expired or does not verify is skipped and said so. Fewer than `minimum`
    usable runs, a failed or hung gh call and a short download are explicit failures
    (RefreshError) that leave the weights file as it was.
    """
    if not 1 <= minimum <= runs or scan < runs:
        raise ValueError("invalid refresh limits: need 1 <= min-runs <= runs <= scan")
    listing = strict_json(gh_call(["api", f"repos/{repository}/actions/workflows/{CI_WORKFLOW}/runs?branch=main&status=completed&per_page={LISTED_RUNS}"], gh, seconds))
    candidates = select_runs(listing, repository, only)
    if only is None:
        candidates = candidates[:scan]
    usable, skipped = [], []
    for run in candidates:
        if len(usable) == runs:
            break
        try:
            usable.append((run, fetch_run(run, directory, gh, repository, seconds)))
        except ValueError as error:
            skipped.append(f"run {run['id']}: {one_line(error)}")
            log(f"refresh-weights: skipped {skipped[-1]}")
    if len(usable) < minimum:
        raise RefreshError(f"only {len(usable)} usable runs, at least {minimum} are required" + ("; " + "; ".join(skipped[:5]) if skipped else ""))
    rows = [row for _, run_rows in usable for row in run_rows]
    result = weights([report for report, _ in rows], [manifest for _, manifest in rows])
    output = Path(output)
    temporary = output.with_name(output.name + ".tmp")
    try:
        write_json(temporary, result)
        load_weights(temporary)
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    summary = {"runs": [{"id": run["id"], "attempt": run["attempt"], "revision": run["sha"]} for run, _ in usable],
               "skipped": skipped, "sha256": file_hash(output),
               "tests": {package: len(values) for package, values in sorted(result["weights"].items())}}
    for run in summary["runs"]:
        log(f"refresh-weights: used run {run['id']} attempt {run['attempt']} revision {run['revision']}")
    for package, count in summary["tests"].items():
        log(f"refresh-weights: {package}: {count} tests")
    log(f"refresh-weights: wrote {output} sha256 {summary['sha256']}")
    return summary


def alert_api(gh, seconds, *args):
    """One bounded `gh api` call whose answer must be JSON; anything else is AlertError."""
    try:
        return strict_json(gh_call(["api", *args], gh, seconds))
    except RefreshError as error:
        raise AlertError(str(error)) from None
    except ValueError as error:
        raise AlertError("gh api answered with something that is not JSON: " + one_line(error)) from None


def alert_api_write(gh, seconds, what, *args):
    """A gh api call that changes an Issue: its failure or hang leaves it unknown whether the change happened."""
    try:
        return alert_api(gh, seconds, *args)
    except AlertError as error:
        raise AlertError(f"{what} did not complete (it may or may not have happened; the next run finds the Issue by its title): {error}") from None


def alert_issue_url(repository, number):
    return f"https://github.com/{repository}/issues/{number}"


def deliver_stale_weights_alert(title, body, gh="gh", repository=REPOSITORY, seconds=GH_TIMEOUT_SECONDS, log=print):
    """Create, or update the lowest numbered, open Issue that is ours; return ("created" | "updated", its URL).

    Ours is exact: not a pull request, open, the title as given and written by ALERT_AUTHOR; an Issue
    that is any less than that is not edited, and a second Issue is created beside it. Nothing is
    written unless both labels exist, and nothing is reported as delivered until the Issue has been
    read back. A created Issue is read back with both labels; an updated one keeps whatever labels it
    has (a person may have re-prioritised it) and only its text is replaced. The issues are listed
    through the paginated REST endpoint, not search (whose index lags writes). Every failure, hang
    included, is AlertError; a create that did not finish may or may not have made the Issue, and
    the next run finds it by its title.
    """
    base = f"repos/{repository}"
    for label in ALERT_LABELS:
        try:
            found = alert_api(gh, seconds, f"{base}/labels/{urllib.parse.quote(label, safe='')}")
        except AlertError as error:
            raise AlertError(f"cannot confirm that the label {label} exists, so nothing was written: {error}") from None
        if not isinstance(found, dict) or found.get("name") != label:
            raise AlertError(f"the label {label} does not exist, so nothing was written")
    pages = alert_api(gh, seconds, "--paginate", "--slurp", f"{base}/issues?state=open&per_page={ALERT_ISSUES_PER_PAGE}")
    if not isinstance(pages, list) or not pages or any(not isinstance(page, list) for page in pages):
        raise AlertError("the open issue listing is not a list of pages, so nothing was written")
    ours = []
    for issue in (issue for page in pages for issue in page):
        if not isinstance(issue, dict) or not is_count(issue.get("number"), 1) or not isinstance(issue.get("title"), str) or not isinstance(issue.get("state"), str):
            raise AlertError("an entry of the open issue listing is malformed, so nothing was written")
        author = issue.get("user")
        if ("pull_request" not in issue and issue["state"] == "open" and issue["title"] == title
                and isinstance(author, dict) and author.get("login") == ALERT_AUTHOR):
            ours.append(issue["number"])
    ours.sort()
    if len(ours) > 1:
        log(f"::warning title=Several open stale-weights alerts::{len(ours)} open Issues written by {ALERT_AUTHOR} carry the alert title ({', '.join(f'#{n}' for n in ours)}); "
            f"updating the lowest, #{ours[0]}; close the others")
    if ours:
        action, number = "updated", ours[0]
        written = alert_api_write(gh, seconds, "the update", "--method", "PATCH", f"{base}/issues/{number}", "-f", f"body={body}")
    else:
        action, number = "created", None
        fields = ["-f", f"title={title}", "-f", f"body={body}"] + [part for label in ALERT_LABELS for part in ("-f", f"labels[]={label}")]
        written = alert_api_write(gh, seconds, "the creation", "--method", "POST", f"{base}/issues", *fields)
    if not isinstance(written, dict) or not is_count(written.get("number"), 1) or (number is not None and written["number"] != number):
        raise AlertError(f"gh did not answer with the {action} Issue, so it is not known to be delivered")
    number = written["number"]
    url = alert_issue_url(repository, number)
    if written.get("html_url") != url:
        raise AlertError(f"gh answered the {action} Issue with a URL that is not {url}, so it is not known to be delivered")
    seen = alert_api(gh, seconds, f"{base}/issues/{number}")
    wrong = []
    if not isinstance(seen, dict):
        wrong.append("the Issue")
    else:
        author = seen.get("user")
        labels = seen.get("labels")
        names = {label.get("name") for label in labels if isinstance(label, dict)} if isinstance(labels, list) else None
        for field, holds in (("number", seen.get("number") == number), ("url", seen.get("html_url") == url), ("state", seen.get("state") == "open"),
                             ("title", seen.get("title") == title), ("author", isinstance(author, dict) and author.get("login") == ALERT_AUTHOR),
                             ("pull request marker", "pull_request" not in seen),
                             ("body", isinstance(seen.get("body"), str) and seen["body"].replace("\r\n", "\n").strip() == body.strip()),
                             ("labels", action == "updated" or (names is not None and set(ALERT_LABELS) <= names))):
            if not holds:
                wrong.append(field)
    if wrong:
        raise AlertError(f"reading Issue {number} back, its {', '.join(wrong)} differ from what was written, so it is not known to be delivered")
    return action, url


def check_alert_run(run, environ, repository=REPOSITORY):
    """The summary must be the one of the run that reads it: the alert describes this run and no other."""
    for name, wanted in (("GITHUB_REPOSITORY", repository), ("GITHUB_RUN_ID", run[0]), ("GITHUB_RUN_ATTEMPT", run[1]), ("GITHUB_SHA", run[2])):
        got = environ.get(name)
        if got is None:
            raise ValueError(f"{name} is not set (the alert only describes the run it belongs to)")
        if got != wanted:
            raise ValueError(f"the summary does not belong to this run: {name} differs")


def alert_stale_weights(summary_path, dry_run=False, environ=None, gh="gh", repository=REPOSITORY, seconds=GH_TIMEOUT_SECONDS, makefile=None):
    """Exit 0 when no condition holds (a notice, no gh call) or the alert is delivered and read back (dry run: printed);
    1 when it could not be delivered or confirmed; 2 when the summary, the Makefile or the environment is unusable."""
    environ = os.environ if environ is None else environ
    try:
        summary = read_json(summary_path)
        check_alert_run(summary_run(summary), environ, repository)
        alert = stale_weights_alert(summary, go_test_timeout_seconds(makefile))
        body = alert_issue_body(alert, repository) if alert else None
    except (KeyError, ValueError, OSError, RecursionError) as error:
        # One line, no raw input: the log would read a line that starts with :: as a command.
        print("alert-stale-weights: unusable input: " + one_line(error), file=sys.stderr)
        return 2
    if alert is None:
        print(f"::notice title=Go shard weights::no stale-weights condition holds: every group has under {WARN_UNKNOWN_PERCENT}% of its measured time unweighted and no unweighted "
              f"test of {WARN_UNKNOWN_TEST_SECONDS} s or more, and no planned shard is over {100 * PLANNED_SHARE_OF_TIMEOUT:.0f}% of the go test timeout; nothing was written")
        return 0
    if dry_run:
        print(f"title: {ALERT_TITLE}\nlabels: {', '.join(ALERT_LABELS)}\n\n{body}", end="")
        return 0
    try:
        action, url = deliver_stale_weights_alert(ALERT_TITLE, body, gh, repository, seconds)
    except AlertError as error:
        message = "the stale-weights alert is NOT known to be delivered: " + one_line(error)
        print("::error title=Go shard weights alert not delivered::" + message)
        print("alert-stale-weights: " + message, file=sys.stderr)
        return 1
    print(f"alert-stale-weights: {action} {url} and read it back")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    run = subs.add_parser("record")
    run.add_argument("command", nargs=argparse.REMAINDER)
    for operation in ("weights", "summarize"):
        sub = subs.add_parser(operation)
        sub.add_argument("--output", required=True)
        sub.add_argument("reports", nargs="+")
        if operation == "summarize":
            sub.add_argument("--jobs")
            sub.add_argument("--run-metadata")
    config = subs.add_parser("matrix")
    config.add_argument("--config", default=str(CONFIG))
    config.add_argument("--github-output", action="store_true")
    verify = subs.add_parser("verify-run")
    verify.add_argument("directory")
    verify.add_argument("--config", default=str(CONFIG))
    verify.add_argument("--weights", default=str(WEIGHTS))
    verify.add_argument("--output", required=True)
    verify.add_argument("--artifact-prefix", default="")
    enforce = subs.add_parser("enforce-freshness", help="fail when verify-run's summary says too much measured time had no committed weight")
    enforce.add_argument("summary")
    alert = subs.add_parser("alert-stale-weights", help="file or update the one Issue that says the Go shard weights are stale or a planned shard is near the timeout; reads verify-run's summary (needs gh and GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT and GITHUB_SHA of the run it describes)")
    alert.add_argument("summary")
    alert.add_argument("--dry-run", action="store_true", help="print the Issue instead of writing it (no gh call)")
    refresh = subs.add_parser("refresh-weights", help="rewrite the weights file from recent completed main push runs whose shard artifacts verify (needs gh)")
    refresh.add_argument("--runs", type=int, default=REFRESH_RUNS, help="runs to use")
    refresh.add_argument("--min-runs", type=int, default=REFRESH_MIN_RUNS, help="fail with fewer usable runs")
    refresh.add_argument("--scan", type=int, default=REFRESH_SCAN_RUNS, help="newest eligible runs to try")
    refresh.add_argument("--run", type=int, action="append", dest="only", help="use only this run id (repeatable)")
    refresh.add_argument("--directory", default=str(REFRESH_DIRECTORY), help="where the downloaded artifacts go")
    refresh.add_argument("--output", default=str(WEIGHTS))
    explain = subs.add_parser("explain-rerun", help="name a partial rerun from a run's artifact listing; diagnosis only")
    explain.add_argument("--artifacts", required=True, help="JSON of `gh api --paginate --slurp` over the run's artifacts")
    explain.add_argument("--attempt", help="this run's attempt (default: $GITHUB_RUN_ATTEMPT)")
    explain.add_argument("--config", default=str(CONFIG))
    comparison = subs.add_parser("compare")
    comparison.add_argument("--shards", required=True)
    comparison.add_argument("--controls", nargs="+", required=True)
    comparison.add_argument("--config", default=str(CONFIG))
    comparison.add_argument("--weights", default=str(WEIGHTS))
    comparison.add_argument("--artifact-prefix", default="")
    comparison.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == "record":
            command = args.command[1:] if args.command[:1] == ["--"] else args.command
            if "GO_TEST_RUN_REGEX" in os.environ:
                regex = os.environ["GO_TEST_RUN_REGEX"]
                if not regex or "CI_SHARD_INDEX" in os.environ or os.environ.get("GO_TEST_REPORT_DIR"):
                    raise ValueError("empty or conflicting GO_TEST_RUN_REGEX")
                return subprocess.run([*command, "-run=" + regex], check=False).returncode
            index = int(os.environ["CI_SHARD_INDEX"]) if "CI_SHARD_INDEX" in os.environ else None
            return record(command, os.environ["GO_TEST_REPORT_DIR"], os.environ["PILOT_TEST_SHARD"], index)
        if args.operation == "matrix":
            value = matrix(load_config(args.config))
            if args.github_output:
                print("matrix=" + canonical(value))
                print("max_parallel=" + str(len(value["include"])))
            else:
                print(canonical(value))
            return 0
        if args.operation == "explain-rerun":
            # Never calls verify_run and takes no artifact directory: it cannot change what verify-run decides.
            return explain_rerun(args.artifacts, args.attempt, args.config)
        if args.operation == "verify-run":
            result = verify_run(args.directory, args.config, args.weights, identity(), args.artifact_prefix)
            write_json(args.output, result)
            print(f"Verified {len(result['samples'])} Go shard artifacts")
            # Warnings only: whether stale weights fail a run is enforce-freshness's call, in its own step.
            for group, stats in result["freshness"]["groups"].items():
                print(f"Go {group} weights: {stats['unknown_percent']:.1f}% of the measured top-level test time had no committed weight")
            for line in freshness_annotations(result["freshness"]):
                print(line)
            return 0
        if args.operation == "enforce-freshness":
            return enforce_freshness(args.summary)
        if args.operation == "alert-stale-weights":
            return alert_stale_weights(args.summary, args.dry_run)
        if args.operation == "refresh-weights":
            try:
                refresh_weights(args.directory, args.output, args.runs, args.min_runs, args.scan,
                                set(args.only) if args.only else None)
            except (RefreshError, ValueError, OSError) as error:
                print(f"refresh-weights: failed: {one_line(error)}", file=sys.stderr)
                return 2
            return 0
        if args.operation == "compare":
            result = compare(args.shards, args.controls, args.config, args.weights, identity(), args.artifact_prefix)
            write_json(args.output, result)
            print("Full/shard observations match for cmd and spec")
            return 0
        rows = verified_rows(args.reports)
        reports = [report for report, _ in rows]
        result = weights(reports, [manifest for _, manifest in rows]) if args.operation == "weights" else summarize(reports)
        if args.operation == "summarize" and (args.jobs or args.run_metadata):
            if not args.jobs or not args.run_metadata:
                raise ValueError("both jobs and run metadata are required")
            run = read_json(args.run_metadata)
            if any(r["identity"]["run_id"] != str(run["id"]) or r["identity"]["run_attempt"] != str(run["run_attempt"]) for r in reports):
                raise ValueError("Actions metadata belongs to a different report run/attempt")
            result["timing"] = job_timings(read_json(args.jobs), run)
        write_json(args.output, result)
        print(f"{args.operation}: {len(reports)} verified reports -> {args.output}")
        return 0
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Go CI evidence rejected: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

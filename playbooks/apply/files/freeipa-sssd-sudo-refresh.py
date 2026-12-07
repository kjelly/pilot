#!/usr/bin/env python3
"""Force one SSSD sudo full refresh on this host and prove it finished.

Run through Ansible with JSON on stdin ({"domain": ..., "timeout": N}); never
handles passwords. `sss_cache -E` only expires rules the host already holds:
a rule that newly applies to a user or host reaches the cache through the
smart/full refresh ptask (15 min / 6 h) or SSSD start-up. So this expires the
cache, restarts SSSD (start-up runs a full refresh) and waits until
sudoLastFullRefreshTime in the domain cache is a value that was not there
before and is later than the second the restart finished. Time is compared on
this host's clock only. Child output is never printed.

"Not older than the restart" is not enough. The old SSSD instance can record a
refresh that was already running while it stopped (in the restart's own
second), and a clock stepped back leaves an older marker newer than the
restart; neither is the start-up refresh. `systemctl restart` returns once the
old instance has stopped, so whatever it wrote is at or before the second read
after the restart returns, while the start-up refresh runs about 10 s later.

Failures. Only the read before the restart fails fast, before SSSD is touched.
If sss_cache or the restart fails or times out, SSSD may be stopped, so the
helper reads `systemctl is-active sssd`, starts it when it is down, and says
which in the error. A read that fails after the restart is retried until the
deadline and the last error is reported. Every failure exits 1.

A restart killed by this helper's own timeout is not a restart that did not
happen: `systemctl restart` only waits for its job, and killing the client leaves
the job running, so the new instance (and its start-up refresh) may well come up
after the helper has gone. The helper cannot tell, so it reports the moment it
issued the restart (`issued`, microseconds on CLOCK_MONOTONIC, the clock systemd
timestamps in) and the next round confirms instead of restarting again: it asks
systemd whether a new SSSD instance became active after that moment
(ActiveEnterTimestampMonotonic later than `issued`) and only then reads the
marker, with the second that instance became active as the floor. A restart that
never took effect shows no new instance, so it is triggered again.

Three modes (stdin key "mode"), one file so that the reasons a helper reports
and the planner that reads them cannot drift apart:

  refresh (default)  expire, restart, wait. Used for the first attempt on a
                     client and when an earlier attempt left no evidence.
  confirm            read only: has the refresh of an earlier attempt (its
                     marker before the restart and either the second the restart
                     finished or, when the restart was killed by the timeout, the
                     moment it was issued) been recorded since? Touches nothing
                     (it only reads `systemctl show` and the marker), so a refresh
                     that landed after the earlier attempt gave up costs no second
                     restart.
                     Because it touches nothing, a confirmation that could not
                     run (the client was unreachable, the task timed out) is
                     confirmed again with the same evidence instead of being
                     turned into a second restart (CONFIRM_AGAIN).
  plan               runs on the controller. Reads the results of one round of
                     attempts and says which clients are done, which get another
                     attempt (and which kind) and why the others stopped.

A failed refresh/confirm prints one JSON object on stdout in addition to the
message on stderr: {"ok": false, "reason": <REASONS key>, "retry": ...,
"message": ..., "before": ..., "restarted": ... or "issued": ...}. Ansible does
not retry an unreachable result and a refused privilege escalation has no return
code, so `until`/`retries` cannot do this; the playbook runs rounds and asks
`plan` what the next round does.
"""

import json
import re
import subprocess
import sys
import time

MARKER = re.compile(r"^sudoLastFullRefreshTime: (\d+)$", re.MULTILINE)

# Why an attempt did not finish, and what the next round does about it.
#   none       the cause will not go away by itself (a refused sudo, a missing
#              tool, a failing restart): keep the original diagnostics, no retry.
#   retrigger  nothing was left half done (or the state is unknown): run the
#              whole refresh again.
#   confirm    the restart happened (or may have: it was issued and then killed by
#              the timeout) and the refresh did not show in time: read the marker
#              again first, restart again only without evidence.
# The first group is reported by this helper, the second is decided by `plan`
# from the shape of the Ansible result (unreachable, no return code, ...).
REASONS = {
    "invalid-input": "none",
    "tool-missing": "none",
    "marker-unreadable": "none",
    "marker-read-timeout": "retrigger",
    "expire-failed": "none",
    "expire-timeout": "retrigger",
    "restart-failed": "none",
    "restart-timeout": "confirm",
    "refresh-timeout": "confirm",
    "refresh-not-confirmed": "retrigger",
    "unreachable": "retrigger",
    "task-timeout": "retrigger",
    "task-failed": "none",
    "helper-no-output": "none",
    "skipped": "none",
    "no-result": "none",
}
# The evidence a failed attempt hands to the confirmation that follows it, in one
# place: what classify copies from the helper's JSON, what a confirmation that
# could not run keeps, and what the planner puts in the next round's entry.
#   before     the marker before the restart (None: no refresh had ever completed)
#   restarted  the realtime second the restart returned
#   issued     the CLOCK_MONOTONIC microsecond the restart was issued, for a
#              restart killed by the timeout (no `restarted`: it did not return)
# A confirm decision needs `restarted` or `issued`; without one it is a retrigger.
EVIDENCE_KEYS = ("before", "restarted", "issued")
# A confirmation only reads, so when it could not run at all the attempt it
# confirms is exactly as it was: confirm again, with the same evidence, and keep
# a restart for when a confirmation that did run found no evidence. Both are still
# bounded by the number of rounds. (Any other failure of a confirmation keeps the
# table's decision above.)
CONFIRM_AGAIN = ("unreachable", "task-timeout")
MESSAGE_LIMIT = 600


def is_epoch(value):
    return isinstance(value, int) and not isinstance(value, bool)


def next_retry(reason, evidence, confirming=False):
    """What the next round does for a failed attempt: none, retrigger or confirm.

    The one place the table is read (the helper's own report and the planner both
    ask it). A confirmation that could not run (CONFIRM_AGAIN) is confirmed again.
    A confirm needs evidence of the attempt it confirms (`restarted` or `issued`);
    a decision to confirm without any cannot be carried out and is a retrigger,
    never treated as done.
    """
    retry = "confirm" if confirming and reason in CONFIRM_AGAIN else REASONS[reason]
    if retry == "confirm" and not (is_epoch(evidence.get("restarted")) or is_epoch(evidence.get("issued"))):
        return "retrigger"
    return retry


class Failure(Exception):
    """An attempt that did not finish; reason is a key of REASONS."""

    def __init__(self, reason, message, **evidence):
        super().__init__(message)
        self.reason = reason
        self.evidence = evidence


def run(argv, deadline, floor=2.0):
    # A floor, so the last poll near the deadline is not starved into a bare
    # "timed out" that hides why the refresh did not complete.
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=max(floor, deadline - time.monotonic()))
    except FileNotFoundError:
        # A client enrolled before ldb-tools joined freeipa-client-apply.yml.
        hint = ("; ldb-tools is installed by freeipa-client-apply.yml, re-run it "
                "on this client" if argv[0] == "ldbsearch" else "")
        raise Failure("tool-missing", "%s not found%s" % (argv[0], hint))


def marker(domain, deadline):
    out = run(["ldbsearch", "-H", "/var/lib/sss/db/cache_%s.ldb" % domain,
               "-b", "cn=sudorules,cn=custom,cn=%s,cn=sysdb" % domain,
               "-s", "base", "sudoLastFullRefreshTime"], deadline)
    if out.returncode != 0:
        raise Failure("marker-unreadable",
                      "cannot read the SSSD sudo cache (ldbsearch rc=%d); "
                      "ldb-tools is installed by freeipa-client-apply.yml"
                      % out.returncode)
    # An empty container (no refresh has ever completed) has no attribute.
    found = MARKER.search(out.stdout)
    return int(found.group(1)) if found else None


# What `systemctl is-active` prints; anything else is reported as "unknown"
# (child output is never printed).
UNIT_STATES = ("active", "inactive", "failed", "activating", "deactivating", "reloading")
# Each recovery command gets at least this long even past the deadline: the
# Ansible task allows 30 s beyond it, and a start can take a few seconds.
RECOVERY_FLOOR = 10.0


def sssd_state(deadline):
    """Say what became of SSSD after sss_cache or the restart failed.

    A restart that failed or was killed by this helper's own timeout can leave
    SSSD stopped (the restart job may even go on after systemctl is killed), and
    PAM/SSH logins on this client depend on it. So the state is read after the
    failure, never assumed, and a stopped SSSD is started again.
    """
    try:
        state = run(["systemctl", "is-active", "sssd"], deadline, RECOVERY_FLOOR)
        word = state.stdout.strip()
        word = word if word in UNIT_STATES else "unknown"
        if state.returncode == 0:
            return "SSSD is active"
        started = run(["systemctl", "start", "sssd"], deadline, RECOVERY_FLOOR)
        if started.returncode == 0:
            return "SSSD was %s and was started" % word
        return ("SSSD was %s and could not be started (systemctl start rc=%d)"
                % (word, started.returncode))
    except subprocess.TimeoutExpired as exc:
        return "SSSD state is unknown (%s timed out)" % " ".join(exc.cmd)
    except Failure as exc:
        return "SSSD state is unknown (%s)" % exc


def settings(data):
    domain = data["domain"]
    if not isinstance(domain, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", domain):
        raise Failure("invalid-input", "invalid domain")
    timeout = int(data.get("timeout", 60))
    interval = float(data.get("interval", 1))
    start = time.monotonic()
    return domain, timeout, interval, start, start + timeout


# The properties restart_bound reads, each requested with its own -p and parsed by
# key: with several properties `--value` prints bare values in an order that is
# systemd's, not the command line's.
UNIT_PROPERTIES = ("ActiveState", "ActiveEnterTimestampMonotonic")


def restart_bound(issued, deadline):
    """Prove a new SSSD instance became active after the restart was issued.

    Returns the realtime second that instance became active (the floor a refresh
    marker must exceed, as `restarted` is for a restart that returned), or None
    while no instance has: the old one is still the active one, or the new one is
    still activating. A marker is not evidence of a restart until then.

    systemd records when a unit last entered "active" on CLOCK_MONOTONIC, in
    microseconds, the clock `issued` was read from. An instance that entered
    active after the restart was issued is a new one; the old instance's last
    writes precede its stop, which precedes that. The realtime second is derived
    from the age of that timestamp on this host and is fixed by the caller once
    found. Reads only (`systemctl show`), never start/restart/is-active.
    """
    argv = ["systemctl", "show"]
    for name in UNIT_PROPERTIES:
        argv += ["-p", name]
    out = run(argv + ["sssd"], deadline)
    if out.returncode != 0:
        raise Failure("refresh-not-confirmed",
                      "cannot read the SSSD unit state (systemctl show rc=%d)" % out.returncode)
    props = {}
    for line in out.stdout.splitlines():
        key, equals, value = line.partition("=")
        if equals:
            props[key] = value
    state, entered = props.get("ActiveState"), props.get("ActiveEnterTimestampMonotonic")
    if state is None or entered is None or not entered.isdigit():
        raise Failure("refresh-not-confirmed",
                      "cannot read the SSSD unit state (systemctl show printed no usable %s)"
                      % " and ".join(UNIT_PROPERTIES))
    if state != "active" or int(entered) <= issued:
        return None
    mono_us, now = time.monotonic_ns() // 1000, time.time()
    return int(now - (mono_us - int(entered)) / 1e6)


def await_refresh(domain, before, restarted, interval, deadline, issued=None):
    """Poll until the start-up refresh is recorded; return (done, seen, floor, error).

    A refresh counts only when the marker is a value that was not there before
    the restart and is later than the floor: the second the restart finished
    (`restarted`) or, when the restart was killed by the timeout and only `issued`
    is known, the second the new instance became active (restart_bound; until one
    is proven no marker counts, since nothing says the restart took effect). The
    floor is fixed once known. Only the read before the restart fails fast. SSSD
    is restarting now: a read can fail while it comes up, so keep polling to the
    deadline and report the last error if the refresh never shows.
    """
    seen, error, floor = None, None, restarted
    while True:
        try:
            if floor is None:
                floor = restart_bound(issued, deadline)
            if floor is not None:
                seen = marker(domain, deadline)
        except Failure as exc:
            error = str(exc)
        except subprocess.TimeoutExpired as exc:
            error = "%s timed out" % exc.cmd[0]
        else:
            if floor is not None and seen is not None and seen != before and seen > floor:
                return True, seen, floor, None
        if time.monotonic() + interval >= deadline:
            return False, seen, floor, error
        time.sleep(interval)


def converge(data):
    domain, timeout, interval, start, deadline = settings(data)

    # Read before touching SSSD: a missing reader fails here, and the value is
    # what a refresh that predates the restart would leave behind.
    try:
        before = marker(domain, deadline)
    except subprocess.TimeoutExpired as exc:
        raise Failure("marker-read-timeout", "timed out running %s" % exc.cmd[0])
    issued = None
    for argv, step in ((["sss_cache", "-E"], "expire"), (["systemctl", "restart", "sssd"], "restart")):
        name = " ".join(argv)
        if step == "restart":
            # Read just before the command, on the clock systemd timestamps in: an
            # instance that became active after this is the restart's.
            issued = time.monotonic_ns() // 1000
        try:
            done = run(argv, deadline)
            problem = "%s failed (rc=%d)" % (name, done.returncode) if done.returncode != 0 else None
            reason = step + "-failed"
        except subprocess.TimeoutExpired:
            problem, reason = "%s timed out" % name, step + "-timeout"
        except Failure as exc:
            # The command is missing: SSSD was not touched by it.
            problem, reason = str(exc), "tool-missing"
        if problem:
            # A restart killed by the timeout may still take effect (its job goes on
            # without systemctl): hand over when it was issued so that the next round
            # can confirm it. It did not return, so there is no `restarted`.
            evidence = {"before": before, "issued": issued} if reason == "restart-timeout" else {}
            raise Failure(reason, "%s; %s" % (problem, sssd_state(deadline)), **evidence)
    # After both returned: the old instance has stopped, so its last write is
    # at or before this second.
    restarted = int(time.time())
    done, seen, _, error = await_refresh(domain, before, restarted, interval, deadline)
    if done:
        return {"converged": True, "waited": round(time.monotonic() - start, 1)}
    raise Failure(
        "refresh-timeout",
        "SSSD sudo full refresh did not complete within %ds "
        "(sudoLastFullRefreshTime before=%s, restarted at %d, now=%s%s); "
        "is the host offline from FreeIPA?"
        % (timeout, before, restarted, seen,
           "; last read error: " + error if error else ""),
        before=before, restarted=restarted)


def confirm(data):
    """Has the refresh of an earlier attempt been recorded since? Touches nothing."""
    domain, timeout, interval, start, deadline = settings(data)
    before, restarted, issued = data.get("before"), data.get("restarted"), data.get("issued")
    if not (is_epoch(restarted) or is_epoch(issued)) or not (before is None or is_epoch(before)):
        raise Failure("invalid-input", "confirm needs the restart time (or the moment the restart "
                      "was issued) and the marker before the restart of the attempt it confirms")
    if not is_epoch(restarted):
        restarted = None
    done, seen, floor, error = await_refresh(domain, before, restarted, interval, deadline, issued)
    if done:
        return {"converged": True, "confirmed": True, "waited": round(time.monotonic() - start, 1)}
    if restarted is not None:
        evidence = {"before": before, "restarted": restarted}
        detail = "restarted at %d" % restarted
    else:
        evidence = {"before": before, "issued": issued}
        detail = ("no SSSD instance became active after the restart was issued" if floor is None
                  else "an instance became active at %d" % floor)
    raise Failure(
        "refresh-not-confirmed",
        "SSSD sudo full refresh was not confirmed within %ds "
        "(sudoLastFullRefreshTime before=%s, %s, now=%s%s)"
        % (timeout, before, detail, seen,
           "; last read error: " + error if error else ""),
        **evidence)


def parse_object(text):
    try:
        value = json.loads(text) if isinstance(text, str) else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def clip(text):
    """Make a message fit and be safe to print as JSON.

    Ansible decodes a client's output with surrogateescape, so bytes that are not
    UTF-8 arrive as lone surrogates. The plan this message goes into is read back
    by the playbook's from_json, which refuses a lone surrogate ("Refusing to
    deserialize an invalid UTF8 string value") and would take the named PARTIAL
    message with it. A lone surrogate becomes "?", one for one, so the readable
    text around it stays and the length is the same.
    """
    text = text if isinstance(text, str) else json.dumps(text)
    text = text.encode("utf-8", "replace").decode("utf-8")
    return text if len(text) <= MESSAGE_LIMIT else text[:MESSAGE_LIMIT] + "..."


def no_output_message(row, rc):
    """What a client that ended without the helper's JSON said, for the operator.

    The process can end before the helper prints anything (a privilege
    escalation that grants the shell and then refuses, a missing interpreter), and
    then Ansible reports the output as module_stdout/module_stderr and not as
    stdout/stderr ("Module result deserialization failed" with an rc). That text
    is the only diagnosis there is, so it goes into the message after Ansible's
    own: the whole is clipped like every other message.
    """
    output = ""
    for key in ("stderr", "module_stderr", "module_stdout", "stdout"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            output = value.strip()
            break
    said = row.get("msg") if isinstance(row.get("msg"), str) else ""
    parts = [part for part in (said, output) if part]
    return clip("; ".join(parts) if parts else "rc=%d" % rc)


def classify(row):
    """Say what one client's attempt came to: (None, {}) when it finished.

    Judged from the structure of Ansible's result, never from the wording of a
    message: unreachable (no return code), a task that timed out, a task that
    failed without running the helper (a refused sudo has no return code
    either), or the helper's own exit code and JSON.
    """
    if row.get("skipped"):
        return "skipped", {"message": "the refresh task was skipped for this client"}
    if row.get("unreachable"):
        return "unreachable", {"message": clip(row.get("msg") or "unreachable")}
    out = parse_object(row.get("stdout"))
    rc = row.get("rc")
    if is_epoch(rc):
        if rc == 0:
            if out.get("converged") is True:
                return None, {}
            return "helper-no-output", {"message": "the helper exited 0 without reporting a finished refresh"}
        reason = out.get("reason")
        if out.get("ok") is False and reason in REASONS:
            evidence = {"message": clip(out.get("message") or row.get("stderr") or "")}
            for key in EVIDENCE_KEYS:
                if key in out:
                    evidence[key] = out[key]
            return reason, evidence
        return "helper-no-output", {"message": no_output_message(row, rc)}
    if row.get("timedout"):
        return "task-timeout", {"message": clip(row.get("msg") or "the task timed out")}
    return "task-failed", {"message": clip(row.get("msg") or "the task failed before the helper ran")}


def plan(data):
    """Fold one round of results into the plan and say what the next round does.

    State in, state out (the playbook keeps it in one fact): clients, done,
    attempts, last (per unfinished client: reason, retry, attempts, message),
    todo (the next round's work), unfinished. Round 0 only creates the first
    round's work. A client with no result for an attempt it was given is
    unfinished (no-result), never done.
    """
    clients = [str(c) for c in data["clients"]]
    max_rounds = max(1, int(data["max_rounds"]))
    state = data.get("state") or {}
    done = [c for c in clients if c in state.get("done", [])]
    attempts = {c: int(state.get("attempts", {}).get(c, 0)) for c in clients}
    last = {c: v for c, v in state.get("last", {}).items() if c in clients and c not in done}
    if int(data["round"]) == 0:
        todo = [{"host": c, "mode": "refresh"} for c in clients]
    else:
        rows = {}
        for result in data.get("results") or []:
            item = result.get("item")
            rows[item.get("host") if isinstance(item, dict) else item] = result
        todo = []
        for given in state.get("todo", []):
            host = given["host"]
            attempts[host] = attempts.get(host, 0) + 1
            reason, evidence = classify(rows[host]) if host in rows else (
                "no-result", {"message": "the refresh task registered no result for this client"})
            if reason is None:
                done.append(host)
                last.pop(host, None)
                continue
            confirming = given.get("mode") == "confirm"
            if confirming and reason in CONFIRM_AGAIN:
                # The confirmation did not run: what it was to confirm is unchanged.
                evidence = dict(evidence, **{key: given[key] for key in EVIDENCE_KEYS if key in given})
            retry = next_retry(reason, evidence, confirming)
            last[host] = {"reason": reason, "retry": retry, "attempts": attempts[host],
                          "message": evidence["message"]}
            if retry == "none" or attempts[host] >= max_rounds:
                continue
            if retry == "confirm":
                entry = {"host": host, "mode": "confirm", "before": evidence.get("before")}
                entry.update({key: evidence[key] for key in EVIDENCE_KEYS[1:] if is_epoch(evidence.get(key))})
                todo.append(entry)
            else:
                todo.append({"host": host, "mode": "refresh"})
    done = [c for c in clients if c in done]
    return {"clients": clients, "done": done, "attempts": attempts, "last": last, "todo": todo,
            "unfinished": [c for c in clients if c not in done], "round": int(data["round"]),
            "max_rounds": max_rounds}


MODES = {"refresh": converge, "confirm": confirm, "plan": plan}


def main():
    try:
        data = json.load(sys.stdin)
        action = MODES.get(data.get("mode", "refresh"))
        if action is None:
            raise Failure("invalid-input", "unknown mode")
        print(json.dumps(action(data)))
    except subprocess.TimeoutExpired as exc:
        failure = Failure("marker-read-timeout", "timed out running %s" % exc.cmd[0])
    except Failure as exc:
        failure = exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        failure = Failure("invalid-input", str(exc))
    else:
        return 0
    print(str(failure), file=sys.stderr)
    print(json.dumps(dict(failure.evidence, ok=False, reason=failure.reason,
                          retry=next_retry(failure.reason, failure.evidence), message=str(failure))))
    return 1


if __name__ == "__main__":
    sys.exit(main())

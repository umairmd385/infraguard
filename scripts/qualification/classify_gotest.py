#!/usr/bin/env python3
"""Decide what a `go test -json` stream AND the process exit status prove
(IG-Q-01, IG-M2-P2-H01, H03).

Evidence counts only as a complete lifecycle: every execution has its own "run" and
its own end, the package named by its exact import path has ended after them, and
the exit status agrees. A skipped execution is never hidden by a later pass.

Usage: classify_gotest.py STREAM.json TEST_NAME PACKAGES EXIT_STATUS [COUNT]
PACKAGES is a comma-separated list of exact import paths. Prints the status on the
first line and an explanation on the second; the caller decides what each means."""
import json
import sys
from collections import namedtuple

PASSED, FAILED, SKIPPED = "PASSED", "FAILED", "SKIPPED"
NOT_RUN, BUILD_FAILED, TIMEOUT = "NOT_RUN", "BUILD_FAILED", "TIMEOUT"
CRASHED, INCOMPLETE, INFRA = "CRASHED", "INCOMPLETE", "INFRA"
ENDS = ("pass", "fail", "skip")

Summary = namedtuple("Summary", "status detail passed failed skipped")


def _parse(text):
    """Returns (events, truncated). Lines that are not JSON objects are toolchain
    messages, unless they look like a cut-off event."""
    events, truncated = [], False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            truncated = truncated or line.startswith('{"')
            continue
        if isinstance(e, dict) and "Action" in e:
            events.append(e)
    return events, truncated


def _abnormal(events, truncated, exit_status):
    """Why the stream cannot be read as test results at all, or None."""
    if exit_status == 124:
        return TIMEOUT, "the process was stopped at its time limit"
    if not events:
        return INFRA, "no go test events were produced"
    outputs = [str(e.get("Output", "")) for e in events]
    if any(e["Action"] == "build-fail" for e in events) or any("[build failed]" in o or "[setup failed]" in o for o in outputs):
        return BUILD_FAILED, "the package did not build"
    for o in outputs:
        if o.startswith("panic: test timed out"):
            return TIMEOUT, "go test reported its timeout"
    for o in outputs:
        # unindented: the runtime's own report, not a test's log line
        if o.startswith("panic: ") or o.startswith("fatal error: "):
            return CRASHED, "the test binary crashed: " + o.strip()[:160]
    if truncated:
        return INCOMPLETE, "a test event is cut off"
    return None


def _executions(events, wanted):
    """Per-execution accounting for the (package, test) pairs wanted() accepts.
    Returns (ended: list of (package, test, action), problems, last_index_by_package)."""
    open_, ended, problems, last = {}, [], [], {}
    for i, e in enumerate(events):
        t, p, a = e.get("Test"), e.get("Package"), e["Action"]
        if not t or not wanted(p, t):
            continue
        key = (p, t)
        if a == "run":
            if key in open_:
                problems.append(f"{t} started again before it ended")
            open_[key] = i
        elif a in ENDS:
            if key not in open_:
                problems.append(f"{t} ended ({a}) without having started")
            else:
                del open_[key]
            ended.append((p, t, a))
        else:
            continue
        last[p] = i
    problems += [f"{t} started and never ended" for _, t in open_]
    return ended, problems, last


def _package_ends(events, last):
    """The one terminal action of each package that ran something. There must be
    exactly one in the whole stream, and after the package's tests."""
    ends, problems = {}, []
    for p, i in last.items():
        found = [(n, e["Action"]) for n, e in enumerate(events) if e.get("Package") == p and not e.get("Test") and e["Action"] in ENDS]
        if len(found) != 1 or found[0][0] < i:
            problems.append(f"package {p} does not have exactly one end, after its tests")
        else:
            ends[p] = found[0][1]
    return ends, problems


def _exit_agrees(ended, ends, exit_status):
    """Each package's end must agree with its own tests, and the exit status with all."""
    failed_in = {p for p, _, a in ended if a == "fail"}
    for p, action in ends.items():
        if p in failed_in and action != "fail":
            return f"a test failed in {p} but that package did not"
        if p not in failed_in and action == "fail":
            return f"package {p} failed although none of its tests did"
    if failed_in:
        if exit_status != 1:
            return f"a test failed but the exit status is {exit_status}, not 1"
    elif exit_status != 0:
        return f"no test failed but the exit status is {exit_status}"
    return None


def classify(text, name, packages, exit_status, count=1):
    """What the stream proves about one required test, run `count` times."""
    if not packages:
        return INFRA, "no expected package was named"
    events, truncated = _parse(text)
    bad = _abnormal(events, truncated, exit_status)
    if bad:
        return bad

    def wanted(p, t):
        return p in packages and (t == name or t.startswith(name + "/"))

    ended, problems, last = _executions(events, wanted)
    if not ended and not problems:
        if any(e.get("Package") in packages and not e.get("Test") and e["Action"] == "fail" for e in events):
            return INFRA, "the package failed without running the test"
        return NOT_RUN, "the named test is not in the output of the expected package"
    ends, more = _package_ends(events, last)
    if problems or more:
        return INCOMPLETE, "; ".join((problems + more)[:3])
    for p in {p for p, t, _ in ended}:
        runs = sum(1 for q, t, _ in ended if q == p and t == name)
        if runs != count:
            return INCOMPLETE, f"{name} ran {runs} time(s) in {p}, expected {count}"
    fails = sorted({t for _, t, a in ended if a == "fail"})
    skips = sorted({t for _, t, a in ended if a == "skip"})
    disagreement = _exit_agrees(ended, ends, exit_status)
    if disagreement:
        return INFRA, disagreement
    if skips:  # before failures: a failed sibling does not make skipped coverage evidence
        why = [str(e.get("Output", "")).strip() for e in events
               if e.get("Test") in skips and ".go:" in str(e.get("Output", ""))]
        return SKIPPED, ("skipped: " + ", ".join(skips) + (" (and failed: " + ", ".join(fails) + ")" if fails else "")
                         + (" | " + " / ".join(why[:3]) if why else ""))
    if fails:
        return FAILED, "failed: " + ", ".join(fails)
    return PASSED, f"passed {count} time(s)"


def summarize(text, package, expected, count, exit_status, allowed_skips, required):
    """What a whole-package run proves: every listed test ran `count` times, no
    execution failed, and nothing was skipped except the exact names allowed (a
    required test is never allowed to skip)."""
    def result(status, detail, ended=()):
        tops = [a for _, t, a in ended if "/" not in t]
        return Summary(status, detail, tops.count("pass"), tops.count("fail"), tops.count("skip"))

    events, truncated = _parse(text)
    bad = _abnormal(events, truncated, exit_status)
    if bad:
        return result(*bad)
    ended, problems, last = _executions(events, lambda p, t: p == package)
    ends, more = _package_ends(events, last)
    if not expected:
        return result(INCOMPLETE, "the list of expected tests is empty", ended)
    missing = sorted(required - expected)
    if missing:
        return result(INCOMPLETE, "required tests are not in this run: " + ", ".join(missing), ended)
    if problems or more:
        return result(INCOMPLETE, "; ".join((problems + more)[:3]), ended)
    for t in sorted(expected):
        runs = sum(1 for _, u, _ in ended if u == t)
        if runs != count:
            return result(INCOMPLETE, f"{t} ran {runs} time(s), expected {count}", ended)
    fails = sorted({t for _, t, a in ended if a == "fail"})
    disagreement = _exit_agrees(ended, ends, exit_status)
    if disagreement:
        return result(INFRA, disagreement, ended)
    allowed = allowed_skips - required
    skips = sorted({t for _, t, a in ended if a == "skip" and t not in allowed})
    if fails:
        also = "; unexpected skips: " + ", ".join(skips) if skips else ""
        return result(FAILED, "failed: " + ", ".join(fails) + also, ended)
    if skips:
        return result(SKIPPED, "unexpected skips: " + ", ".join(skips), ended)
    return result(PASSED, f"{len(expected)} tests, {count} execution(s) each", ended)


def summary_command(path, package, expected_file, count, exit_status, allowed, required):
    """--summary mode for the fixture harness. Exit 0 passed, 1 failed, 5 incomplete."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    with open(expected_file, encoding="utf-8") as f:
        expected = {line.strip() for line in f if line.strip()}
    names = lambda s: {n for n in s.split(",") if n}
    r = summarize(text, package, expected, int(count), int(exit_status), names(allowed), names(required))
    print(f"executions: {r.passed} passed, {r.failed} failed, {r.skipped} skipped "
          f"(top level; {len(expected)} tests x {count})")
    print(f"{r.status}: {r.detail}")
    if r.status == PASSED:
        return 0
    return 5 if r.status in (SKIPPED, INCOMPLETE, NOT_RUN) else 1


def main(argv):
    if len(argv) == 9 and argv[1] == "--summary":
        return summary_command(*argv[2:])
    if len(argv) not in (5, 6):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as f:
        text = f.read()
    status, detail = classify(text, argv[2], {p for p in argv[3].split(",") if p}, int(argv[4]),
                              int(argv[5]) if len(argv) == 6 else 1)
    print(status)
    print(detail.replace("\n", " "))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

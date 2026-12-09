#!/usr/bin/env python3
"""Decide what a `go test -json` stream proves about one required test (IG-Q-01).

A test that prints "=== RUN" and then "--- SKIP" has proved nothing, and neither has
a parent that passes while a subtest skips. Only structured events say which.

Usage: classify_gotest.py STREAM.json TEST_NAME [PACKAGE_SUFFIX]
Prints the status on the first line and a short explanation on the next lines.
Always exits 0; the caller decides what each status means."""
import json
import sys

PASSED, FAILED, SKIPPED = "PASSED", "FAILED", "SKIPPED"
NOT_RUN, BUILD_FAILED, INFRA = "NOT_RUN", "BUILD_FAILED", "INFRA"


def classify(text, name, package_suffix=""):
    events, text_lines = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except ValueError:
            text_lines.append(line)  # e.g. a toolchain message printed outside the event stream
            continue
        if isinstance(e, dict):
            events.append(e)
    if not events:
        return INFRA, "no go test events were produced"

    output = "".join(str(e.get("Output", "")) for e in events) + "\n".join(text_lines)
    if any(e.get("Action") == "build-fail" for e in events) or "[build failed]" in output or "[setup failed]" in output:
        return BUILD_FAILED, "the package did not build"

    def in_package(e):
        return not package_suffix or ("/" + package_suffix + "/") in ("/" + str(e.get("Package", "")) + "/")

    mine = [e for e in events if e.get("Test") and in_package(e) and (e["Test"] == name or e["Test"].startswith(name + "/"))]
    finals = {"pass", "fail", "skip"}
    if mine:
        started = {(e.get("Package"), e["Test"]) for e in mine if e["Action"] == "run"}
        ended = {(e.get("Package"), e["Test"]) for e in mine if e["Action"] in finals}
        fails = [e for e in mine if e["Action"] == "fail"]
        skips = [e for e in mine if e["Action"] == "skip"]
        if fails:
            return FAILED, "failed: " + ", ".join(sorted({e["Test"] for e in fails}))
        if started - ended:
            return INFRA, "started but never finished: " + ", ".join(sorted(t for _, t in started - ended))
        if skips:
            why = [str(e.get("Output", "")).strip() for e in events
                   if e.get("Test") in {s["Test"] for s in skips} and "SKIP" not in str(e.get("Output", "")) and
                   str(e.get("Output", "")).strip() and not str(e.get("Output", "")).startswith("===")]
            return SKIPPED, "skipped: " + ", ".join(sorted({e["Test"] for e in skips})) + (" | " + " / ".join(why[:3]) if why else "")
        if any(e["Test"] == name and e["Action"] == "pass" for e in mine):
            return PASSED, "passed"
        return INFRA, "a subtest ended but the named test never did"

    if "no tests to run" in output:
        return NOT_RUN, "no tests to run"
    if any(e.get("Action") == "fail" and not e.get("Test") for e in events):
        return INFRA, "the package failed without a test failing (panic, exit or crash outside the test)"
    return NOT_RUN, "the named test is not in the output"


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as f:
        status, detail = classify(f.read(), argv[2], argv[3] if len(argv) == 4 else "")
    print(status)
    print(detail)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

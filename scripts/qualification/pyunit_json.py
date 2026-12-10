#!/usr/bin/env python3
"""Run one unittest and report it as `go test -json` events, so that a Python
detecting test is judged by the same rules as a Go one.
Only a failed assertion is a test failure (IG-M2-P2R1-H01). An unexpected
exception or an unexpected success is reported as a crash; a skip or an expected
failure as a skipped execution, even beside a failed one.

Usage: pyunit_json.py TEST_FILE Class.method    exit 0 passed or skipped, 1 otherwise"""
import importlib.util
import json
import os
import sys
import unittest


def main(argv):
    path, name = argv[1], argv[2]
    package = "py:" + path

    def emit(action, test=None):
        event = {"Action": action, "Package": package}
        if test:
            event["Test"] = test
        print(json.dumps(event), flush=True)

    sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
    try:
        spec = importlib.util.spec_from_file_location("detecting_tests", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception as e:  # the mutated code cannot be loaded
        emit("build-fail")
        print(e, file=sys.stderr)
        return 1
    cls, _, method = name.partition(".")
    if not hasattr(getattr(module, cls, None), method or "-"):
        emit("pass")  # no such test: the stream shows no execution
        return 0
    result = unittest.TestResult()
    emit("run", name)
    getattr(module, cls)(method).run(result)
    for _, trace in result.failures + result.errors:
        print(trace, file=sys.stderr)
    broken = bool(result.errors or result.unexpectedSuccesses)
    if broken:
        # unindented "panic: " is how the classifier recognises a crash
        why = "an unexpected exception" if result.errors else "an unexpected success"
        print(json.dumps({"Action": "output", "Package": package, "Test": name, "Output": f"panic: python test: {why}\n"}))
    skipped = len(result.skipped) + len(result.expectedFailures)
    for i in range(skipped):
        emit("run", f"{name}/not-executed-{i}")
        emit("skip", f"{name}/not-executed-{i}")
    failed = broken or bool(result.failures)
    emit("fail" if failed else "skip" if skipped else "pass", name)
    emit("fail" if failed else "pass")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

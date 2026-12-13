"""Regression tests for classify_gotest.py (IG-Q-01, IG-M2-P2-H01, H03): what a
`go test -json` stream AND the process exit status prove.
Run: python3 -I -m unittest discover -s scripts/qualification -p 'test_*.py'"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify_gotest as c  # noqa: E402

PKG = "example.invalid/m/internal/x"


def ev(action, test=None, pkg=PKG, output=None):
    e = {"Action": action}
    if pkg:
        e["Package"] = pkg
    if test:
        e["Test"] = test
    if output is not None:
        e["Output"] = output
    return e


def stream(*events):
    return "".join(json.dumps(e) + "\n" for e in events)


def one(status, test="TestA", pkg=PKG):
    return [ev("run", test, pkg), ev(status, test, pkg)]


def run(events, rc=0, name="TestA", packages=(PKG,), count=1):
    return c.classify(stream(*events), name, set(packages), rc, count)[0]


class Lifecycle(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(run(one("pass") + [ev("pass")]), c.PASSED)

    def test_fail(self):
        self.assertEqual(run(one("fail") + [ev("fail")], rc=1), c.FAILED)

    # the four sequences the reviewer reproduced
    def test_pass_without_run(self):
        self.assertEqual(run([ev("pass", "TestA"), ev("pass")]), c.INCOMPLETE)

    def test_pass_then_package_fail(self):
        self.assertEqual(run(one("pass") + [ev("fail")], rc=1), c.INFRA)

    def test_package_fail_with_exit_zero(self):
        self.assertEqual(run(one("pass") + [ev("fail")], rc=0), c.INFRA)

    def test_fail_without_run_or_package_end(self):
        self.assertEqual(run([ev("fail", "TestA")], rc=1), c.INCOMPLETE)

    def test_second_execution_never_ends(self):
        self.assertEqual(run(one("pass") + [ev("run", "TestA"), ev("pass")], count=2), c.INCOMPLETE)
        # as reproduced by the reviewer, with one execution requested: the count alone would not see it
        self.assertEqual(run(one("pass") + [ev("run", "TestA"), ev("pass")]), c.INCOMPLETE)

    def test_no_package_termination(self):
        self.assertEqual(run(one("pass")), c.INCOMPLETE)
        self.assertEqual(run(one("fail"), rc=1), c.INCOMPLETE)

    def test_two_runs_without_an_end_between(self):
        self.assertEqual(run([ev("run", "TestA"), ev("run", "TestA"), ev("pass", "TestA"), ev("pass")]), c.INCOMPLETE)

    def test_child_without_run(self):
        self.assertEqual(run([ev("run", "TestA"), ev("pass", "TestA/x"), ev("pass", "TestA"), ev("pass")]), c.INCOMPLETE)

    def test_truncated_json_line(self):
        s = stream(*one("pass"), ev("pass")) + '{"Action":"fa'
        self.assertEqual(c.classify(s, "TestA", {PKG}, 0)[0], c.INCOMPLETE)


class ExitStatus(unittest.TestCase):
    def test_pass_needs_exit_zero(self):
        self.assertEqual(run(one("pass") + [ev("pass")], rc=1), c.INFRA)

    def test_fail_needs_exit_one(self):
        for rc in (0, 2, 137, -9):
            self.assertEqual(run(one("fail") + [ev("fail")], rc=rc), c.INFRA, rc)

    def test_timeout_exit(self):
        self.assertEqual(run(one("fail") + [ev("fail")], rc=124), c.TIMEOUT)

    def test_go_test_timeout_panic(self):
        self.assertEqual(run([ev("run", "TestA"), ev("output", "TestA", output="panic: test timed out after 1s\n"),
                              ev("fail", "TestA"), ev("fail")], rc=1), c.TIMEOUT)


class Crashes(unittest.TestCase):
    def test_panic_in_the_test_is_not_an_assertion_failure(self):
        self.assertEqual(run([ev("run", "TestA"), ev("output", "TestA", output="panic: runtime error [recovered]\n"),
                              ev("fail", "TestA"), ev("fail")], rc=1), c.CRASHED)

    def test_fatal_error(self):
        self.assertEqual(run([ev("run", "TestA"), ev("output", output="fatal error: concurrent map writes\n"), ev("fail")], rc=1), c.CRASHED)

    def test_panic_outside_the_test(self):
        self.assertEqual(run([ev("output", output="panic: boom\n"), ev("fail")], rc=1), c.CRASHED)

    def test_a_logged_word_panic_is_not_a_crash(self):
        self.assertEqual(run([ev("run", "TestA"), ev("output", "TestA", output="    x_test.go:1: panic: expected\n"),
                              ev("pass", "TestA"), ev("pass")]), c.PASSED)

    def test_build_failure(self):
        self.assertEqual(run([{"Action": "build-fail", "ImportPath": PKG}], rc=1), c.BUILD_FAILED)
        self.assertEqual(run([ev("output", output="FAIL\texample.invalid/m [build failed]\n"), ev("fail")], rc=1), c.BUILD_FAILED)

    def test_garbage_stream(self):
        self.assertEqual(c.classify("not json\n", "TestA", {PKG}, 0)[0], c.INFRA)
        self.assertEqual(c.classify("", "TestA", {PKG}, 0)[0], c.INFRA)


class Identity(unittest.TestCase):
    def test_absent_and_exact_name(self):
        self.assertEqual(run([ev("pass")]), c.NOT_RUN)
        self.assertEqual(run(one("pass", "TestAB") + [ev("pass")]), c.NOT_RUN)

    def test_exact_package(self):
        for other in ("example.invalid/m/internal/xyz", "example.invalid/m/internal/x/sub", "other.invalid/internal/x"):
            self.assertEqual(run(one("pass", pkg=other) + [ev("pass", pkg=other)]), c.NOT_RUN, other)

    def test_package_end_of_another_package_does_not_count(self):
        self.assertEqual(run(one("pass") + [ev("pass", pkg="example.invalid/m/other")]), c.INCOMPLETE)

    def test_no_expected_package_is_an_error(self):
        self.assertEqual(run(one("pass") + [ev("pass")], packages=()), c.INFRA)


class SkipsAndCounts(unittest.TestCase):
    def test_skip(self):
        self.assertEqual(run(one("skip") + [ev("pass")]), c.SKIPPED)

    def test_skipped_child_under_passing_parent(self):
        self.assertEqual(run([ev("run", "TestA"), ev("run", "TestA/x"), ev("skip", "TestA/x"), ev("pass", "TestA"), ev("pass")]), c.SKIPPED)

    def test_skip_then_pass_is_still_a_skip(self):
        self.assertEqual(run(one("skip") + one("pass") + [ev("pass")], count=2), c.SKIPPED)

    def test_fewer_executions_than_requested(self):
        self.assertEqual(run(one("pass") + [ev("pass")], count=20), c.INCOMPLETE)

    def test_all_requested_executions(self):
        self.assertEqual(run(one("pass") * 3 + [ev("pass")], count=3), c.PASSED)

    def test_a_failure_in_any_execution(self):
        self.assertEqual(run(one("fail") + one("pass") + [ev("fail")], rc=1, count=2), c.FAILED)


class Consistency(unittest.TestCase):
    """IG-M2-P2R1-H02: the three streams the reviewer reproduced."""

    def test_package_end_before_its_tests(self):
        self.assertEqual(run([ev("pass")] + one("pass") + [ev("pass")]), c.INCOMPLETE)

    def test_two_package_ends(self):
        self.assertEqual(run(one("pass") + [ev("pass"), ev("pass")]), c.INCOMPLETE)

    def test_failure_in_a_passing_package(self):
        other = "example.invalid/m/internal/y"
        events = one("fail") + [ev("pass")] + one("pass", pkg=other) + [ev("fail", pkg=other)]
        self.assertEqual(run(events, rc=1, packages=(PKG, other)), c.INFRA)
        # the other failing package ran none of the tests: only the failure's own package shows it
        events = one("fail") + [ev("pass"), ev("fail", pkg=other)]
        self.assertEqual(run(events, rc=1, packages=(PKG, other)), c.INFRA)

    def test_skipped_subtest_is_not_masked_by_a_failed_one(self):
        events = [ev("run", "TestA"), ev("run", "TestA/a"), ev("skip", "TestA/a"), ev("run", "TestA/b"),
                  ev("fail", "TestA/b"), ev("fail", "TestA"), ev("fail")]
        self.assertEqual(run(events, rc=1), c.SKIPPED)

    def test_a_whole_run_reports_both(self):
        r = whole(one("fail") + one("skip", "TestB") + [ev("fail")], rc=1)
        self.assertEqual(r.status, c.FAILED)
        self.assertIn("TestB", r.detail)


def whole(events, expected=("TestA", "TestB"), count=1, rc=0, allowed=(), required=()):
    return c.summarize(stream(*events), PKG, set(expected), count, rc, set(allowed), set(required))


class Accounting(unittest.TestCase):
    """Whole-package runs (the fixture harness): per execution, never last-outcome."""

    def test_all_pass(self):
        r = whole(one("pass", "TestA") + one("pass", "TestB") + [ev("pass")])
        self.assertEqual((r.status, r.passed, r.failed, r.skipped), (c.PASSED, 2, 0, 0))

    def test_skip_then_pass_is_reported(self):  # the reviewer's reproduction
        r = whole(one("skip") + one("pass") + one("pass", "TestB") * 2 + [ev("pass")], count=2)
        self.assertEqual((r.status, r.skipped, r.passed), (c.SKIPPED, 1, 3))

    def test_missing_repetitions(self):
        r = whole(one("pass") + one("pass", "TestB") * 2 + [ev("pass")], count=2)
        self.assertEqual(r.status, c.INCOMPLETE)

    def test_a_listed_test_that_never_ran(self):
        self.assertEqual(whole(one("pass") + [ev("pass")]).status, c.INCOMPLETE)

    def test_empty_inventory(self):
        self.assertEqual(whole([ev("pass")], expected=()).status, c.INCOMPLETE)

    def test_exact_skip_exception_only(self):
        events = one("pass") + one("skip", "TestQualifyX") + [ev("pass")]
        self.assertEqual(whole(events, expected=("TestA", "TestQualifyX"), allowed=("TestQualifyX",)).status, c.PASSED)
        self.assertEqual(whole(events, expected=("TestA", "TestQualifyX"), allowed=("TestQualify",)).status, c.SKIPPED)

    def test_required_beats_allowed(self):
        events = one("pass") + one("skip", "TestB") + [ev("pass")]
        self.assertEqual(whole(events, allowed=("TestB",), required=("TestB",)).status, c.SKIPPED)

    def test_required_must_be_in_the_run(self):
        self.assertEqual(whole(one("pass") + [ev("pass")], expected=("TestA",), required=("TestZ",)).status, c.INCOMPLETE)

    def test_failure_and_exit_status(self):
        events = one("fail") + one("pass", "TestB") + [ev("fail")]
        self.assertEqual(whole(events, rc=1).status, c.FAILED)
        self.assertEqual(whole(events, rc=0).status, c.INFRA)
        self.assertEqual(whole(one("pass") + one("pass", "TestB") + [ev("fail")], rc=1).status, c.INFRA)

    def test_unterminated(self):
        self.assertEqual(whole(one("pass") + [ev("run", "TestB")]).status, c.INCOMPLETE)


class ToolTest2JsonIntegration(unittest.TestCase):
    """Feed real `go tool test2json` output from combined stdout+stderr into
    classify() and summarize() (M6)."""

    @staticmethod
    def _to_json(raw_stream):
        import subprocess
        proc = subprocess.run(
            ["go", "tool", "test2json", "-t", "-p", PKG],
            input=raw_stream,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout

    def test_panic_with_stderr_merged_is_crashed_not_incomplete(self):
        stdout_only = "\x16=== RUN   TestPanic\n"
        stderr = "panic: goroutine boom\n\ngoroutine 7 [running]:\nexample.invalid/m/internal/x.TestPanic.func1()\n\t/tmp/x_test.go:10 +0x25\n"
        # Without stderr, test2json produces an incomplete stream.
        self.assertEqual(c.classify(self._to_json(stdout_only), "TestPanic", {PKG}, 2)[0], c.INCOMPLETE)
        # With stderr merged before test2json, it is CRASHED (exit 1 in summary mode).
        combined_json = self._to_json(stdout_only + stderr)
        self.assertEqual(c.classify(combined_json, "TestPanic", {PKG}, 2)[0], c.CRASHED)
        summary = c.summarize(combined_json, PKG, {"TestPanic"}, 1, 2, set(), set())
        self.assertEqual(summary.status, c.CRASHED)

    def test_fatal_error_with_stderr_merged_is_crashed(self):
        combined = "\x16=== RUN   TestFatal\nfatal error: concurrent map writes\n\ngoroutine 8 [running]:\n"
        combined_json = self._to_json(combined)
        self.assertEqual(c.classify(combined_json, "TestFatal", {PKG}, 2)[0], c.CRASHED)
        self.assertEqual(c.summarize(combined_json, PKG, {"TestFatal"}, 1, 2, set(), set()).status, c.CRASHED)

    def test_race_warning_inside_test_is_failed(self):
        combined = (
            "\x16=== RUN   TestRace\n"
            "==================\n"
            "WARNING: DATA RACE\n"
            "Read at 0x00c00011a328 by goroutine 9:\n"
            "  example.invalid/m/internal/x.TestRace.func2()\n"
            "      /tmp/x_test.go:5 +0x7b\n"
            "==================\n"
            "    testing.go:1617: race detected during execution of test\n"
            "\x16--- FAIL: TestRace (0.00s)\n"
            "\x16FAIL\n"
        )
        combined_json = self._to_json(combined)
        self.assertEqual(c.classify(combined_json, "TestRace", {PKG}, 1)[0], c.FAILED)
        self.assertEqual(c.summarize(combined_json, PKG, {"TestRace"}, 1, 1, set(), set()).status, c.FAILED)

    def test_race_warning_outside_test_is_infra_not_pass(self):
        combined = (
            "==================\n"
            "WARNING: DATA RACE\n"
            "Read at 0x00c00011a048 by goroutine 8:\n"
            "  example.invalid/m/internal/x.init.0.func2()\n"
            "      /tmp/x_test.go:15 +0x7b\n"
            "==================\n"
            "\x16=== RUN   TestInitRace\n"
            "\x16--- PASS: TestInitRace (0.00s)\n"
            "testing: race detected outside of test execution\n"
            "\x16FAIL\n"
        )
        combined_json = self._to_json(combined)
        self.assertEqual(c.classify(combined_json, "TestInitRace", {PKG}, 1)[0], c.INFRA)
        self.assertEqual(c.summarize(combined_json, PKG, {"TestInitRace"}, 1, 1, set(), set()).status, c.INFRA)


if __name__ == "__main__":
    unittest.main()

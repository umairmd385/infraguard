"""Regression tests for classify_gotest.py (IG-Q-01): what a `go test -json` stream
proves about one required test. Run: python3 -I -m unittest scripts/qualification/test_classify_gotest.py"""
import json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify_gotest as c  # noqa: E402

PKG = "example.invalid/m/internal/x"


def ev(action, test=None, pkg=PKG, output=None):
    e = {"Action": action, "Package": pkg}
    if test:
        e["Test"] = test
    if output is not None:
        e["Output"] = output
    return e


def stream(*events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


def run(*events, name="TestA"):
    return c.classify(stream(*events), name)[0]


class Classify(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(run(ev("run", "TestA"), ev("pass", "TestA"), ev("pass")), c.PASSED)

    def test_fail(self):
        self.assertEqual(run(ev("run", "TestA"), ev("fail", "TestA"), ev("fail")), c.FAILED)

    def test_skip_is_not_an_execution(self):
        # Go prints "=== RUN" and then "--- SKIP"; the package still passes.
        self.assertEqual(run(ev("run", "TestA"), ev("skip", "TestA"), ev("pass")), c.SKIPPED)

    def test_parent_pass_with_skipped_child(self):
        self.assertEqual(run(ev("run", "TestA"), ev("run", "TestA/one"), ev("pass", "TestA/one"),
                             ev("run", "TestA/two"), ev("skip", "TestA/two"), ev("pass", "TestA"), ev("pass")), c.SKIPPED)

    def test_all_children_pass(self):
        self.assertEqual(run(ev("run", "TestA"), ev("run", "TestA/one"), ev("pass", "TestA/one"),
                             ev("pass", "TestA"), ev("pass")), c.PASSED)

    def test_failed_child_fails(self):
        self.assertEqual(run(ev("run", "TestA"), ev("run", "TestA/one"), ev("fail", "TestA/one"),
                             ev("fail", "TestA"), ev("fail")), c.FAILED)

    def test_fail_wins_over_skip(self):
        # a mutant that fails one subtest is caught even if another subtest skips
        self.assertEqual(run(ev("run", "TestA"), ev("fail", "TestA/one"), ev("skip", "TestA/two"), ev("fail", "TestA")), c.FAILED)

    def test_absent(self):
        self.assertEqual(run(ev("pass")), c.NOT_RUN)
        self.assertEqual(run(ev("run", "TestAB"), ev("pass", "TestAB"), ev("pass")), c.NOT_RUN)  # exact name, not a prefix
        self.assertEqual(run(ev("run", "TestA2/TestA"), ev("pass", "TestA2/TestA")), c.NOT_RUN)

    def test_no_tests_to_run(self):
        self.assertEqual(run(ev("output", output="testing: warning: no tests to run\n"), ev("pass")), c.NOT_RUN)

    def test_started_but_never_finished(self):
        self.assertEqual(run(ev("run", "TestA"), ev("fail")), c.INFRA)

    def test_build_failure(self):
        self.assertEqual(run(ev("build-fail", pkg=None) | {"ImportPath": PKG + " [" + PKG + ".test]"}), c.BUILD_FAILED)
        self.assertEqual(run(ev("output", output="FAIL\texample.invalid/m [build failed]\n"), ev("fail")), c.BUILD_FAILED)

    def test_panic_outside_the_test(self):
        self.assertEqual(run(ev("output", output="panic: boom\n"), ev("fail")), c.INFRA)

    def test_garbage_stream(self):
        self.assertEqual(c.classify("not json\n", "TestA")[0], c.INFRA)
        self.assertEqual(c.classify("", "TestA")[0], c.INFRA)

    def test_package_identity(self):
        # the test must have run in the package asked for, not another one with the same name
        s = stream(ev("run", "TestA", pkg="example.invalid/m/internal/other"), ev("pass", "TestA", pkg="example.invalid/m/internal/other"))
        self.assertEqual(c.classify(s, "TestA", package_suffix="internal/x")[0], c.NOT_RUN)
        self.assertEqual(c.classify(s, "TestA", package_suffix="internal/other")[0], c.PASSED)
        self.assertEqual(c.classify(s, "TestA", package_suffix="")[0], c.PASSED)

    def test_package_pattern_covers_subpackages_on_path_boundaries(self):
        # "./cmd/..." names cmd/infraguard; "internal/x" must not match "internal/xyz"
        s = stream(ev("run", "TestA", pkg="example.invalid/m/cmd/infraguard"), ev("pass", "TestA", pkg="example.invalid/m/cmd/infraguard"))
        self.assertEqual(c.classify(s, "TestA", package_suffix="cmd")[0], c.PASSED)
        s = stream(ev("run", "TestA", pkg="example.invalid/m/internal/xyz"), ev("pass", "TestA", pkg="example.invalid/m/internal/xyz"))
        self.assertEqual(c.classify(s, "TestA", package_suffix="internal/x")[0], c.NOT_RUN)

    def test_two_packages_one_skips(self):
        o = "example.invalid/m/internal/o"
        self.assertEqual(run(ev("run", "TestA"), ev("pass", "TestA"), ev("run", "TestA", pkg=o), ev("skip", "TestA", pkg=o)), c.SKIPPED)


if __name__ == "__main__":
    unittest.main()

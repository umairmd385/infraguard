"""Controls for pyunit_json.py (IG-M2-P2R1-H01): only a failed assertion is
detection evidence."""
import os
import subprocess
import sys
import tempfile
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import classify_gotest as c  # noqa: E402

BODY = """import unittest

class T(unittest.TestCase):
%s
"""


def verdict(method, name="T.test_x", module=None):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "test_x.py")
        with open(path, "w") as f:
            f.write(module if module is not None else BODY % method)
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(here, "pyunit_json.py"), path, name],
                           capture_output=True, text=True)
        return c.classify(p.stdout, name, {"py:" + path}, p.returncode)[0]


class Adapter(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(verdict("    def test_x(self):\n        pass\n"), c.PASSED)

    def test_assertion_failure(self):
        self.assertEqual(verdict("    def test_x(self):\n        self.assertEqual(1, 2)\n"), c.FAILED)

    def test_unexpected_exception(self):  # the reviewer's reproduction
        self.assertEqual(verdict("    def test_x(self):\n        raise RuntimeError('infrastructure failure')\n"), c.CRASHED)

    def test_error_in_set_up(self):
        self.assertEqual(verdict("    def setUp(self):\n        {}['k']\n    def test_x(self):\n        pass\n"), c.CRASHED)

    def test_error_and_failure_together(self):
        body = ("    def test_x(self):\n        with self.subTest('a'):\n            self.fail()\n"
                "        with self.subTest('b'):\n            raise OSError()\n")
        self.assertEqual(verdict(body), c.CRASHED)

    def test_exit_inside_the_test(self):
        for body in ("raise SystemExit(1)", "import os; os._exit(1)", "raise KeyboardInterrupt()"):
            self.assertIn(verdict(f"    def test_x(self):\n        {body}\n"), (c.CRASHED, c.INCOMPLETE), body)

    def test_skip(self):
        self.assertEqual(verdict("    def test_x(self):\n        self.skipTest('no')\n"), c.SKIPPED)

    def test_skipped_subtest_beside_a_failed_one(self):
        body = ("    def test_x(self):\n        with self.subTest('a'):\n            self.skipTest('no')\n"
                "        with self.subTest('b'):\n            self.fail()\n")
        self.assertEqual(verdict(body), c.SKIPPED)

    def test_expected_failure_is_not_a_pass(self):
        body = "    @unittest.expectedFailure\n    def test_x(self):\n        self.fail()\n"
        self.assertEqual(verdict(body), c.SKIPPED)

    def test_unexpected_success_is_not_detection(self):
        body = "    @unittest.expectedFailure\n    def test_x(self):\n        pass\n"
        self.assertEqual(verdict(body), c.CRASHED)

    def test_module_that_cannot_load(self):
        self.assertEqual(verdict("", module="import nothing_here\n"), c.BUILD_FAILED)
        self.assertEqual(verdict("", module="def (\n"), c.BUILD_FAILED)

    def test_absent_test(self):
        self.assertEqual(verdict("    def test_x(self):\n        pass\n", name="T.test_missing"), c.NOT_RUN)


if __name__ == "__main__":
    unittest.main()

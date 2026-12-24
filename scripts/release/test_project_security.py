"""A release is tested before it is published, and a flaw can be reported."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ProjectSecurity(unittest.TestCase):
    def test_release_runs_the_test_suite_before_publishing(self):
        flow = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("bash scripts/test.sh", flow)
        self.assertLess(flow.index("bash scripts/test.sh"), flow.index("gh release create"))

    def test_security_policy_names_a_private_channel(self):
        policy = (ROOT / "SECURITY.md").read_text()
        self.assertNotIn("no released", policy)
        self.assertNotIn("No channel exists", policy)
        self.assertIn("https://github.com/umairmd385/infraguard/security/advisories/new", policy)


if __name__ == "__main__":
    unittest.main()

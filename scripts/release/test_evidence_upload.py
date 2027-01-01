"""A qualification job that produced no evidence must not be releasable."""
import pathlib
import re
import unittest

WORKFLOW = pathlib.Path(__file__).resolve().parents[2] / ".github/workflows/qualify.yml"


class EvidenceUpload(unittest.TestCase):
    def test_missing_evidence_fails_the_step_the_release_requires(self):
        text = WORKFLOW.read_text()
        step = text.split("- name: Preserve qualification evidence", 1)[1].split("- name:", 1)[0]
        self.assertEqual(re.findall(r"if-no-files-found:\s*(\w+)", step), ["error"])


if __name__ == "__main__":
    unittest.main()

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("require-qualification.sh")
SHA = "a" * 40


@unittest.skipUnless(shutil.which("bash"), "bash required")
class QualificationGate(unittest.TestCase):
    def run_gate(self, answer="true", sha=SHA, repo="owner/repo", gh_exit=0):
        with tempfile.TemporaryDirectory() as tmp:
            gh = pathlib.Path(tmp) / "gh"
            gh.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGS_FILE"\nprintf "%s\\n" "$ANSWER"\nexit "$GH_EXIT"\n')
            gh.chmod(0o755)
            args_file = pathlib.Path(tmp) / "args"
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"],
                   "GITHUB_REPOSITORY": repo, "ARGS_FILE": str(args_file),
                   "ANSWER": answer, "GH_EXIT": str(gh_exit)}
            result = subprocess.run(["bash", str(SCRIPT), sha], env=env, capture_output=True, text=True)
            return result, args_file.read_text() if args_file.exists() else ""

    def test_exact_commit_and_manual_workflow_are_required(self):
        result, args = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("head_sha=" + SHA, args)
        self.assertIn('workflow_dispatch', args)
        self.assertIn('conclusion == "success"', args)

    def test_missing_qualification_and_api_errors_fail_closed(self):
        for options in ({"answer": "false"}, {"gh_exit": 1}, {"sha": "abc"}, {"repo": "bad;repo"}):
            with self.subTest(options=options):
                result, _ = self.run_gate(**options)
                self.assertNotEqual(result.returncode, 0)

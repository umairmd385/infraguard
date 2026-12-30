import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("require-qualification.sh")
WORKFLOW = SCRIPT.parents[2] / ".github" / "workflows" / "qualify.yml"
SHA = "a" * 40
ARCHITECTURES = ("qualify (ubuntu-24.04)", "qualify (ubuntu-24.04-arm)")


def required_steps():
    block = re.search(r"^steps='\[(.*?)\]'$", SCRIPT.read_text(), re.M | re.S).group(1)
    return re.findall(r'"([^"]+)"', block)


def job(name, **changes):
    steps = [{"name": step, "conclusion": "success"} for step in required_steps()]
    return {"name": name, "conclusion": "success", "head_sha": SHA, "steps": steps, **changes}


def run(**changes):
    return {"id": 7, "conclusion": "success", "event": "workflow_dispatch", "head_sha": SHA, **changes}


@unittest.skipUnless(shutil.which("bash") and shutil.which("jq"), "bash and jq required")
class QualificationGate(unittest.TestCase):
    def gate(self, runs=None, jobs=None, sha=SHA, repo="owner/repo", gh_exit=0):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            (tmp / "runs").write_text(json.dumps({"workflow_runs": [run()] if runs is None else runs}))
            (tmp / "jobs").write_text(json.dumps({"jobs": [job(n) for n in ARCHITECTURES] if jobs is None else jobs}))
            gh = tmp / "gh"
            gh.write_text('#!/bin/sh\necho "$2" >>"$D/args"\ncase "$2" in */jobs*) cat "$D/jobs" ;; *) cat "$D/runs" ;; esac\nexit "$GH_EXIT"\n')
            gh.chmod(0o755)
            env = {**os.environ, "PATH": str(tmp) + os.pathsep + os.environ["PATH"],
                   "GITHUB_REPOSITORY": repo, "D": str(tmp), "GH_EXIT": str(gh_exit)}
            result = subprocess.run(["bash", str(SCRIPT), sha], env=env, capture_output=True, text=True)
            args = tmp / "args"
            return result, args.read_text() if args.exists() else ""

    def refused(self, **options):
        result, _ = self.gate(**options)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_complete_qualification_of_the_exact_commit_passes(self):
        result, args = self.gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("head_sha=" + SHA, args)
        self.assertIn("runs/7/jobs", args)

    def test_runs_that_do_not_count(self):
        for name, changes in {"other commit": {"head_sha": "b" * 40}, "failed": {"conclusion": "failure"},
                              "unfinished": {"conclusion": None}, "not dispatched": {"event": "push"}}.items():
            with self.subTest(name):
                self.refused(runs=[run(**changes)])
        self.refused(runs=[])

    def test_each_architecture_job_is_required(self):
        first, second = ARCHITECTURES
        for name, jobs in {
            "no arm64": [job(first)],
            "no amd64": [job(second)],
            "failed": [job(first), job(second, conclusion="failure")],
            "skipped": [job(first), job(second, conclusion="skipped")],
            "other commit": [job(first), job(second, head_sha="b" * 40)],
        }.items():
            with self.subTest(name):
                self.refused(jobs=jobs)

    def test_each_mandatory_step_is_required(self):
        first, second = ARCHITECTURES
        for step in required_steps():
            for conclusion in ("skipped", "failure", None):
                with self.subTest(step=step, conclusion=conclusion):
                    broken = job(second)
                    for done in broken["steps"]:
                        if done["name"] == step:
                            done["conclusion"] = conclusion
                    self.refused(jobs=[job(first), broken])

    def test_the_gate_names_what_the_workflow_runs(self):
        workflow = WORKFLOW.read_text()
        for step in required_steps():
            self.assertIn("- name: " + step + "\n", workflow)
        self.assertIn("runner: [ubuntu-24.04, ubuntu-24.04-arm]", workflow)

    def test_api_errors_and_bad_arguments_fail_closed(self):
        for options in ({"gh_exit": 1}, {"sha": "abc"}, {"repo": "bad;repo"}):
            with self.subTest(options=options):
                self.refused(**options)

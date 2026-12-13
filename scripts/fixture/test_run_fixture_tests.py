"""Regression tests for run-fixture-tests.sh stderr/crash classification (M6).
Run: python3 -I -m unittest discover -s scripts/fixture -p 'test_*.py'"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RUN_FIXTURE_SH = os.path.join(REPO_ROOT, "scripts", "fixture", "run-fixture-tests.sh")
CLASSIFY_PY = os.path.join(REPO_ROOT, "scripts", "qualification", "classify_gotest.py")


def _write_executable(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _setup_mock_env(root):
    """Create a disposable repo copy and stand-in namespace/mount tools on PATH
    so run-fixture-tests.sh executes a real compiled Go test binary without
    requiring host unprivileged user-namespace or mount privileges."""
    repo = os.path.join(root, "repo")
    os.makedirs(os.path.join(repo, "scripts", "fixture"), exist_ok=True)
    os.makedirs(os.path.join(repo, "scripts", "qualification"), exist_ok=True)
    os.makedirs(os.path.join(repo, "pkg"), exist_ok=True)

    shutil.copy2(RUN_FIXTURE_SH, os.path.join(repo, "scripts", "fixture", "run-fixture-tests.sh"))
    shutil.copy2(CLASSIFY_PY, os.path.join(repo, "scripts", "qualification", "classify_gotest.py"))
    _write_executable(os.path.join(repo, "scripts", "fixture", "verify_no_egress.py"), "import sys; sys.exit(0)\n")

    with open(os.path.join(repo, "go.mod"), "w", encoding="utf-8") as f:
        f.write("module example.invalid/fxtest\n\ngo 1.21\n")

    bindir = os.path.join(root, "bin")
    os.makedirs(bindir, exist_ok=True)

    # Stand-in unshare: succeeds on `true`, executes `bash -c ...` directly, and
    # translates `--root=ROOT --wd=WD CMD...` by mapping /repo and /verify into ROOT.
    _write_executable(
        os.path.join(bindir, "unshare"),
        """#!/usr/bin/env python3
import os, sys

args = sys.argv[1:]
root_dir = None
wd = None
i = 0
while i < len(args):
    a = args[i]
    if a == "--":
        i += 1
        break
    if a.startswith("--root="):
        root_dir = a.split("=", 1)[1]
    elif a.startswith("--wd="):
        wd = a.split("=", 1)[1]
    elif a.startswith("-"):
        pass
    else:
        break
    i += 1

cmd = args[i:]
if not cmd or cmd[0] == "true":
    sys.exit(0)

if root_dir is not None:
    def map_path(p):
        if p == "/usr/bin/python3":
            return sys.executable
        if p == "/usr/bin/env":
            return "/usr/bin/env"
        if p.startswith("/repo/") or p == "/repo" or p.startswith("/verify/") or p == "/verify":
            return os.path.join(root_dir, p.lstrip("/"))
        return p

    cmd = [map_path(c) for c in cmd]
    if wd:
        target_wd = os.path.join(root_dir, wd.lstrip("/")) if wd != "/" else root_dir
        os.chdir(target_wd)

os.execvp(cmd[0], cmd)
""",
    )

    _write_executable(os.path.join(bindir, "findmnt"), "#!/bin/sh\necho ext4\n")
    _write_executable(os.path.join(bindir, "mount"), "#!/bin/sh\nexit 0\n")
    _write_executable(os.path.join(bindir, "ip"), "#!/bin/sh\nexit 0\n")

    return repo, bindir


class RunFixtureTestsStderr(unittest.TestCase):
    def _run_pkg(self, go_test_src):
        with tempfile.TemporaryDirectory() as tmp:
            repo, bindir = _setup_mock_env(tmp)
            with open(os.path.join(repo, "pkg", "fx_test.go"), "w", encoding="utf-8") as f:
                f.write(go_test_src)
            evdir = os.path.join(tmp, "evidence")
            env = os.environ.copy()
            env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
            env["FIXTURE_EVIDENCE_DIR"] = evdir
            env["TMPDIR"] = tmp
            proc = subprocess.run(
                ["bash", os.path.join(repo, "scripts", "fixture", "run-fixture-tests.sh"), "./pkg"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            raw_path = os.path.join(evdir, "__pkg.raw")
            json_path = os.path.join(evdir, "__pkg.json")
            raw_text = ""
            if os.path.exists(raw_path):
                with open(raw_path, encoding="utf-8", errors="replace") as f:
                    raw_text = f.read()
            json_text = ""
            if os.path.exists(json_path):
                with open(json_path, encoding="utf-8", errors="replace") as f:
                    json_text = f.read()
            return proc, raw_text, json_text

    def test_panic_on_stderr_is_classified_as_crashed_exit_1(self):
        src = """package pkg
import "testing"
func TestPanicInGoroutine(t *testing.T) {
    go func() { panic("goroutine boom") }()
    select {}
}
"""
        proc, raw_text, json_text = self._run_pkg(src)
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
        self.assertIn("CRASHED:", proc.stdout)
        self.assertIn("panic: goroutine boom", raw_text)
        self.assertIn("panic: goroutine boom", json_text)
        self.assertIn("panic: goroutine boom", proc.stderr)

    def test_fatal_error_on_stderr_is_classified_as_crashed_exit_1(self):
        src = """package pkg
import (
    "os"
    "testing"
)
func TestFatalStderr(t *testing.T) {
    _, _ = os.Stderr.WriteString("fatal error: simulated runtime fatal\\n")
    os.Exit(2)
}
"""
        proc, raw_text, json_text = self._run_pkg(src)
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
        self.assertIn("CRASHED:", proc.stdout)
        self.assertIn("fatal error: simulated runtime fatal", raw_text)
        self.assertIn("fatal error: simulated runtime fatal", json_text)
        self.assertIn("fatal error: simulated runtime fatal", proc.stderr)

    def test_passing_test_exits_0(self):
        src = """package pkg
import "testing"
func TestOk(t *testing.T) {}
"""
        proc, _, _ = self._run_pkg(src)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
        self.assertIn("FIXTURE TESTS PASSED", proc.stdout)


if __name__ == "__main__":
    unittest.main()

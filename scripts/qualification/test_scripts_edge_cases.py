"""Regression tests for scripts/test.sh, run-mutations.sh, packet-capture.sh,
and inspect-binary.sh edge cases (M6, L16).
Run: python3 -I -m unittest discover -s scripts/qualification -p 'test_*.py'"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TEST_SH = os.path.join(REPO_ROOT, "scripts", "test.sh")
RUN_MUTATIONS_SH = os.path.join(REPO_ROOT, "scripts", "qualification", "run-mutations.sh")
CLASSIFY_PY = os.path.join(REPO_ROOT, "scripts", "qualification", "classify_gotest.py")
PYUNIT_JSON_PY = os.path.join(REPO_ROOT, "scripts", "qualification", "pyunit_json.py")
PACKET_CAPTURE_SH = os.path.join(REPO_ROOT, "scripts", "qualification", "packet-capture.sh")
INSPECT_BINARY_SH = os.path.join(REPO_ROOT, "scripts", "release", "inspect-binary.sh")


def _write_executable(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _extract_test_sh_python():
    with open(TEST_SH, encoding="utf-8") as f:
        src = f.read()
    m = re.search(r"<<'PY'[^\n]*\n(.*?)\nPY\n", src, re.DOTALL)
    if not m:
        raise AssertionError("could not locate inline python block in scripts/test.sh")
    return m.group(1)


class TestShJsonParser(unittest.TestCase):
    def _run_parser(self, log_content, allowed=""):
        code = _extract_test_sh_python()
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write(log_content)
            log_path = tf.name
        try:
            return subprocess.run(
                [sys.executable, "-I", "-", log_path, allowed],
                input=code,
                capture_output=True,
                text=True,
            )
        finally:
            os.unlink(log_path)

    def test_valid_events_pass(self):
        events = "\n".join([
            json.dumps({"Action": "run", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p"}),
        ]) + "\n"
        proc = self._run_parser(events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("1 passed, 0 failed, 0 skipped", proc.stdout)

    def test_unexpected_skip_returns_5(self):
        events = "\n".join([
            json.dumps({"Action": "run", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "skip", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p"}),
        ]) + "\n"
        proc = self._run_parser(events)
        self.assertEqual(proc.returncode, 5, proc.stderr)
        self.assertIn("UNEXPECTED SKIP: TestA", proc.stdout)

    def test_malformed_brace_line_handled_without_traceback(self):
        events = "\n".join([
            json.dumps({"Action": "run", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p", "Test": "TestA"}),
            "{not valid json",
            '{"Action":"output","Output":"truncated',
        ]) + "\n"
        proc = self._run_parser(events)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.returncode, 5, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")

    def test_dict_without_action_or_output_no_traceback(self):
        events = "\n".join([
            json.dumps({"foo": "bar"}),
            json.dumps({"Action": "output", "Package": "example.invalid/p"}),
            json.dumps({"Action": "run", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p", "Test": "TestA"}),
            json.dumps({"Action": "pass", "Package": "example.invalid/p"}),
        ]) + "\n"
        proc = self._run_parser(events)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
        self.assertNotIn("Traceback", proc.stderr)


class RunMutationsEdgeCases(unittest.TestCase):
    def _create_toy_repo(self, parent, classify_wrapper=None):
        repo = os.path.join(parent, "toy")
        os.makedirs(os.path.join(repo, "scripts", "qualification", "mutations"), exist_ok=True)
        os.makedirs(os.path.join(repo, "calc"), exist_ok=True)

        shutil.copy2(RUN_MUTATIONS_SH, os.path.join(repo, "scripts", "qualification", "run-mutations.sh"))
        shutil.copy2(PYUNIT_JSON_PY, os.path.join(repo, "scripts", "qualification", "pyunit_json.py"))
        if classify_wrapper is None:
            shutil.copy2(CLASSIFY_PY, os.path.join(repo, "scripts", "qualification", "classify_gotest.py"))
        else:
            shutil.copy2(CLASSIFY_PY, os.path.join(repo, "scripts", "qualification", "real_classify_gotest.py"))
            _write_executable(
                os.path.join(repo, "scripts", "qualification", "classify_gotest.py"),
                classify_wrapper,
            )

        with open(os.path.join(repo, "go.mod"), "w", encoding="utf-8") as f:
            f.write("module example.invalid/toy\n\ngo 1.21\n")
        with open(os.path.join(repo, "calc", "calc.go"), "w", encoding="utf-8") as f:
            f.write("package calc\n\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n")
        with open(os.path.join(repo, "calc", "calc_test.go"), "w", encoding="utf-8") as f:
            f.write(
                "package calc\n\nimport \"testing\"\n\n"
                "func TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal() } }\n"
                "func TestSub(t *testing.T) { if Sub(5, 2) != 3 { t.Fatal() } }\n"
            )
        manifest = {
            "schema": 1,
            "candidate_description": "toy",
            "mutations": [
                {
                    "id": "M-ONE",
                    "milestone": "A",
                    "invariant": "x",
                    "file": "calc/calc.go",
                    "original": "return a + b",
                    "mutated": "return a - b",
                    "detecting_test": "TestAdd",
                    "detecting_package": "./calc/...",
                    "expected_failure_mode": "x",
                },
                {
                    "id": "M-TWO",
                    "milestone": "A",
                    "invariant": "x",
                    "file": "calc/calc.go",
                    "original": "return a - b",
                    "mutated": "return a + b",
                    "detecting_test": "TestSub",
                    "detecting_package": "./calc/...",
                    "expected_failure_mode": "x",
                },
            ],
        }
        with open(os.path.join(repo, "scripts", "qualification", "mutations", "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f)

        subprocess.run(["git", "init", "-q", "."], cwd=repo, check=True)
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "toy"],
            cwd=repo,
            check=True,
        )
        return repo

    def test_classifier_failure_records_infra_error_and_continues(self):
        # Fail classify_gotest.py on M-ONE (TestAdd) and delegate on M-TWO (TestSub).
        wrapper = """#!/usr/bin/env python3
import os, sys
if len(sys.argv) >= 3 and sys.argv[2] == "TestAdd":
    print("simulated classifier crash", file=sys.stderr)
    sys.exit(1)
here = os.path.dirname(os.path.abspath(__file__))
os.execv(sys.executable, [sys.executable, "-I", os.path.join(here, "real_classify_gotest.py")] + sys.argv[1:])
"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_toy_repo(tmp, classify_wrapper=wrapper)
            env = os.environ.copy()
            env["TMPDIR"] = tmp
            env["INFRAGUARD_MUTATION_BUILD_TIMEOUT"] = "60"
            env["INFRAGUARD_MUTATION_TEST_TIMEOUT"] = "30"
            proc = subprocess.run(
                ["bash", "scripts/qualification/run-mutations.sh"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
            mut_ev_root = os.path.join(repo, "evidence", "qualification", "mutations")
            runs = sorted(os.listdir(mut_ev_root))
            self.assertEqual(len(runs), 1)
            with open(os.path.join(mut_ev_root, runs[0], "results.json"), encoding="utf-8") as f:
                results = {r["id"]: r["status"] for r in json.load(f)}
            self.assertEqual(results.get("M-ONE"), "INFRA_ERROR", proc.stdout)
            self.assertEqual(results.get("M-TWO"), "CAUGHT", proc.stdout)

    def test_workdir_with_space_and_single_quote(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._create_toy_repo(tmp)
            quoted_tmp = os.path.join(tmp, "mut dir'quote")
            os.makedirs(quoted_tmp, exist_ok=True)
            env = os.environ.copy()
            env["TMPDIR"] = quoted_tmp
            env["INFRAGUARD_MUTATION_BUILD_TIMEOUT"] = "60"
            env["INFRAGUARD_MUTATION_TEST_TIMEOUT"] = "30"
            proc = subprocess.run(
                ["bash", "scripts/qualification/run-mutations.sh", "--id", "M-ONE"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
            self.assertIn("QUALIFICATION PASSED", proc.stdout)


class InspectBinaryTests(unittest.TestCase):
    def test_detects_fixture_and_test_check_switches(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as f:
                f.write("module example.invalid/bincheck\n\ngo 1.21\n")

            cases = [
                ("clean", "package main\nfunc main() {}\n", 0, None),
                ("fixture_net", 'package main\nvar s = "INFRAGUARD_FIXTURE_NETWORK"\nfunc main() { println(s) }\n', 1, "INFRAGUARD_FIXTURE"),
                ("fixture_other", 'package main\nvar s = "INFRAGUARD_FIXTURE_CUSTOM"\nfunc main() { println(s) }\n', 1, "INFRAGUARD_FIXTURE"),
                ("test_check", 'package main\nvar s = "INFRAGUARD_TEST_CHECK"\nfunc main() { println(s) }\n', 1, "INFRAGUARD_TEST_CHECK"),
            ]
            for name, src, want_rc, want_msg in cases:
                with self.subTest(name=name):
                    src_dir = os.path.join(tmp, name)
                    os.makedirs(src_dir, exist_ok=True)
                    with open(os.path.join(src_dir, "main.go"), "w", encoding="utf-8") as f:
                        f.write(src)
                    bin_path = os.path.join(tmp, f"bin_{name}")
                    subprocess.run(["go", "build", "-o", bin_path, f"./{name}"], cwd=tmp, check=True)
                    proc = subprocess.run(
                        ["bash", INSPECT_BINARY_SH, bin_path],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, want_rc, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
                    if want_msg:
                        self.assertIn("LEAK:", proc.stdout)
                        self.assertIn(want_msg, proc.stdout)


class PacketCaptureIsolationTests(unittest.TestCase):
    def test_packet_capture_clears_caller_env_for_netguard_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo, "scripts", "qualification"), exist_ok=True)
            os.makedirs(os.path.join(repo, "scripts", "fixture"), exist_ok=True)
            shutil.copy2(PACKET_CAPTURE_SH, os.path.join(repo, "scripts", "qualification", "packet-capture.sh"))
            _write_executable(os.path.join(repo, "scripts", "fixture", "verify_no_egress.py"), "import sys; sys.exit(0)\n")

            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            env_dump = os.path.join(tmp, "captured.env")

            # Fake go builds a script at -o <path> that dumps its environment.
            _write_executable(
                os.path.join(bindir, "go"),
                """#!/usr/bin/env python3
import os, sys
if len(sys.argv) >= 5 and sys.argv[1] == "test" and "-o" in sys.argv:
    out = sys.argv[sys.argv.index("-o") + 1]
    with open(out, "w") as f:
        f.write("#!/bin/sh\\n/usr/bin/env > " + repr(""" + repr(env_dump) + """) + "\\n")
    os.chmod(out, 0o755)
""",
            )
            _write_executable(os.path.join(bindir, "findmnt"), "#!/bin/sh\necho ext4\n")
            _write_executable(os.path.join(bindir, "mount"), "#!/bin/sh\nexit 0\n")
            _write_executable(os.path.join(bindir, "ip"), "#!/bin/sh\nexit 0\n")
            # This fixture checks environment isolation, so provide a synthetic
            # certificate even on hosts without Ubuntu's system bundle path.
            _write_executable(os.path.join(bindir, "install"), """#!/usr/bin/env python3
import os, sys
assert sys.argv[1:4] == ["-m", "644", "/etc/ssl/certs/ca-certificates.crt"]
path = os.path.join(sys.argv[4], "ca-certificates.crt")
with open(path, "w") as f:
    f.write("synthetic certificate fixture\\n")
os.chmod(path, 0o644)
""")
            _write_executable(
                os.path.join(bindir, "unshare"),
                """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
root_dir = None
i = 0
while i < len(args):
    a = args[i]
    if a == "--":
        i += 1
        break
    if a.startswith("--root="):
        root_dir = a.split("=", 1)[1]
    elif a.startswith("-"):
        pass
    else:
        break
    i += 1
cmd = args[i:]
if not cmd or cmd[0] == "true":
    sys.exit(0)
if root_dir is not None:
    cmd = [sys.executable if p == "/usr/bin/python3" else (os.path.join(root_dir, p.lstrip("/")) if p.startswith("/verify/") else p) for p in cmd]
os.execvp(cmd[0], cmd)
""",
            )
            _write_executable(
                os.path.join(bindir, "chroot"),
                """#!/usr/bin/env python3
import os, sys
root_dir = sys.argv[1]
cmd = sys.argv[2:]
mapped = []
for p in cmd:
    if p == "/netguard.test":
        mapped.append(os.path.join(root_dir, "netguard.test"))
    elif p == "/usr/bin/env":
        mapped.append("/usr/bin/env")
    else:
        mapped.append(p)
os.execvp(mapped[0], mapped)
""",
            )
            env = os.environ.copy()
            env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
            env["HOME"] = tmp
            env["SSL_CERT_FILE"] = "/attacker/evil.pem"
            env["GODEBUG"] = "http2debug=2"
            proc = subprocess.run(
                ["bash", os.path.join(repo, "scripts", "qualification", "packet-capture.sh")],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
            with open(env_dump, encoding="utf-8") as f:
                got_env = dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line)
            self.assertNotIn("SSL_CERT_FILE", got_env)
            self.assertNotIn("GODEBUG", got_env)
            self.assertEqual(got_env.get("PATH"), "/")
            self.assertEqual(got_env.get("TMPDIR"), "/tmp")
            self.assertEqual(got_env.get("HOME"), "/tmp")
            self.assertEqual(got_env.get("INFRAGUARD_PACKET"), "1")


if __name__ == "__main__":
    unittest.main()

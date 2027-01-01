"""preflight.sh against stand-in hosts: every command it probes with is a stub."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "preflight.sh"
ROOT = SCRIPT.parents[2]
REAL = ["bash", "sed", "tail", "tr", "dirname", "python3", "awk", "cat"]
GO_VERSION = next(line.split()[1] for line in (ROOT / "go.mod").read_text().splitlines()
                  if line.startswith("go "))

GOOD = {
    "uname": 'case "$1" in -s) echo Linux;; -m) echo x86_64;; -r) echo 7.0.0;; esac',
    "id": "echo 1000",
    "findmnt": "echo ext4",
    "unshare": "exit 0",
    "go": f'case "$*" in "env GOVERSION") echo go{GO_VERSION};; "env GOARCH"|"env GOHOSTARCH") echo amd64;; '
          '"env GOCACHE"|"env GOMODCACHE") echo "$HOME";; "mod verify") exit 0;; *) exit 1;; esac',
    "nproc": "echo 8",
    "getconf": 'case "$1" in PAGE_SIZE) echo 4096;; _PHYS_PAGES) echo 4194304;; esac',
    "df": "printf 'Avail\\n40G\\n'",
    "sudo": "exit 1",
    "systemd-detect-virt": "echo none; exit 1",
    "git": "exit 0", "tcpdump": "exit 0", "jq": "exit 0", "ip": "exit 0",
}


class Preflight(unittest.TestCase):
    def run_host(self, args=("--json",), drop=(), **stubs):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = pathlib.Path(tmp, "bin")
            bin_dir.mkdir()
            for name in REAL:
                os.symlink(shutil.which(name), bin_dir / name)
            for name, body in {**GOOD, **stubs}.items():
                if name in drop:
                    continue
                path = bin_dir / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o755)
            env = {"PATH": str(bin_dir), "HOME": tmp, "TMPDIR": tmp}
            return subprocess.run([str(bin_dir / "bash"), str(SCRIPT), *args], env=env,
                                  capture_output=True, text=True, timeout=60)

    def failed(self, **kwargs):
        done = self.run_host(**kwargs)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        report = json.loads(done.stdout)
        self.assertFalse(report["ready"])
        bad = [r for r in report["results"] if r["status"] == "FAIL"]
        for r in bad:
            self.assertTrue(r["fix"], r)
        return {r["name"] for r in bad}

    def test_a_suitable_host_is_ready_but_not_qualified(self):
        done = self.run_host()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        report = json.loads(done.stdout)
        self.assertTrue(report["ready"])
        self.assertIn("not a qualification result", report["note"])
        text = self.run_host(args=())
        self.assertEqual(text.returncode, 0)
        self.assertIn("not a qualification result", text.stdout)

    def test_arm64_is_supported(self):
        done = self.run_host(
            uname='case "$1" in -s) echo Linux;; -m) echo aarch64;; -r) echo 7.0.0;; esac',
            go=GOOD["go"].replace("echo amd64", "echo arm64"))
        self.assertEqual(done.returncode, 0, done.stdout)

    def test_unsupported_hosts_are_refused(self):
        cases = {
            "platform": {"uname": 'case "$1" in -s) echo Darwin;; -m) echo arm64;; -r) echo 25;; esac'},
            "emulation": {"systemd-detect-virt": "echo qemu"},
            "cross-compile": {"go": GOOD["go"].replace('"env GOARCH"|"env GOHOSTARCH") echo amd64',
                                                       '"env GOARCH") echo arm64;; "env GOHOSTARCH") echo amd64')},
            "unprivileged-user": {"id": "echo 0"},
            "ext4": {"findmnt": "echo tmpfs"},
            "user-namespaces": {"unshare": 'case "$*" in *--pid*) exit 1;; esac'},
            "packet-capture": {"unshare": 'case "$*" in *-c*) exit 1;; esac'},
            "go": {"go": GOOD["go"].replace(f"echo go{GO_VERSION}", "echo go1.20")},
            "modules": {"go": GOOD["go"].replace('"mod verify") exit 0', '"mod verify") exit 1')},
            "cache:GOCACHE": {"go": GOOD["go"].replace('"env GOCACHE"|"env GOMODCACHE") echo "$HOME"',
                                                       '"env GOCACHE") echo /proc/1;; "env GOMODCACHE") echo "$HOME"')},
            "cpu": {"nproc": "echo 2"},
            "memory": {"getconf": 'case "$1" in PAGE_SIZE) echo 4096;; _PHYS_PAGES) echo 524288;; esac'},
            "disk": {"df": "printf 'Avail\\n3G\\n'"},
        }
        for name, stubs in cases.items():
            with self.subTest(name):
                self.assertEqual(self.failed(**stubs), {name})

    def test_a_missing_tool_is_named(self):
        self.assertEqual(self.failed(drop=("tcpdump",)), {"tool:tcpdump"})

    def test_unknown_option_is_a_usage_error(self):
        self.assertEqual(self.run_host(args=("--force",)).returncode, 2)


if __name__ == "__main__":
    unittest.main()

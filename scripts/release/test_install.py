import hashlib
import os
import pathlib
import platform
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "install.sh"
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
ASSET = f"infraguard-linux-{ARCH}"
FAKE = b'#!/bin/sh\necho "fake infraguard $1"\n'


@unittest.skipUnless(ARCH and platform.system() == "Linux", "installer supports Linux amd64/arm64")
class InstallDownload(unittest.TestCase):
    """The script as `curl ... | bash` runs it: from stdin, outside any clone."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.bindir = self.root / "bin"
        (self.release / ASSET).write_bytes(FAKE)
        self.sums(hashlib.sha256(FAKE).hexdigest() + "  " + ASSET)

    def sums(self, *lines):
        (self.release / "SHA256SUMS").write_text("".join(l + "\n" for l in lines))

    def install(self):
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "BINDIR": str(self.bindir),
            "INFRAGUARD_DOWNLOAD_BASE": self.release.as_uri(),
        }
        return subprocess.run(["bash"], input=SCRIPT.read_bytes(), env=env, cwd=self.root,
                              capture_output=True, timeout=60)

    def test_installs_the_verified_binary(self):
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stderr)
        installed = self.bindir / "infraguard"
        self.assertEqual(installed.read_bytes(), FAKE)
        self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
        self.assertIn(b"fake infraguard doctor", got.stdout)

    def assert_refused_leaving_old_binary(self):
        self.bindir.mkdir()
        (self.bindir / "infraguard").write_bytes(b"old")
        got = self.install()
        self.assertNotEqual(got.returncode, 0, got.stdout)
        self.assertEqual((self.bindir / "infraguard").read_bytes(), b"old")
        self.assertEqual(os.listdir(self.bindir), ["infraguard"])

    def test_refuses_a_checksum_mismatch(self):
        self.sums("0" * 64 + "  " + ASSET)
        self.assert_refused_leaving_old_binary()

    def test_refuses_an_unlisted_binary(self):
        self.sums(hashlib.sha256(FAKE).hexdigest() + "  something-else")
        self.assert_refused_leaving_old_binary()

    def test_refuses_a_missing_binary(self):
        (self.release / ASSET).unlink()
        self.assert_refused_leaving_old_binary()


if __name__ == "__main__":
    unittest.main()

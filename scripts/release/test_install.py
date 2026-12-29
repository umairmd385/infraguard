import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "install.sh"
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
ASSET = f"infraguard-linux-{ARCH}"
FAKE = b'#!/bin/sh\necho "fake infraguard $1"\n'


class Install(unittest.TestCase):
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
        # No test may reach the real sudo.
        self.stubs = self.root / "stubs"
        self.stubs.mkdir()
        self.stub("sudo", 'echo "$*" >>"$HOME/sudo.calls"\nexit 1')
        self.path = os.environ["PATH"]
        self.env = {}

    def stub(self, name, body):
        (self.stubs / name).write_text("#!/bin/sh\n" + body + "\n")
        (self.stubs / name).chmod(0o755)

    def sums(self, *lines):
        (self.release / "SHA256SUMS").write_text("".join(l + "\n" for l in lines))

    def install(self, *args):
        env = {
            "PATH": f"{self.stubs}:{self.path}",
            "HOME": str(self.root),
            "BINDIR": str(self.bindir),
            "INFRAGUARD_DOWNLOAD_BASE": self.release.as_uri(),
            **self.env,
        }
        return subprocess.run([shutil.which("bash"), "-s", "--", *args], input=SCRIPT.read_bytes(),
                              env=env, cwd=self.root, capture_output=True, timeout=60)


@unittest.skipUnless(ARCH and platform.system() == "Linux", "installer supports Linux amd64/arm64")
class InstallDownload(Install):
    def test_installs_the_verified_binary(self):
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stderr)
        installed = self.bindir / "infraguard"
        self.assertEqual(installed.read_bytes(), FAKE)
        self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
        self.assertIn(b"fake infraguard doctor", got.stdout)
        self.assertNotIn(b"nuclei", got.stdout.lower() + got.stderr.lower())

    def completing_release(self):
        fake = b'#!/bin/sh\nif [ "$1" = completion ]; then echo "# $2 completion for infraguard"; else echo "fake infraguard $1"; fi\n'
        (self.release / ASSET).write_bytes(fake)
        self.sums(hashlib.sha256(fake).hexdigest() + "  " + ASSET)
        return self.root / ".local/share/bash-completion/completions/infraguard"

    def test_sets_up_completion_and_overwrites_only_its_own(self):
        bash = self.completing_release()
        fish = self.root / ".config/fish/completions/infraguard.fish"
        (self.root / ".config/fish").mkdir(parents=True)
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual(bash.read_text(), "# bash completion for infraguard\n")
        self.assertEqual(fish.read_text(), "# fish completion for infraguard\n")
        bash.write_text("mine\n")
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual(bash.read_text(), "mine\n")

    def test_a_release_without_completion_leaves_no_file(self):
        self.assertEqual(self.install().returncode, 0)
        self.assertFalse((self.root / ".local/share/bash-completion/completions/infraguard").exists())

    def test_refuses_an_unknown_option(self):
        got = self.install("--with-nucle")
        self.assertNotEqual(got.returncode, 0, got.stdout)
        self.assertFalse(self.bindir.exists())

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

    def test_independent_pin_does_not_trust_the_release_manifest(self):
        self.sums("0" * 64 + "  " + ASSET)
        self.env["INFRAGUARD_SHA256"] = hashlib.sha256(FAKE).hexdigest()
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual((self.bindir / "infraguard").read_bytes(), FAKE)

    def test_independent_pin_rejects_mismatch_and_invalid_format(self):
        for pin in ("0" * 64, "invalid"):
            with self.subTest(pin=pin):
                self.env["INFRAGUARD_SHA256"] = pin
                got = self.install()
                self.assertNotEqual(got.returncode, 0)
                self.assertFalse((self.bindir / "infraguard").exists())

    def test_refuses_an_unlisted_binary(self):
        self.sums(hashlib.sha256(FAKE).hexdigest() + "  something-else")
        self.assert_refused_leaving_old_binary()

    def test_refuses_a_missing_binary(self):
        (self.release / ASSET).unlink()
        self.assert_refused_leaving_old_binary()


NUCLEI = b'#!/bin/sh\necho "fake nuclei"\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(ARCH == "amd64" and platform.system() == "Linux", "Nuclei is installed on amd64 only")
class InstallNuclei(Install):
    def setUp(self):
        super().setUp()
        self.upstream = self.root / "upstream"
        self.upstream.mkdir()
        archive = self.upstream / "nuclei_3.11.1_linux_amd64.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("README.md", "x")
            z.writestr("nuclei", NUCLEI)
        self.dir = self.root / "usr-local-bin"
        self.dir.mkdir()
        self.nuclei = self.dir / "nuclei"
        self.env = {
            "INFRAGUARD_NUCLEI_DIR": str(self.dir),
            "INFRAGUARD_NUCLEI_BASE": self.upstream.as_uri(),
            "INFRAGUARD_NUCLEI_ZIP_SHA256": sha(archive.read_bytes()),
            "INFRAGUARD_NUCLEI_SHA256": sha(NUCLEI),
        }

    def assert_installed(self, got):
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(self.nuclei.read_bytes(), NUCLEI)
        self.assertEqual(self.nuclei.stat().st_mode & 0o777, 0o755)
        self.assertEqual(os.listdir(self.dir), ["nuclei"])
        self.assertEqual(os.listdir(self.bindir), ["infraguard"])
        self.assertIn(b"--scan-domain", got.stdout)
        self.assertFalse((self.root / "sudo.calls").exists())

    def assert_failed_keeping_infraguard(self, got):
        self.assertNotEqual(got.returncode, 0, got.stdout)
        self.assertEqual((self.bindir / "infraguard").read_bytes(), FAKE)
        self.assertEqual(os.listdir(self.bindir), ["infraguard"])
        return got.stderr.decode()

    def test_installs_the_pinned_release(self):
        self.assert_installed(self.install("--with-nuclei"))

    def test_without_the_flag_nuclei_is_left_alone(self):
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(os.listdir(self.dir), [])

    def test_unpacks_with_python_when_unzip_is_absent(self):
        tools = self.root / "tools"
        tools.mkdir()
        for name in ("awk", "bash", "chmod", "curl", "dirname", "grep", "id", "install", "mkdir", "mktemp",
                     "mv", "python3", "rm", "sed", "sha256sum", "uname"):
            (tools / name).symlink_to(shutil.which(name))
        self.path = str(tools)
        self.assert_installed(self.install("--with-nuclei"))

    def test_a_correct_binary_is_left_as_it_is(self):
        self.nuclei.write_bytes(NUCLEI)
        self.nuclei.chmod(0o755)
        before = self.nuclei.stat()
        shutil.rmtree(self.upstream)  # nothing is downloaded
        got = self.install("--with-nuclei")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(self.nuclei.stat().st_ino, before.st_ino)
        self.assertEqual(self.nuclei.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertIn(b"already installed", got.stdout)

    def test_never_overwrites_a_different_nuclei(self):
        self.nuclei.write_bytes(b"mine")
        err = self.assert_failed_keeping_infraguard(self.install("--with-nuclei"))
        self.assertEqual(self.nuclei.read_bytes(), b"mine")
        self.assertIn("will not overwrite", err)

    def test_never_replaces_a_symbolic_link(self):
        self.nuclei.symlink_to(self.root / "nowhere")
        err = self.assert_failed_keeping_infraguard(self.install("--with-nuclei"))
        self.assertTrue(self.nuclei.is_symlink())
        self.assertIn("will not overwrite", err)

    def test_refuses_a_wrong_archive(self):
        self.env["INFRAGUARD_NUCLEI_ZIP_SHA256"] = "0" * 64
        err = self.assert_failed_keeping_infraguard(self.install("--with-nuclei"))
        self.assertIn("checksum mismatch", err)
        self.assertEqual(os.listdir(self.dir), [])

    def test_refuses_a_wrong_binary_in_a_listed_archive(self):
        self.env["INFRAGUARD_NUCLEI_SHA256"] = "0" * 64
        err = self.assert_failed_keeping_infraguard(self.install("--with-nuclei"))
        self.assertIn("checksum mismatch", err)
        self.assertEqual(os.listdir(self.dir), [])

    @unittest.skipIf(os.geteuid() == 0, "root can write anywhere")
    def test_uses_sudo_for_a_directory_it_cannot_write(self):
        self.stub("sudo", 'echo "$*" >>"$HOME/sudo.calls"')
        self.dir.chmod(0o555)
        self.addCleanup(self.dir.chmod, 0o755)
        got = self.install("--with-nuclei")
        self.assertEqual(got.returncode, 0, got.stderr)
        call = (self.root / "sudo.calls").read_text()
        self.assertRegex(call, r"^install -o root -g root -m 0755 -- \S+/nuclei " + re.escape(str(self.nuclei)))

    @unittest.skipIf(os.geteuid() == 0, "root can write anywhere")
    def test_says_what_to_run_when_sudo_fails(self):
        self.dir.chmod(0o555)
        self.addCleanup(self.dir.chmod, 0o755)
        err = self.assert_failed_keeping_infraguard(self.install("--with-nuclei"))
        command = re.search(r"sudo install -o root -g root -m 0755 (\S+) " + re.escape(str(self.nuclei)), err)
        self.assertTrue(command, err)
        self.assertEqual(pathlib.Path(command.group(1)).read_bytes(), NUCLEI)

    def test_overrides_need_a_directory_of_their_own(self):
        # Otherwise an inherited variable could change what lands in /usr/local/bin.
        del self.env["INFRAGUARD_NUCLEI_DIR"]
        got = self.install("--with-nuclei")
        self.assertNotEqual(got.returncode, 0, got.stdout)
        self.assertIn(b"INFRAGUARD_NUCLEI_DIR", got.stderr)


@unittest.skipUnless(ARCH == "arm64" and platform.system() == "Linux", "the arm64 refusal")
class InstallNucleiOnArm64(Install):
    def test_refuses_that_part_only(self):
        self.env = {"INFRAGUARD_NUCLEI_DIR": str(self.root)}
        got = self.install("--with-nuclei")
        self.assertNotEqual(got.returncode, 0, got.stdout)
        self.assertEqual((self.bindir / "infraguard").read_bytes(), FAKE)
        self.assertIn(b"amd64 only", got.stderr)


class Pins(unittest.TestCase):
    def test_the_script_pins_the_binary_the_manifest_does(self):
        script = SCRIPT.read_text()
        manifest = json.loads((SCRIPT.parents[1] / "internal/sandbox/manifest.json").read_text())
        entry, = [e for e in manifest["entries"] if e["name"] == "nuclei"]
        self.assertIn(f'NUCLEI_SHA256="{entry["sha256"]}"', script)
        self.assertIn(f'NUCLEI_VERSION="{entry["version"]}"', script)
        self.assertRegex(script, r'NUCLEI_ZIP_SHA256="[0-9a-f]{64}"')



if __name__ == "__main__":
    unittest.main()

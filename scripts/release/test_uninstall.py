import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "uninstall.sh"


class Uninstall(unittest.TestCase):
    """The script as `curl ... | bash` runs it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = pathlib.Path(self.tmp.name)
        self.binary = self.put(".local/bin/infraguard")
        self.run_sh = self.put("infraguard-workspace/run.sh", '# Written by "infraguard init".\n')
        self.per_project = self.put("infraguard-workspaces/api-1a2b3c/run.sh", '# Written by "infraguard init".\n')
        self.mine = self.put("infraguard-workspaces/notes/todo")
        self.config = self.put(".config/infraguard/example.yaml")
        self.unrelated = self.put(".config/other/keep")

    def put(self, path, text="x"):
        p = self.home / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def uninstall(self, *args):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home),
               "INFRAGUARD_NUCLEI_DIR": str(self.home / "system-bin")}
        got = subprocess.run(["bash", "-s", "--", *args], input=SCRIPT.read_bytes(), env=env,
                             cwd=self.home, capture_output=True, timeout=60)
        return got.returncode, got.stdout.decode() + got.stderr.decode()

    def test_removes_the_binary_and_keeps_data(self):
        code, out = self.uninstall()
        self.assertEqual(code, 0, out)
        self.assertFalse(self.binary.exists())
        self.assertTrue(self.run_sh.exists())
        self.assertTrue(self.config.exists())
        self.assertIn("--purge", out)

    def test_purge_removes_workspace_and_config(self):
        code, out = self.uninstall("--purge")
        self.assertEqual(code, 0, out)
        self.assertTrue(self.mine.exists())
        for gone in (self.binary, self.run_sh, self.per_project, self.config):
            self.assertFalse(gone.exists(), gone)
        self.assertTrue(self.unrelated.exists())

    def test_purge_keeps_a_folder_init_did_not_write(self):
        self.run_sh.write_text("#!/bin/sh\necho mine\n")
        code, out = self.uninstall("--purge")
        self.assertEqual(code, 0, out)
        self.assertTrue(self.run_sh.exists())

    def test_removes_its_completion_files_only(self):
        ours = self.home / ".local/share/bash-completion/completions/infraguard"
        other = self.home / ".config/fish/completions/infraguard.fish"
        for path, text in ((ours, "# bash completion for infraguard\n"), (other, "mine\n")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.uninstall()
        self.assertFalse(ours.exists())
        self.assertTrue(other.exists())

    def test_removes_the_copy_in_gos_bin_directory(self):
        other = self.put("go/bin/infraguard")
        code, out = self.uninstall()
        self.assertEqual(code, 0, out)
        self.assertFalse(other.exists())

    def test_nothing_installed_is_not_an_error(self):
        self.binary.unlink()
        code, out = self.uninstall()
        self.assertEqual(code, 0, out)
        self.assertIn("not found", out)

    def test_mentions_nuclei_and_leaves_it(self):
        code, out = self.uninstall()
        self.assertNotIn("nuclei", out)
        nuclei = self.put("system-bin/nuclei")
        code, out = self.uninstall("--purge")
        self.assertEqual(code, 0, out)
        self.assertTrue(nuclei.exists())
        self.assertIn(f"kept {nuclei}", out)

    def test_unknown_option_removes_nothing(self):
        code, out = self.uninstall("--all")
        self.assertNotEqual(code, 0, out)
        self.assertTrue(self.binary.exists())


if __name__ == "__main__":
    unittest.main()

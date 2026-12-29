import hashlib
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock


def load_script(name):
    path = pathlib.Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReleaseMetadataTests(unittest.TestCase):
    def test_provenance_binds_checksum_manifest_and_refuses_overwrite(self):
        script = load_script("write-provenance.py")
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "SHA256SUMS").write_bytes(b"manifest\n")
            env = {"VERSION": "v1.2.3", "GITHUB_RUN_ID": "123", "GITHUB_REPOSITORY": "owner/repo"}
            with mock.patch.dict(os.environ, env), mock.patch.object(script.sys, "argv", ["script", directory]), \
                 mock.patch.object(script.subprocess, "check_output", side_effect=["abc123\n", "go version test\n"] * 2):
                script.main()
                record = json.loads((root / "build-provenance.json").read_text())
                self.assertEqual(record["checksums_sha256"], hashlib.sha256(b"manifest\n").hexdigest())
                self.assertEqual(record["commit"], "abc123")
                with self.assertRaises(FileExistsError):
                    script.main()

    def test_notes_require_exact_unique_version(self):
        script = load_script("release-notes.py")
        changelog = "# Changes\n## Unreleased\nNext\n## 1.2.3 - today\nFix\n## 1.2.2\nOld\n"
        self.assertEqual(script.release_notes(changelog, "v1.2.3"), "## 1.2.3 - today\nFix\n")
        for tag in ("v1.2.4", "../v1.2.3", "v1.2.3;echo"):
            with self.assertRaises(ValueError):
                script.release_notes(changelog, tag)
        with self.assertRaises(ValueError):
            script.release_notes(changelog + "## 1.2.3\nDuplicate\n", "v1.2.3")

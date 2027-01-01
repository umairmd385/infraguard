"""Offline tests for qualification evidence identity and integrity."""
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().with_name("evidence_manifest.py")
spec = importlib.util.spec_from_file_location("manifest", SCRIPT)
manifest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manifest)
SHA = "a" * 40


def make_evidence(root, arch="amd64"):
    root.mkdir(parents=True, exist_ok=True)
    for name in manifest.LOGS:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("synthetic test evidence\n")
    (root / "dependencies/infraguard.cdx.json").write_text(json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "fixture"}]}))
    (root / "STATUS.txt").write_text("PASS\n" + "".join(n + " PASS\n" for n in manifest.STATES))
    schedule = (manifest.ROOT / "scripts/qualification/fuzz.sh").read_text().split("<<'TARGETS'\n")[1].split("\nTARGETS")[0]
    (root / "fuzz.log").write_text("".join("FUZZ " + line + "\n" for line in schedule.splitlines()))
    mutations = manifest.load(manifest.ROOT / "scripts/qualification/mutations/manifest.json")["mutations"]
    d = root / "qualification/mutations/test"
    d.mkdir(parents=True)
    (d / "results.json").write_text(json.dumps([{"id": m["id"], "status": "CAUGHT"} for m in mutations]))
    (d / "environment.txt").write_text("candidate: " + SHA + "\n")
    subprocess.run(["python3", "-I", str(SCRIPT), "create", str(root), SHA, arch, "7", "1"], check=True)


class EvidenceManifest(unittest.TestCase):
    def test_identity_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "evidence"
            make_evidence(root)

            def verify(sha=SHA, arch="amd64", run="7", attempt="1"):
                return subprocess.run(["python3", "-I", str(SCRIPT), "verify", str(root),
                                       sha, arch, run, attempt], capture_output=True).returncode

            self.assertEqual(verify(), 0)
            for args in [("b" * 40,), (SHA, "arm64"), (SHA, "amd64", "8"), (SHA, "amd64", "7", "2")]:
                self.assertNotEqual(verify(*args), 0)
            (root / "race.log").write_text("changed")
            self.assertNotEqual(verify(), 0)

    def test_missing_empty_and_incomplete_evidence(self):
        for damage in ("missing", "empty", "status", "mutant", "fuzz", "symlink", "hidden", "extra"):
            with self.subTest(damage), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp) / "evidence"
                make_evidence(root)
                if damage == "missing":
                    (root / "race.log").unlink()
                elif damage == "empty":
                    (root / "race.log").write_text("")
                elif damage == "status":
                    (root / "STATUS.txt").write_text("INCOMPLETE\n")
                elif damage == "mutant":
                    (root / "qualification/mutations/test/results.json").write_text("[]")
                elif damage == "fuzz":
                    (root / "fuzz.log").write_text("")
                elif damage == "symlink":
                    (root / "link").symlink_to(root / "race.log")
                elif damage == "hidden":
                    (root / ".omitted").write_text("hidden")
                else:
                    (root / "unexpected").write_text("extra")
                result = subprocess.run(["python3", "-I", str(SCRIPT), "verify", str(root),
                                         SHA, "amd64", "7", "1"], capture_output=True)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

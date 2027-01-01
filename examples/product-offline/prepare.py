#!/usr/bin/env python3
"""Create synthetic local before/after inputs in a new directory. No network."""
import datetime
import hashlib
import json
import pathlib
import shutil
import sys


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: prepare.py NEW_DIRECTORY")
    dest = pathlib.Path(sys.argv[1])
    dest.mkdir(mode=0o700, parents=False, exist_ok=False)
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    fixtures = pathlib.Path(__file__).resolve().parent / "fixtures"
    for stage in ("before", "after"):
        folder = dest / stage
        folder.mkdir(mode=0o700)
        files = folder / "files"
        shutil.copytree(fixtures, files)
        shutil.move(str(files / "policy.json"), str(folder / "policy.json"))
        if stage == "before":
            # Deliberately nonfunctional synthetic value for the local detector.
            (files / "config.env").write_text("api_" + "key=" + "SyntheticDemoValue12345\n", encoding="utf-8")
        if stage == "after":
            edits = {
                "Dockerfile": [("USER root", "USER 10001")],
                "workload.yaml": [("privileged: true", "privileged: false"), ("runAsUser: 0", "runAsUser: 10001")],
                "main.tf": [("publicly_accessible = true", "publicly_accessible = false"), ("storage_encrypted   = false", "storage_encrypted   = true")],
                "compose.yaml": [("privileged: true", "privileged: false"), ('"8080:80"', '"127.0.0.1:8080:80"')],
                "bom.json": [("1.0.0", "1.1.0")],
            }
            for name, replacements in edits.items():
                path = files / name
                data = path.read_text(encoding="utf-8")
                for old, new in replacements:
                    data = data.replace(old, new)
                path.write_text(data, encoding="utf-8")
        unsafe = stage == "before"
        clouds = [
            ("aws-posture", "aws", "account", "rds-instance", {"public_access": unsafe, "storage_encrypted": not unsafe}),
            ("azure", "azure", "subscription", "storage-account", {"public_blob_access": unsafe, "secure_transport": True, "encryption_enabled": True}),
            ("gcp", "gcp", "project", "storage-bucket", {"public_access": unsafe, "uniform_access": True}),
        ]
        sources = [{"id": "files", "kind": "files", "path": "files"}]
        for kind, provider, target, resource, facts in clouds:
            name = provider + ".json"
            write(folder / name, {"version": 1, "provider": provider, "target": target, "exported_at": stamp,
                                  "resources": [{"id": "synthetic-" + resource, "type": resource, "facts": facts}]})
            sources.append({"id": provider, "kind": kind, "path": name, "target": target})
        write(folder / "advisories.json", {"version": "2", "generated_at": stamp, "source": "synthetic",
                                            "advisories": [{"ecosystem": "golang", "id": "TEST-123", "package": "example.org/demo",
                                                            "severity": "high", "fixed": "1.1.0"}]})
        pin = hashlib.sha256((folder / "advisories.json").read_bytes()).hexdigest()
        write(folder / "assessment.json", {"version": 1, "profile": "offline", "sources": sources,
                                            "advisories": "advisories.json", "advisories_sha256": pin, "policy": "policy.json"})
    print("Synthetic inputs created in", dest)


if __name__ == "__main__":
    main()

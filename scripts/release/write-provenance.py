"""Write build metadata for signing alongside a release's checksum manifest."""

import hashlib
import json
import os
import pathlib
import subprocess
import sys


def main():
    directory = pathlib.Path(sys.argv[1])
    checksums = (directory / "SHA256SUMS").read_bytes()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    go = subprocess.check_output(["go", "version"], text=True).strip()
    record = {
        "schema": "infraguard-build-1",
        "commit": commit,
        "version": os.environ["VERSION"],
        "go_version": go,
        "targets": ["linux/amd64", "linux/arm64"],
        "checksums_sha256": hashlib.sha256(checksums).hexdigest(),
        "workflow_run": os.environ["GITHUB_RUN_ID"],
        "repository": os.environ["GITHUB_REPOSITORY"],
    }
    with (directory / "build-provenance.json").open("x", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()

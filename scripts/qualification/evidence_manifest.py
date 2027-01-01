#!/usr/bin/env python3
"""Bind qualification evidence to a candidate and workflow attempt.

Digests detect corruption and mix-ups. GitHub's authenticated workflow and
artifact service remain the trust boundary for this manifest.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

STATES = (
    "environment", "ext4", "namespaces", "release", "gating", "race",
    "repeat-store", "collection", "pinned", "sarif", "repeat-netguard",
    "ledger", "store", "cancellation", "packet", "notraffic", "shutdown",
    "vulnerability", "dependencies", "mutations", "fuzz",
)
LOGS = (
    "STATUS.txt", "gating.log", "race.log", "repeat-store.log",
    "collection.log", "cluster-transport.log", "protect-cli.log", "pinned.log",
    "sarif.log", "repeat-netguard.log", "ledger.log", "store-opt-in.log",
    "cancellation.log", "packet-capture.log", "no-traffic.log",
    "release-boundary.log", "shutdown.log", "vulnerability.log",
    "dependencies.log", "dependencies/modules.txt", "dependencies/infraguard.cdx.json",
    "mutations.log", "fuzz.log",
)
MANIFEST = "qualification-manifest.json"
ROOT = pathlib.Path(__file__).resolve().parents[2]


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def files(root):
    found = {}
    for path in sorted(root.rglob("*")):
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            raise ValueError("hidden evidence would be omitted by the upload")
        if path.is_symlink():
            raise ValueError("symlink in evidence")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("nonregular evidence")
        name = path.relative_to(root).as_posix()
        if name == MANIFEST:
            continue
        if len(found) >= 10000:
            raise ValueError("too many evidence files")
        found[name] = {"size": path.stat().st_size, "sha256": digest(path)}
    return found


def check_payload(root, inventory, sha):
    for name in LOGS:
        if name not in inventory or inventory[name]["size"] == 0:
            raise ValueError("missing or empty evidence: " + name)
    bom = load(root / "dependencies/infraguard.cdx.json")
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5" or not bom.get("components"):
        raise ValueError("invalid candidate SBOM")
    status = (root / "STATUS.txt").read_text().splitlines()
    if not status or status[0] != "PASS":
        raise ValueError("qualification status is not PASS")
    rows = [line.split() for line in status[1:]]
    if any(len(row) != 2 or row[1] != "PASS" for row in rows):
        raise ValueError("invalid or incomplete status")
    if len(rows) != len(STATES) or {row[0] for row in rows} != set(STATES):
        raise ValueError("missing or duplicate mandatory status")
    results = list(root.glob("qualification/mutations/*/results.json"))
    if len(results) != 1:
        raise ValueError("expected exactly one mutation campaign")
    expected = {m["id"] for m in load(ROOT / "scripts/qualification/mutations/manifest.json")["mutations"]}
    rows = load(results[0])
    if not isinstance(rows, list) or len(rows) != len(expected) or \
            {r.get("id") for r in rows} != expected or any(r.get("status") != "CAUGHT" for r in rows):
        raise ValueError("incomplete mutation campaign")
    environment = (results[0].parent / "environment.txt").read_text().splitlines()
    if "candidate: " + sha not in environment:
        raise ValueError("mutation candidate mismatch")
    schedule = (ROOT / "scripts/qualification/fuzz.sh").read_text().split("<<'TARGETS'\n")[1].split("\nTARGETS")[0]
    fuzzlog = set((root / "fuzz.log").read_text().splitlines())
    for line in schedule.splitlines():
        if "FUZZ " + line not in fuzzlog:
            raise ValueError("missing fuzz target: " + line)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("create", "verify"))
    p.add_argument("root", type=pathlib.Path)
    p.add_argument("sha")
    p.add_argument("arch", choices=("amd64", "arm64"))
    p.add_argument("run")
    p.add_argument("attempt")
    a = p.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", a.sha) or not a.run.isdecimal() or not a.attempt.isdecimal():
        raise ValueError("invalid identity")
    identity = {"version": 1, "commit": a.sha, "architecture": a.arch,
                "run_id": a.run, "run_attempt": a.attempt}
    inventory = files(a.root)
    check_payload(a.root, inventory, a.sha)
    expected = {**identity, "files": inventory}
    path = a.root / MANIFEST
    if a.action == "create":
        with path.open("x") as f:
            json.dump(expected, f, sort_keys=True, indent=2)
            f.write("\n")
    elif not path.is_file() or path.is_symlink() or load(path) != expected:
        raise ValueError("manifest identity or file digest mismatch")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, IndexError, TypeError) as exc:
        print("qualification evidence rejected:", exc, file=sys.stderr)
        sys.exit(1)

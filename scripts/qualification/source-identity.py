#!/usr/bin/env python3
"""Hash tracked and unignored working-tree files, excluding the tracker itself."""
import hashlib
import os
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[2]
names = subprocess.check_output(
    ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
).split(b"\0")
excluded = b"docs/project/TRANSFORMATION-TRACKER.md"
digest = hashlib.sha256()
for name in sorted(set(names) - {b"", excluded}):
    path = root / os.fsdecode(name)
    if path.is_symlink():
        data = os.fsencode(os.readlink(path))
        kind = b"L"
    elif path.is_file():
        data = path.read_bytes()
        kind = b"F"
    else:
        raise SystemExit(f"missing or unsupported source entry {os.fsdecode(name)}")
    digest.update(kind)
    digest.update(len(name).to_bytes(8, "big"))
    digest.update(name)
    digest.update(len(data).to_bytes(8, "big"))
    digest.update(data)
print(digest.hexdigest())

#!/usr/bin/env python3
"""Validate rendered SARIF against the locally pinned OASIS schema without network access."""
import hashlib
import json
import pathlib
import sys

from jsonschema import Draft4Validator, FormatChecker
from referencing import Registry

SCHEMA = pathlib.Path(__file__).resolve().parents[2] / "internal/report/testdata/sarif-schema-2.1.0.json"
SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def check_refs(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "$ref" and not item.startswith("#"):
                raise ValueError(f"nonlocal schema reference {item}")
            check_refs(item)
    elif isinstance(value, list):
        for item in value:
            check_refs(item)


def main():
    raw = SCHEMA.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("pinned schema digest mismatch")
    schema = json.loads(raw)
    check_refs(schema)
    Draft4Validator.check_schema(schema)
    validator = Draft4Validator(schema, format_checker=FormatChecker(), registry=Registry())
    files = sorted(pathlib.Path(sys.argv[1]).glob("*.sarif"))
    if {p.stem for p in files} != {"empty", "results", "incomplete", "large", "offline"}:
        raise ValueError("missing or unexpected SARIF fixtures")
    for path in files:
        errors = sorted(validator.iter_errors(json.loads(path.read_bytes())), key=lambda e: str(e.absolute_path))
        if errors:
            for error in errors[:10]:
                print(f"{path.name} {list(error.absolute_path)}: {error.message}", file=sys.stderr)
            return 1
        print(f"PASS {path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

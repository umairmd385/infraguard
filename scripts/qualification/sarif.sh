#!/usr/bin/env bash
set -euo pipefail
python=${INFRAGUARD_SCHEMA_PYTHON:-python3}
dir="$(mktemp -d "${TMPDIR:-/tmp}/infraguard-sarif.XXXXXX")"
trap 'rm -rf "$dir"' EXIT
INFRAGUARD_SARIF_FIXTURES_DIR="$dir" go test -count=1 -v -run '^TestExportSARIFSchemaFixtures$' ./internal/report
INFRAGUARD_SARIF_FIXTURES_DIR="$dir" go test -count=1 -v -run '^TestExportOfflineSARIF$' ./internal/offline
"$python" -I -B scripts/qualification/validate-sarif.py "$dir"

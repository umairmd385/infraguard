#!/usr/bin/env bash
# Generate the dependency inventory and SBOM from the candidate's native binary.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
out="${1:-evidence/dependencies}"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf -- "${work:?}"' EXIT
go mod verify
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$work/infraguard" ./cmd/infraguard
go version -m "$work/infraguard" | awk '$1 == "mod" || $1 == "dep" { print $2, $3, $4 }' > "$out/modules.txt"
test -s "$out/modules.txt"
"$work/infraguard" sbom > "$out/infraguard.cdx.json"
python3 -I - "$out/infraguard.cdx.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    bom = json.load(f)
if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5" or not bom.get("components"):
    raise SystemExit("invalid or empty candidate SBOM")
print("Candidate CycloneDX SBOM validated")
PY

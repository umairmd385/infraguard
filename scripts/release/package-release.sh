#!/usr/bin/env bash
# Reproducible M10 release packaging helper: builds static release binaries,
# verifies release boundaries, emits CycloneDX 1.5 SBOM + SHA256SUMS.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$repo/dist}"
version="${VERSION:-dev}"
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9.+_-]*$ ]] || { echo "invalid release version" >&2; exit 1; }

mkdir -p "$out"
cd "$repo"

for target in linux/amd64 linux/arm64; do
  goos="${target%/*}"
  goarch="${target#*/}"
  bin="$out/infraguard-${goos}-${goarch}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -buildvcs=false -ldflags "-X github.com/umairmd385/infraguard/internal/cli.Version=$version" \
    -o "$bin" ./cmd/infraguard
  bash scripts/release/inspect-binary.sh "$bin"
done

go run -ldflags "-X github.com/umairmd385/infraguard/internal/cli.Version=$version" ./cmd/infraguard sbom > "$out/infraguard.cdx.json"
(
  cd "$out"
  sha256sum infraguard-* infraguard.cdx.json > SHA256SUMS
)
echo "Release artifacts written to $out"

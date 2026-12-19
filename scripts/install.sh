#!/usr/bin/env bash
# Simple installer for InfraGuard (Linux amd64/arm64; advises Docker/WSL2 on macOS/Windows).
set -euo pipefail

REPO_URL="github.com/umairmd385/infraguard/cmd/infraguard"
VERSION="${INFRAGUARD_VERSION:-latest}"
BINDIR="${BINDIR:-$HOME/.local/bin}"
CONFIG_DIR="${INFRAGUARD_CONFIG_DIR:-$HOME/.config/infraguard}"

os="$(uname -s)"
arch="$(uname -m)"
if [ "$os" != "Linux" ]; then
  echo "InfraGuard requires Linux 5.6+ (openat2/renameat2). Detected $os/$arch." >&2
  echo "On macOS or Windows, run InfraGuard in Docker/OrbStack or WSL2 Ubuntu:" >&2
  echo "  docker build -t infraguard . && docker run --rm infraguard doctor" >&2
  exit 1
fi
case "$arch" in
x86_64 | amd64 | aarch64 | arm64) ;;
*)
  echo "Unsupported architecture: $arch (supported: amd64, arm64)" >&2
  exit 1
  ;;
esac

if ! command -v go >/dev/null 2>&1; then
  echo "Go 1.27.5 is required to build from source (https://go.dev/dl/)." >&2
  echo "Or run with Docker: docker build -t infraguard ." >&2
  exit 1
fi

install -d -m 0755 "$BINDIR"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"

if [ -f "$repo_root/go.mod" ] && grep -q 'umairmd385/infraguard' "$repo_root/go.mod"; then
  (cd "$repo_root" && CGO_ENABLED=0 go build -trimpath -o "$BINDIR/infraguard" ./cmd/infraguard)
  if [ ! -f "$CONFIG_DIR/example.yaml" ]; then
    install -d -m 0700 "$CONFIG_DIR"
    install -m 0600 "$repo_root/configs/example.yaml" "$CONFIG_DIR/example.yaml"
  fi
else
  GOBIN="$BINDIR" CGO_ENABLED=0 go install -trimpath "${REPO_URL}@${VERSION}"
fi

chmod 0755 "$BINDIR/infraguard"
echo "Installed: $BINDIR/infraguard"
"$BINDIR/infraguard" doctor || true
echo
echo "Add $BINDIR to PATH if needed, then start with:"
echo "  infraguard validate --config \"$CONFIG_DIR/example.yaml\""

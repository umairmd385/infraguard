#!/usr/bin/env bash
# Simple installer for InfraGuard (Linux amd64/arm64; advises Docker/WSL2 on macOS/Windows).
set -euo pipefail

REPO_URL="github.com/umairmd385/infraguard/cmd/infraguard"
VERSION="${INFRAGUARD_VERSION:-latest}"
BINDIR="${BINDIR:-$HOME/.local/bin}"

# Default config dir under a trusted non-group-writable parent (ADR-0012).
default_config_dir() {
  if [ -d "$HOME/.config" ] && find "$HOME/.config" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then
    printf '%s\n' "$HOME/infraguard-config"
  else
    printf '%s\n' "$HOME/.config/infraguard"
  fi
}
CONFIG_DIR="${INFRAGUARD_CONFIG_DIR:-$(default_config_dir)}"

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
rm -f -- "$BINDIR/infraguard"
src="${BASH_SOURCE[0]:-}"
repo_root=""
if [ -n "$src" ] && [ -f "$src" ]; then
  script_dir="$(cd "$(dirname "$src")" && pwd)"
  repo_root="$(cd "$script_dir/.." && pwd)"
fi

if [ -n "$repo_root" ] && [ -f "$repo_root/go.mod" ] && grep -q 'umairmd385/infraguard' "$repo_root/go.mod"; then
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

doc_rc=0
"$BINDIR/infraguard" doctor || doc_rc=$?
if [ "$doc_rc" -eq 6 ]; then
  echo "Note: if doctor refused GODEBUG, run with it unset (e.g. env -u GODEBUG infraguard doctor)." >&2
fi

echo
case ":$PATH:" in
*":$BINDIR:"*)
  echo "Ready. Start with:"
  ;;
*)
  echo "Add $BINDIR to PATH first (export PATH=\"$BINDIR:\$PATH\"), then start with:"
  ;;
esac
if [ -f "$CONFIG_DIR/example.yaml" ]; then
  echo "  infraguard validate --config \"$CONFIG_DIR/example.yaml\""
else
  echo "  infraguard doctor"
fi

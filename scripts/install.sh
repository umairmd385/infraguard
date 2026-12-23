#!/usr/bin/env bash
# InfraGuard installer (Linux amd64/arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash
#
# Run that way, it downloads a release binary and checks it against the
# release's SHA256SUMS. Run from a clone with Go installed, it builds the clone.
#
#   BINDIR              install directory (default ~/.local/bin)
#   INFRAGUARD_VERSION  release tag such as v0.1.0 (default: newest release)
set -euo pipefail

REPO="umairmd385/infraguard"

die() {
  echo "infraguard install: $*" >&2
  exit 1
}

# Default config dir under a trusted non-group-writable parent (ADR-0012).
default_config_dir() {
  if [ -d "$HOME/.config" ] && find "$HOME/.config" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then
    printf '%s\n' "$HOME/infraguard-config"
  else
    printf '%s\n' "$HOME/.config/infraguard"
  fi
}

# Newest release, pre-releases included: GitHub's "latest" link leaves those out.
newest_release() {
  local body tag
  body="$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1")" || return 1
  tag="$(printf '%s\n' "$body" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
  [ -n "$tag" ] || return 1
  printf '%s\n' "$tag"
}

# download ASSET_BASE ARCH DEST: fetch and verify the binary into DEST.
download() {
  local base="$1" asset="infraguard-linux-$2" dest="$3" want got
  curl -fsSL -o "$dest" "$base/$asset" || die "could not download $base/$asset"
  curl -fsSL -o "$dest.sums" "$base/SHA256SUMS" || die "could not download $base/SHA256SUMS"
  want="$(awk -v name="$asset" '$2 == name { print $1 }' "$dest.sums")"
  [ -n "$want" ] || die "SHA256SUMS does not list $asset"
  got="$(sha256sum "$dest")"
  [ "${got%% *}" = "$want" ] || die "checksum mismatch for $asset; nothing was installed"
}

main() {
  local os arch bindir src repo_root="" work version base
  os="$(uname -s)"
  arch="$(uname -m)"
  if [ "$os" != Linux ]; then
    die "InfraGuard requires Linux 5.6+. Detected $os/$arch. On Windows use WSL2; on macOS use Docker (see the README)."
  fi
  case "$arch" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported architecture: $arch (supported: amd64, arm64)" ;;
  esac
  bindir="${BINDIR:-$HOME/.local/bin}"

  src="${BASH_SOURCE[0]:-}"
  if [ -n "$src" ] && [ -f "$src" ]; then
    repo_root="$(cd "$(dirname "$src")/.." && pwd)"
    grep -qs 'umairmd385/infraguard' "$repo_root/go.mod" && command -v go >/dev/null 2>&1 || repo_root=""
  fi

  install -d -m 0755 "$bindir"
  # Staged inside bindir so the final rename is atomic: a failure leaves any
  # installed binary as it was.
  work="$(mktemp -d "$bindir/.infraguard-install.XXXXXX")"
  # shellcheck disable=SC2064 # expand now; work is local
  trap "rm -rf -- '$work'" EXIT

  if [ -n "$repo_root" ]; then
    (cd "$repo_root" && CGO_ENABLED=0 go build -trimpath -o "$work/infraguard" ./cmd/infraguard)
    local config_dir="${INFRAGUARD_CONFIG_DIR:-$(default_config_dir)}"
    if [ ! -f "$config_dir/example.yaml" ]; then
      install -d -m 0700 "$config_dir"
      install -m 0600 "$repo_root/configs/example.yaml" "$config_dir/example.yaml"
    fi
  else
    command -v curl >/dev/null 2>&1 || die "curl is required"
    base="${INFRAGUARD_DOWNLOAD_BASE:-}"
    if [ -z "$base" ]; then
      version="${INFRAGUARD_VERSION:-}"
      [ -n "$version" ] || version="$(newest_release)" ||
        die "no release found. Build from a clone instead: git clone https://github.com/$REPO && bash infraguard/scripts/install.sh"
      base="https://github.com/$REPO/releases/download/$version"
    fi
    download "$base" "$arch" "$work/infraguard"
  fi

  chmod 0755 "$work/infraguard"
  mv -f -- "$work/infraguard" "$bindir/infraguard"
  echo "Installed: $bindir/infraguard"

  local doc_rc=0
  "$bindir/infraguard" doctor || doc_rc=$?
  if [ "$doc_rc" -eq 6 ]; then
    echo "Note: if doctor refused GODEBUG, run with it unset (e.g. env -u GODEBUG infraguard doctor)." >&2
  fi

  echo
  case ":$PATH:" in
  *":$bindir:"*) echo "Ready. Start with:" ;;
  *) echo "Add $bindir to PATH first (export PATH=\"$bindir:\$PATH\"), then start with:" ;;
  esac
  echo "  infraguard init"
  echo "  ./infraguard-workspace/run.sh      # init prints the exact path"
}

# Last line: a download cut off part way runs nothing.
main "$@"

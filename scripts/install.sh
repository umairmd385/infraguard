#!/usr/bin/env bash
# InfraGuard installer (Linux amd64/arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash
#
# Run that way, it downloads a release binary and checks it against the
# release's SHA256SUMS. Run from a clone with Go installed, it builds the clone.
#
# With --with-nuclei (piped: ... | bash -s -- --with-nuclei) it also installs the
# Nuclei release that the experimental vulnerability check runs, checked against
# the SHA-256 pinned below, as /usr/local/bin/nuclei (amd64 only; uses sudo).
#
#   BINDIR              install directory (default ~/.local/bin)
#   INFRAGUARD_VERSION  release tag such as v0.1.0 (default: newest release)
#   INFRAGUARD_SHA256   independently obtained SHA-256 of the selected binary
set -euo pipefail

REPO="umairmd385/infraguard"

# The one Nuclei that internal/sandbox/manifest.json accepts.
NUCLEI_VERSION="3.11.1"
NUCLEI_ZIP_SHA256="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"
NUCLEI_SHA256="c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251"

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
  want="${INFRAGUARD_SHA256:-}"
  if [ -n "$want" ] && ! [[ "$want" =~ ^[0-9a-f]{64}$ ]]; then
    die "INFRAGUARD_SHA256 must be 64 lowercase hexadecimal characters"
  fi
  curl -fsSL -o "$dest" "$base/$asset" || die "could not download $base/$asset"
  if [ -z "$want" ]; then
    curl -fsSL -o "$dest.sums" "$base/SHA256SUMS" || die "could not download $base/SHA256SUMS"
    want="$(awk -v name="$asset" '$2 == name { print $1 }' "$dest.sums")"
    [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS must list exactly one valid digest for $asset"
    warn "checksum and binary came from the same source; use INFRAGUARD_SHA256 to pin an independently verified digest"
  fi
  got="$(sha256sum "$dest")"
  [ "${got%% *}" = "$want" ] || die "checksum mismatch for $asset; nothing was installed"
}

has_sha() { # file sha256
  local got
  got="$(sha256sum <"$1")" && [ "${got%% *}" = "$2" ]
}

warn() { echo "infraguard install: $*" >&2; }

# install_nuclei ARCH WORKDIR. It returns 1 instead of ending the script:
# infraguard is already installed by then.
install_nuclei() {
  local arch="$1" work="$2/nuclei.d" dir=/usr/local/bin target zip staged kept
  local base="https://github.com/projectdiscovery/nuclei/releases/download/v$NUCLEI_VERSION"
  local zip_sha="$NUCLEI_ZIP_SHA256" bin_sha="$NUCLEI_SHA256" proto='=https'
  if [ "$arch" != amd64 ]; then
    warn "Nuclei is installed on amd64 only: InfraGuard has no reviewed $arch binary, so the vulnerability check cannot run here"
    return 1
  fi
  # For tests. They never change what goes into the system directory.
  if [ -n "${INFRAGUARD_NUCLEI_DIR:-}" ]; then
    dir="$INFRAGUARD_NUCLEI_DIR"
    base="${INFRAGUARD_NUCLEI_BASE:-$base}"
    zip_sha="${INFRAGUARD_NUCLEI_ZIP_SHA256:-$zip_sha}"
    bin_sha="${INFRAGUARD_NUCLEI_SHA256:-$bin_sha}"
    proto='=https,file'
  elif [ -n "${INFRAGUARD_NUCLEI_BASE:-}${INFRAGUARD_NUCLEI_ZIP_SHA256:-}${INFRAGUARD_NUCLEI_SHA256:-}" ]; then
    warn "the INFRAGUARD_NUCLEI_ test overrides are refused without INFRAGUARD_NUCLEI_DIR"
    return 1
  fi
  target="$dir/nuclei"
  if [ -e "$target" ] || [ -L "$target" ]; then
    if [ -f "$target" ] && [ ! -L "$target" ] && has_sha "$target" "$bin_sha"; then
      echo "Nuclei $NUCLEI_VERSION is already installed: $target"
      return 0
    fi
    warn "will not overwrite $target: it is not the Nuclei $NUCLEI_VERSION that InfraGuard accepts. Move it away, then run this again"
    return 1
  fi

  zip="nuclei_${NUCLEI_VERSION}_linux_amd64.zip"
  mkdir -p -- "$work" || return 1
  echo "Downloading Nuclei $NUCLEI_VERSION"
  if ! curl -fsSL --proto "$proto" -o "$work/$zip" "$base/$zip"; then
    warn "could not download $base/$zip"
    return 1
  fi
  if ! has_sha "$work/$zip" "$zip_sha"; then
    warn "checksum mismatch for $zip; Nuclei was not installed"
    return 1
  fi
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "$work/$zip" nuclei -d "$work" || { warn "could not unpack $zip"; return 1; }
  elif command -v python3 >/dev/null 2>&1; then
    python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("nuclei", sys.argv[2])' "$work/$zip" "$work" ||
      { warn "could not unpack $zip"; return 1; }
  else
    warn "unzip or python3 is needed to unpack $zip"
    return 1
  fi
  if ! has_sha "$work/nuclei" "$bin_sha"; then
    warn "checksum mismatch for the nuclei binary in $zip; Nuclei was not installed"
    return 1
  fi

  if [ -w "$dir" ]; then
    # Staged and renamed, so a failure never leaves part of a binary behind.
    staged="$dir/.nuclei.$$"
    if ! { install -m 0755 -- "$work/nuclei" "$staged" && mv -- "$staged" "$target"; }; then
      rm -f -- "$staged"
      warn "could not install $target"
      return 1
    fi
    [ "$(id -u)" = 0 ] || echo "Note: $target is owned by you, not root, because you can write $dir"
  else
    echo "Installing $target needs sudo"
    if ! sudo install -o root -g root -m 0755 -- "$work/nuclei" "$target"; then
      # Keep the verified file, so that one command finishes the job.
      kept="$HOME/.cache/infraguard/nuclei-$NUCLEI_VERSION"
      mkdir -p -m 0700 -- "$HOME/.cache/infraguard" && mv -f -- "$work/nuclei" "$kept" || return 1
      warn "could not write $target. Nuclei is downloaded and verified; install it with:"
      printf '  sudo install -o root -g root -m 0755 %q %q\n' "$kept" "$target" >&2
      return 1
    fi
  fi
  echo "Installed: $target"
}

# write_completion BINARY SHELL FILE. Tab completion is a convenience: nothing
# here fails the install, and a file that is not ours is left alone.
write_completion() {
  local header="# $2 completion for infraguard" first="" script
  if [ -e "$3" ]; then
    IFS= read -r first <"$3" || true
    [ "$first" = "$header" ] || return 0
  fi
  script="$("$1" completion "$2" 2>/dev/null)" || return 0
  [ "${script%%$'\n'*}" = "$header" ] || return 0 # an older release has no completion
  mkdir -p -- "${3%/*}" 2>/dev/null && printf '%s\n' "$script" >"$3" 2>/dev/null || return 0
  echo "Tab completion ($2): $3"
}

main() {
  local with_nuclei=0 nuclei_rc=0 arg
  for arg in "$@"; do
    case "$arg" in
    --with-nuclei) with_nuclei=1 ;;
    *) die "unknown option: $arg (the only option is --with-nuclei)" ;;
    esac
  done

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
    [ -z "${INFRAGUARD_SHA256:-}" ] || die "INFRAGUARD_SHA256 applies to downloaded binaries, not source builds"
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
        die "could not find the newest release (network, or GitHub rate limit). Set INFRAGUARD_VERSION=vX.Y.Z and run again, or build from a clone: git clone https://github.com/$REPO && bash infraguard/scripts/install.sh"
      base="https://github.com/$REPO/releases/download/$version"
    fi
    download "$base" "$arch" "$work/infraguard"
  fi

  chmod 0755 "$work/infraguard"
  mv -f -- "$work/infraguard" "$bindir/infraguard"
  echo "Installed: $bindir/infraguard"
  [ "$with_nuclei" -eq 0 ] || install_nuclei "$arch" "$work" || nuclei_rc=1
  write_completion "$bindir/infraguard" bash "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/infraguard"
  if [ -d "${XDG_CONFIG_HOME:-$HOME/.config}/fish" ]; then
    write_completion "$bindir/infraguard" fish "${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/infraguard.fish"
  fi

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
  if [ "$with_nuclei" -eq 1 ] && [ "$nuclei_rc" -eq 0 ]; then
    echo '  infraguard init --scan-domain app.example.com --cidr ADDRESS/32 \'
    echo '    --approval-document approval.pdf --approved-by "Name, role" --reference TICKET --valid-days 7'
    echo "  ./infraguard-workspace/run.sh      # init prints the exact path, and any DNS step"
    echo "A public ADDRESS also needs --provider-terms-acknowledged: see infraguard help init."
  else
    echo "  infraguard init"
    echo "  ./infraguard-workspace/run.sh      # init prints the exact path"
  fi
  [ "$nuclei_rc" -eq 0 ] || die "infraguard is installed, but Nuclei is not (see above)"
}

# Last line: a download cut off part way runs nothing.
main "$@"

#!/usr/bin/env bash
# InfraGuard uninstaller.
#
#   curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/uninstall.sh | bash
#
# Removes the binary. With --purge (bash -s -- --purge) it also deletes the
# workspaces in your home folder, with their reports and audit logs, and the
# example config. Workspaces in project folders or made with --dir are kept.
#
# Nuclei, if install.sh --with-nuclei or you installed it, is left in place.
#
#   BINDIR  the directory you installed into (default ~/.local/bin)
set -euo pipefail

main() {
  local purge=0 found=0 bin dir
  case "${1:-}" in
  "") ;;
  --purge) purge=1 ;;
  *)
    echo "usage: uninstall.sh [--purge]" >&2
    exit 2
    ;;
  esac
  : "${HOME:?HOME is not set}"

  local bins=("${BINDIR:-$HOME/.local/bin}/infraguard")
  # "make install" and "go install" put it in Go's bin directory. Go itself is
  # not run: that writes its own files into HOME.
  bins+=("${GOBIN:-${GOPATH:-$HOME/go}/bin}/infraguard")
  for bin in "${bins[@]}"; do
    if [ -f "$bin" ] || [ -L "$bin" ]; then
      rm -f -- "$bin"
      echo "removed $bin"
      found=1
    fi
  done
  [ "$found" -eq 1 ] || echo "infraguard binary not found in ${bins[*]}"

  # Only the completion files the installer or "infraguard completion" wrote.
  local file first
  for file in "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/infraguard" \
    "${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/infraguard.fish"; do
    [ -f "$file" ] && [ ! -L "$file" ] || continue
    first=""
    IFS= read -r first <"$file" || true
    case "$first" in
    "# bash completion for infraguard" | "# fish completion for infraguard") rm -f -- "$file" && echo "removed $file" ;;
    esac
  done

  local workspaces=("$HOME/infraguard-workspace" "$HOME"/infraguard-workspaces/*)
  local data=("${workspaces[@]}" "$HOME/.config/infraguard" "$HOME/infraguard-config")
  for dir in "${data[@]}"; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    if [ "$purge" -eq 0 ]; then
      echo "kept $dir"
    elif [[ "$dir" == "$HOME"/infraguard-workspace* ]] && ! grep -qs 'Written by "infraguard init"' "$dir/run.sh"; then
      echo "kept $dir: its run.sh was not written by infraguard init"
    else
      rm -rf -- "$dir"
      echo "deleted $dir"
    fi
  done
  if [ "$purge" -eq 1 ]; then
    rmdir -- "$HOME/infraguard-workspaces" 2>/dev/null || true
    echo "Workspaces inside project folders (infraguard-workspace) were not touched."
  fi
  local nuclei="${INFRAGUARD_NUCLEI_DIR:-/usr/local/bin}/nuclei"
  if [ -f "$nuclei" ] || [ -L "$nuclei" ]; then
    echo "kept $nuclei: to remove it too, run: sudo rm $nuclei"
  fi
  [ "$purge" -eq 1 ] || echo "To delete those too, including reports and audit logs: bash -s -- --purge"
}

# Last line: a download cut off part way runs nothing.
main "$@"

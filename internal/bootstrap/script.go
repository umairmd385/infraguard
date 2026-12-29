package bootstrap

import "strings"

// quote makes any text one literal shell word.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// runScript collects fresh snapshots and audits every configuration. Apart from
// the quoted binary path, only values that passed the name patterns are written
// into it, and none of those admits a shell metacharacter.
func runScript(o Options, hostAudits []string, clusterARN, contextName string) []byte {
	binary := o.Binary
	if binary == "" {
		binary = "infraguard"
	}
	var b strings.Builder
	b.WriteString(`#!/usr/bin/env bash
# Written by "infraguard init". Collects fresh read-only snapshots, then audits.
# Exit status: 4 if something was not assessed, else 5 if an audit met fail_on,
# else the first other failure, else 0. Set INFRAGUARD to use another binary.
set -uo pipefail
unset CDPATH
infraguard="${INFRAGUARD:-}"
[ -n "$infraguard" ] || infraguard=` + quote(binary) + `
# A relative path must keep meaning the same file after the cd below.
case "$infraguard" in /*) ;; */*) infraguard="$PWD/$infraguard" ;; esac
self="$(readlink -f -- "${BASH_SOURCE[0]}")" || exit 1
cd -- "$(dirname -- "$self")" || exit 1
if ! command -v "$infraguard" >/dev/null 2>&1; then
  echo "infraguard not found at '$infraguard'; run: INFRAGUARD=/path/to/infraguard $self" >&2
  exit 1
fi
log=""
trap 'rm -f -- "$log"' EXIT
trap 'echo "interrupted" >&2; exit 130' INT
trap 'echo "terminated" >&2; exit 143' TERM

status=0
reports=()
pages=()
skipped=()

note() { # keep 5 (findings) over any other failure
  if [ "$1" -eq 5 ] || { [ "$status" -eq 0 ] && [ "$1" -ne 0 ]; }; then status="$1"; fi
}

skip() { # config reason
  echo "$2" >&2
  skipped+=("$1")
}

# Checked before collecting, so nothing is read without a current approval.
allowed() { # config
  "$infraguard" validate --config "$PWD/$1" >/dev/null && return 0
  skip "$1" "$1 is not authorized to run (see above). If the grant has expired, run infraguard init again in a new --dir with a current approval."
  return 1
}

legacy_allowed() { # config
  if [ "${INFRAGUARD_UNSAFE_LEGACY_COLLECTION:-}" = 1 ]; then
    echo "WARNING: legacy collection runs outside the network guard" >&2
    return 0
  fi
  skip "$1" "legacy collection is unisolated; use a pinned Kubernetes connection with audit, or explicitly set INFRAGUARD_UNSAFE_LEGACY_COLLECTION=1"
  return 1
}

needs() { # config tool...
  local config="$1" tool
  shift
  for tool in "$@"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      skip "$config" "$config needs '$tool', which is not installed"
      return 1
    fi
  done
}

audit() {
  local rc path html
  echo "== audit $1"
  log="$(mktemp)" || exit 1
  "$infraguard" audit --config "$PWD/$1" | tee -i "$log"
  rc="${PIPESTATUS[0]}"
  path="$(sed -n 's/^report \(\/.*report\.json\)$/\1/p' "$log" | tail -n 1)"
  html="$(sed -n 's/^report_html \(\/.*\)$/\1/p' "$log" | tail -n 1)"
  rm -f -- "$log"
  if [ -n "$path" ]; then reports+=("$path"); fi
  if [ -n "$html" ]; then pages+=("$html"); fi
  note "$rc"
}

# A stale snapshot is removed first, so a failed collection is never audited.
collect() { # config snapshot-name command...
  local config="$1" out="snapshots/$2.json"
  shift 2
  echo "== collect $out"
  rm -f -- "$out"
  "$@" "$out" && return 0
  skip "$config" "collection failed; $config was not audited"
  return 1
}
`)
	for _, name := range hostAudits {
		if name == "private.yaml" || name == "active.yaml" { // grant-gated: say why when it has expired
			b.WriteString("\nif allowed " + name + "; then audit " + name + "; fi\n")
		} else {
			b.WriteString("\naudit " + name + "\n")
		}
	}
	if o.Host != "" {
		b.WriteString(`
if legacy_allowed host.yaml && needs host.yaml python3 && allowed host.yaml &&
  collect host.yaml host env INFRAGUARD_HOST=` + o.Host + ` bash collect/collect-snapshots.sh; then
  audit host.yaml
fi
`)
	}
	if o.Cluster != "" {
		// The snapshot is labelled with this cluster, so the context must be it.
		match := `[ "$context" = ` + quote(contextName) + ` ] || [[ "$context" == */` + contextName + ` ]]`
		wanted := "cluster '" + contextName + "'"
		if clusterARN != "" {
			match = `[ "$context" = ` + quote(clusterARN) + ` ]`
			wanted = clusterARN
		}
		b.WriteString(`
kube_cluster() {
  local context="${INFRAGUARD_KUBE_CONTEXT:-}"
  legacy_allowed k8s.yaml && needs k8s.yaml kubectl python3 && allowed k8s.yaml || return 0
  if [ -z "$context" ]; then
    context="$(kubectl config current-context 2>/dev/null)" || context=""
    if [ -z "$context" ]; then
      skip k8s.yaml "kubectl has no current context; select one, or set INFRAGUARD_KUBE_CONTEXT"
      return 0
    fi
    if ! { ` + match + `; }; then
      skip k8s.yaml "kubectl context '$context' is not ` + strings.ReplaceAll(wanted, "'", "") + `. Switch context, or if it is that cluster: INFRAGUARD_KUBE_CONTEXT='$context' $self"
      return 0
    fi
  fi
  echo "using kubectl context $context"
  if collect k8s.yaml k8s env INFRAGUARD_CLUSTER=` + o.Cluster + ` INFRAGUARD_KUBE_CONTEXT="$context" bash collect/collect-k8s.sh; then
    audit k8s.yaml
  fi
}
kube_cluster
`)
	}
	if o.Account != "" {
		b.WriteString(`
# The collector stops at once if the credentials belong to another account.
if legacy_allowed aws.yaml && needs aws.yaml aws python3 && allowed aws.yaml && collect aws.yaml aws env INFRAGUARD_ACCOUNT=` + o.Account + ` bash collect/collect-aws.sh; then
  audit aws.yaml
fi
`)
	}
	b.WriteString(`
if [ "${#reports[@]}" -gt 1 ]; then
  echo "== correlate"
  "$infraguard" correlate --reports "$(IFS=,; echo "${reports[*]}")" || note $?
fi
if [ "${#pages[@]}" -gt 0 ]; then
  echo
  echo "Read the findings and fixes in:"
  printf '  %s\n' "${pages[@]}"
fi
if [ "${#skipped[@]}" -gt 0 ]; then
  echo "NOT ASSESSED: ${skipped[*]}" >&2
  if [ "$status" -eq 5 ]; then echo "other audits did report findings at or above fail_on" >&2; fi
  exit 4
fi
exit "$status"
`)
	return []byte(b.String())
}

#!/usr/bin/env bash
# Require, for the exact release commit, a manually dispatched qualification run
# whose job on each architecture succeeded with every listed step executed. A
# run's own "success" is not enough: a skipped job or step leaves it green.
set -euo pipefail

sha="${1:-}"
repo="${GITHUB_REPOSITORY:-}"
if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || ! [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "release qualification: valid commit SHA and GITHUB_REPOSITORY are required" >&2
  exit 1
fi

jobs='["qualify (ubuntu-24.04)", "qualify (ubuntu-24.04-arm)"]'
steps='[
  "Record environment",
  "Create and confirm the ext4 qualification directory",
  "Enable unprivileged namespaces",
  "Gating script tests",
  "Full build, vet, race suite",
  "Repeated storage and authorization tests (flake/race surfacing)",
  "Repeated network guard race tests",
  "Real audit ledger failures",
  "Network guard repeated cancellation",
  "Shutdown latency, 100 repetitions each",
  "Native collection and protected export regressions",
  "Worker sandbox and pinned collector",
  "Offline SARIF schema validation",
  "Opt-in real-filesystem, crash-kill and cross-process qualification",
  "Network guard packet capture",
  "Shipped command sends no packet",
  "Release boundary",
  "govulncheck (pinned, matching ci.yml)",
  "Dependency verification and candidate SBOM",
  "Mutation qualification",
  "Full fuzz campaigns (all targets)",
  "Qualification status",
  "Seal qualification evidence",
  "Preserve qualification evidence"
]'

runs="$(gh api "repos/$repo/actions/workflows/qualify.yml/runs?head_sha=$sha&status=success&event=workflow_dispatch&per_page=100" |
  jq -r --arg sha "$sha" '.workflow_runs[] | select(.conclusion == "success" and .event == "workflow_dispatch" and .head_sha == $sha) | select(.run_attempt | type == "number") | "\(.id):\(.run_attempt)"')"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
for entry in $runs; do
  [[ "$entry" =~ ^[0-9]+:[0-9]+$ ]] || continue
  run="${entry%:*}"
  attempt="${entry#*:}"
  if gh api "repos/$repo/actions/runs/$run/jobs?filter=latest&per_page=100" |
    jq -e --arg sha "$sha" --argjson jobs "$jobs" --argjson steps "$steps" '
      .jobs as $all | all($jobs[]; . as $name |
        [$all[] | select(.name == $name)] | length == 1 and (.[0] |
          .conclusion == "success" and .head_sha == $sha and
          (.steps as $done | all($steps[]; . as $step |
            any($done[]; .name == $step and .conclusion == "success")))))' >/dev/null; then
    valid=1
    for pair in "ubuntu-24.04:amd64" "ubuntu-24.04-arm:arm64"; do
      runner="${pair%:*}"
      arch="${pair#*:}"
      dir="$tmp/$run-$attempt-$arch"
      mkdir -p "$dir"
      if ! gh run download "$run" --repo "$repo" --name "qualification-evidence-$runner-$attempt" --dir "$dir" ||
         ! python3 -I scripts/qualification/evidence_manifest.py verify "$dir" "$sha" "$arch" "$run" "$attempt"; then
        valid=0
        break
      fi
    done
    if [ "$valid" -eq 1 ]; then
      echo "release qualification: run $run attempt $attempt qualifies $sha on every architecture"
      exit 0
    fi
  fi
done
echo "release qualification: no complete qualification of $sha; run qualify.yml on this commit first" >&2
exit 1

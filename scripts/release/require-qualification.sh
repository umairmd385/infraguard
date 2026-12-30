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
  "Full build, vet, race suite",
  "Native collection and protected export regressions",
  "Worker sandbox and pinned collector",
  "Offline SARIF schema validation",
  "Opt-in real-filesystem, crash-kill and cross-process qualification",
  "Network guard packet capture",
  "Shipped command sends no packet",
  "Release boundary",
  "govulncheck (pinned, matching ci.yml)",
  "Mutation qualification",
  "Full fuzz campaigns (all targets)",
  "Qualification status",
  "Preserve qualification evidence"
]'

runs="$(gh api "repos/$repo/actions/workflows/qualify.yml/runs?head_sha=$sha&status=success&event=workflow_dispatch&per_page=100" |
  jq -r --arg sha "$sha" '.workflow_runs[] | select(.conclusion == "success" and .event == "workflow_dispatch" and .head_sha == $sha) | .id')"
for run in $runs; do
  [[ "$run" =~ ^[0-9]+$ ]] || continue
  if gh api "repos/$repo/actions/runs/$run/jobs?filter=latest&per_page=100" |
    jq -e --arg sha "$sha" --argjson jobs "$jobs" --argjson steps "$steps" '
      .jobs as $all | all($jobs[]; . as $name |
        [$all[] | select(.name == $name)] | length == 1 and (.[0] |
          .conclusion == "success" and .head_sha == $sha and
          (.steps as $done | all($steps[]; . as $step |
            any($done[]; .name == $step and .conclusion == "success")))))' >/dev/null; then
    echo "release qualification: run $run qualifies $sha on every architecture"
    exit 0
  fi
done
echo "release qualification: no complete qualification of $sha; run qualify.yml on this commit first" >&2
exit 1

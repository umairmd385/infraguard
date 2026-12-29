#!/usr/bin/env bash
# Require a successful qualification workflow for the exact release commit.
set -euo pipefail

sha="${1:-}"
repo="${GITHUB_REPOSITORY:-}"
if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || ! [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "release qualification: valid commit SHA and GITHUB_REPOSITORY are required" >&2
  exit 1
fi

qualified="$(gh api "repos/$repo/actions/workflows/qualify.yml/runs?head_sha=$sha&status=success&per_page=100" \
  --jq 'any(.workflow_runs[]; .conclusion == "success" and .event == "workflow_dispatch")')"
if [ "$qualified" != true ]; then
  echo "release qualification: no successful qualification for $sha; run qualify.yml on this commit first" >&2
  exit 1
fi
echo "release qualification: successful run found for $sha"

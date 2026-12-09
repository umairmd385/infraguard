#!/usr/bin/env bash
# Targeted regression qualification for the M1-D remediation (IG-M1D-F01 to F04,
# R1-01, R1-02). Runs outside GitHub Actions: on any Linux host, natively.
#
# usage: targeted-regression.sh CANDIDATE_SHA [EVIDENCE_DIR]
# - Tests CANDIDATE_SHA in a clean detached worktree, so the script itself may live
#   on another branch and the candidate is never modified.
# - Records the exact commit, architecture and Go version.
# - Runs the named tests with -race -v on the real store (needs ext4 under TMPDIR,
#   otherwise exits 2: nothing is skipped silently).
# - Every named test must report PASS. A SKIP, a missing test or a FAIL is a failure.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"; cd "$root"
want="${1:?usage: targeted-regression.sh CANDIDATE_SHA [EVIDENCE_DIR]}"
out="$(realpath -m "${2:-evidence/targeted-regression}")"
sha="$(git rev-parse --verify "$want^{commit}")"
mkdir -p "$out"
wt="$(mktemp -d "${TMPDIR:-/tmp}/ig-targeted.XXXXXX")"
trap 'git -C "$root" worktree remove --force "$wt" >/dev/null 2>&1 || true' EXIT
git worktree add --detach "$wt" "$sha" >/dev/null
cd "$wt"
[ "$(git rev-parse HEAD)" = "$sha" ] && [ -z "$(git status --porcelain)" ] || { echo "worktree is not the clean candidate" >&2; exit 2; }
tmp="${TMPDIR:-/tmp}"
fs="$(stat -f -c %T "$tmp" 2>/dev/null || true)"
[ "$fs" = ext2/ext3 ] || [ "$fs" = ext4 ] || { echo "TMPDIR ($tmp) is on '$fs', not ext4: the real-store tests would skip" >&2; exit 2; }
log="$out/run.log"
{
  echo "commit $sha"; echo "arch $(go env GOOS)/$(go env GOARCH)"; echo "go $(go version)"; echo "kernel $(uname -r)"
} | tee "$out/identity.txt"

declare -A tests=(
  [./internal/engine]="TestAbandonedChecksKeepTheirSlot TestFinishedCheckFreesItsSlot TestInternalFailureIsAnAbortedExecution TestPanicIsAnErrorAndAnInternalFailure TestConcurrentPanicCancelsActiveChecksAndStopsScheduling TestAbandonedCheckOfAnEarlierRunDoesNotFreeASlotOfThisOne TestResultAfterTheGuardEndedIsDiscardedBeforeTheWatcherActs TestStorageFailureDuringTheLastActiveChecksStopsThemAtOnce TestStorageFailureAbortsTheAudit TestStorageSeesTheAssessmentContextCancelledAtOnce TestExpiryBeforePublicationAllowsOnlyAnAbortedReport TestRefusedUseOfAHandleFailsTheCheck"
  [./internal/cli]="TestCancellationDuringPublicationIsAborted TestAuditOfAnEndedRunIsAborted"
  [./internal/store]="TestCancellationBeforeTheCommitPointOnlyAllowsAnAbortedReport TestCancelledPartialWriteAllowsAnAbortedRetryWithTrueAccounting TestCancellationAtEachPublicationStagePinsTheCommitPoint"
  [./cmd/infraguard]="TestAuditExitCodesFollowTheReport"
)
status=0
: > "$log"
for pkg in "${!tests[@]}"; do
  re="^($(echo ${tests[$pkg]} | tr ' ' '|'))\$"
  go test -race -count=1 -v -timeout 20m -run "$re" "$pkg" >> "$log" 2>&1 || status=1
  for t in ${tests[$pkg]}; do
    if grep -q -- "--- PASS: $t " "$log" && ! grep -q -- "--- SKIP: $t " "$log"; then
      echo "PASS $pkg $t" >> "$out/result.txt"
    else
      echo "NOT-PASSED $pkg $t" | tee -a "$out/result.txt"; status=1
    fi
  done
done
echo "targeted regression: $([ $status = 0 ] && echo PASS || echo FAIL) at $sha" | tee -a "$out/result.txt"
exit $status

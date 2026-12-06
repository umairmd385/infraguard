# Milestone acceptance register

This register exists because the per-milestone self-verification reports
(`docs/M1-A-R1-REPORT.md`, `docs/M1-B-R1-REPORT.md`, `docs/M1-E-REPORT.md`)
each say "not accepted" or "awaiting independent review" in their own
header, even for milestones a later independent review and owner decision
did in fact accept. Those reports are preserved unedited as a historical
record of the author's state *at the time they were written* — this
register is the single place that records what was actually decided
afterward, and distinguishes a reviewer's recommendation from the owner's
own explicit acceptance.

Source for every entry below is `docs/M0-REVIEW-TRACKER.md`, the only
document in this repository recording owner decisions as they happened. No
date, commit or approval is stated here that is not already in that file;
where the tracker does not state one, this register marks it **pending
confirmation** rather than inventing it.

## M0 — design

**Status: GO, design approved.**

- Design-level closure (`M0-B01`–`M0-B07` closed at design level; H01–H14
  accepted at design level). Design closure is explicitly **not**
  implementation correctness — the tracker states "all acceptance tests
  remain mandatory."
- Owner confirmation: tracker records "the owner **explicitly confirmed**
  M0 approval, including O-1 to O-9... ADR-0012 is approved," dated
  2026-12-04 in the tracker's own section heading.
- Authorized by this acceptance: M1-A.

## M1-A — implementation

**Status: accepted within its implementation scope**, per
`docs/M0-REVIEW-TRACKER.md` ("M1-A closure"):

- Baseline `43145d9`, verified code `cb0ae32`, report `6ab6e62`.
- Findings: B01 closed; B02 closed within documented filesystem
  assumptions; H01, H03 closed; H02 accepted with measured resource
  limitations; H04 closed for M1-A configuration validation; M01 accepted
  with residual redaction limitations; M02, M04 accepted; M03 deferred to
  M1-E; E01 correction accepted, CI remains unverified.
- Caveat the tracker itself states: the reviewer verified the archive
  checksum and all 131 manifest entries and inspected relevant source, but
  **did not rerun the Go tests**; arm64, macOS, Windows, old kernels and
  unqualified filesystem types were not runtime-qualified at that point.
- `docs/M1-A-R1-REPORT.md`'s own header ("M1-A is not accepted; awaiting
  focused independent closure") reflects the author's self-verification
  *before* the above tracker entry — superseded by it, not contradicting
  it. Both documents are kept; this register is what resolves which one is
  current.
- Authorized by this acceptance: M1-B.

## M1-B — implementation

**Status: accepted**, per `docs/M0-REVIEW-TRACKER.md` ("M1-B acceptance"):

- **M1-B accepted at verified commit `903d452`.**
- Owner approved ADR-0013 and gave conditional acceptance on two named
  items, both the tracker states were met: copied `Run` values share one
  lifecycle, and `validate`/`plan` release output only after a final
  check.
- Verification the tracker records: unit, race, vet, and "29 authorization
  plus 9 M1-A mutations passed."
- Findings: B01, M01 closed; B02 closed after copy tests; H01 closed after
  the CLI final check; H02 accepted, qualification deferred to M1-D; M02
  accepted, report enforcement deferred to M1-D/M2; E01 CI remains
  unverified; E02 sanitization required before public release.
- `docs/M1-B-R1-REPORT.md`'s own header ("M1-B is not accepted: awaiting
  focused independent closure") again reflects the pre-acceptance
  self-verification snapshot — superseded, not contradicted.
- M1-B is accepted within its reviewed implementation scope.
  Authorization to implement subsequent milestones is recorded separately
  through explicit owner decisions: the tracker states M1-E, M1-C, M1-D,
  M1-Q and later were explicitly **not** authorised at that point. (This
  wording deliberately avoids conflating "M1-B is accepted" with "the next
  milestone is authorised" — acceptance of one milestone and authorization
  to implement the next are different decisions, and M1-E implementation
  did subsequently take place under a later, separate authorization.)

## M1-E-R1 — implementation

**Status: PENDING. Not accepted.** (Qualification evidence below is new
since this register's previous revision; independent review and owner
acceptance have still not happened.)

- **Final qualification candidate: `4334ab1`**, `remediation/m1-e-r1`, PR
  #1 (draft). This candidate includes a merge of `origin/main`
  (`2d615b1`, resolving the `qualify.yml` add/add conflict — see below),
  the authz watcher-test race fix (`7f6d18e`), and the 8-mutation
  catalogue (`4334ab1`).
- **Full qualification run, both architectures, green**:
  [run 47639203086](https://github.com/umairmd385/infraguard/actions/runs/47639203086)
  (`ubuntu-24.04` 25m15s, `ubuntu-24.04-arm` 27m16s). Covers: build/vet,
  `-race` unit suite; repeated storage/authorization tests
  (`-count=20 -race`); opt-in real-filesystem, crash-kill and
  cross-process qualification; pinned `govulncheck`; mutation
  qualification (8/8 `CAUGHT`); all 6 full fuzz campaigns; qualification
  evidence preserved as a CI artifact.
- **ext4 confirmed**, not inferred: `.github/workflows/qualify.yml`'s
  `findmnt -o FSTYPE` check against a dedicated `TMPDIR` passed on both
  runners in the run above (`INFRAGUARD_QUALIFIED_FSTYPE: ext4` in the
  job logs).
- **Mutation qualification**: 8 mutations, all `CAUGHT` on real Linux —
  M1E-H02-DEPTH, M1E-H02-TOKENS, M1E-H02-DUPDETECT, M1E-H03-BYTEBUDGET,
  M1E-H04-AUDITHEAD, M1E-B02-CANCELGUARD, M1E-B01-FIELDALLOWLIST,
  M1E-B03-COMMITPOINT. This is an initial catalogue, not full coverage of
  every M1-A/M1-B/M1-E invariant (B02's original fail-closed check beyond
  the cancellation exception, H01, M01 beyond the ext4 check itself, and
  M02/M03 beyond what the full suite's own real-filesystem/cross-process
  steps already exercise are not separately mutation-tested).
- **JSON recursion DoS (M1E-H02) closed**: see
  `docs/DEFECT-JSON-RECURSION-DOS.md` — both mutations it previously
  flagged as open coverage gaps are now `CAUGHT` via deterministic
  boundary tests (`TestDuplicateKeyDepthBoundary`,
  `TestDuplicateKeyTokenBudgetBoundary`), not the timeout-based test that
  could not isolate them.
- **Authorization lifecycle hang investigated and closed**: a real,
  rare (1-in-~300) hang in `internal/authz`'s
  `TestWatchCancelsAndNeverSleepsPastExpiry`, found during this
  milestone's qualification, was reproduced in isolation
  ([run 47638170545](https://github.com/umairmd385/infraguard/actions/runs/47638170545)),
  root-caused to a test-synchronization gap (the test advanced its fake
  clock right after sending a tick, with no guarantee the watcher's
  `Check()` for that tick had finished reading it, occasionally racing
  it into seeing an already-expired clock mid-flight), and fixed in
  `7f6d18e`. **Disposition: test-only defect; production authorization
  behavior is unaffected** — the watcher ending the run on what it reads
  as an expired clock is the correct, intended security behavior, not a
  bug. Verified with 3000 repeated repetitions, zero failures
  ([run 47638708159](https://github.com/umairmd385/infraguard/actions/runs/47638708159)),
  and confirmed again inside the full qualification run above.
- **`qualify.yml` / `main` integration conflict resolved**: `main`'s only
  divergent commit (`d851bb1`) was byte-identical to `e7ec037`, the very
  first version of this file on this branch, before any of this
  session's fixes; `remediation/m1-e-r1`'s version is a strict superset,
  so nothing from `main` needed preserving beyond what was already
  improved here. Resolved with a normal, history-preserving merge
  (`2d615b1`), not a rebase.
- No independent-review archives from earlier InfraGuard development
  cycles exist on this machine (confirmed via a full filesystem search);
  historical mutation-count claims from earlier milestones remain
  self-reported, not independently recoverable here.
- **This register does not and cannot grant acceptance.** M1-E-R1 remains
  pending independent review and explicit owner acceptance, exactly as
  the restrictions already in force for this branch require (PR #1 stays
  a draft; it is not to be merged; M1-C is not to be started).

## How to keep this current

When the owner records a new acceptance decision (in a form equivalent to
the "M1-B acceptance" tracker entry above), add an entry to this register
naming the exact verified commit and the findings disposition, and update
this file's milestone status. Do not infer acceptance from a self-report's
own tone, from CI passing, or from this agent's own verification — only
from an explicit owner decision.

# M1-E-R2 closure evidence
Date: 2026-12-07. **This document is not an acceptance;** the owner accepted later the same day (see the register). Branch `remediation/m1-e-r1`; PR #1 stays draft.

## Candidate
| Item | Value |
|---|---|
| Previously reviewed state | `bc7973a` (focused diff baseline for R2: `9ecb1cb`) |
| Fix | `bbc0707` |
| Production code | Final at `6261e90` (review fixes IG-R2-01 to 03) |
| **Candidate for CI** | **`6261e90`**; later commits are documents only. Supersedes `f7895cb` |
| Remediation diff | `git diff bc7973a 6261e90`; review fixes alone: `git diff 3bed21a 6261e90` |

## Closure matrix
| ID | Disposition | Evidence |
|---|---|---|
| C-1 truncated evidence refused | Fixed: bounded re-clean; construction applies `Verify` | `TestTruncationAtEveryOffsetStillVerifies` (7 shapes, 51 offsets), `TestNewEvidenceRefusesWhatVerifyWouldRefuse`, `FuzzNewEvidenceVerifies`, 2 mutations |
| C-2 wrong register entry and comments | Corrected | register |
| C-3 **new**: `Publish` wrote a report `Decode` rejects | Fixed: decode before writing | `TestPublishRefusesWhatDecodeWouldReject`, mutation |
| Maximum report | Qualified | `TestQualifyFullReportLifecycle`: 30,000 checks, 2,000 findings, 32.1 of 33.6 MB evidence, 36 MB report, published and inspected |
| R2-H01 cancellation window | Behaviour pinned; **residual window needs owner acceptance** | `TestCancellationCutoffAndDurability` |
| R2-H02 partial-write accounting | **Bounded deviation, for owner acceptance** (below) | `TestShortWriteLeavesOnlyOneWriteUnaccounted`, `TestCeilingsCannotReachTheDiskBudgetEvenWithLeftovers` |
| R2-H03 | Verified | `TestAddEvidenceRefusesAfterCancellation` |
| R2-M01 | Verified not reachable | `TestNoAuditRecordBetweenAnnouncementAndEnd` |
| R2-M02 | Verified | `TestOmissionCounterSaturates` |
| B01-R2, B02-R2 | Still closed | existing regressions and mutations |
| IG-R2-01 omission sum could overflow | Fixed: each counter tested alone; `summary()` saturates | `TestOmissionsAtMaxIntAreNeverCompleteOrClean`, `TestSummaryOmissionCountSaturates`, 2 mutations |
| IG-R2-02 Unicode-folded key aliases accepted | Fixed: struct keys matched exactly, then by `strings.EqualFold`; map keys stay exact | `TestDecodeRefusesUnicodeFoldedAliases`, mutation |
| IG-R2-03 scan before size check; token errors ignored | Fixed: size checked first; any token error is incomplete and rejected | `TestDecodeChecksSizeBeforeScanning`, `TestScanTokenErrorIsIncompleteAndRefused`, 2 mutations |

**IG-R2-02 and 03, behaviour changes.** Unknown (newer-minor) keys are now compared exactly,
as the decoder ignores them; before, two that differed only in case were rejected. A document
with a number the tokenizer cannot hold (such as `1e400`) in an unknown field is now rejected.

**Cancellation, precisely.** The logical cutoff is the last `parent.Err()` check before the
`report-publishing` record. A cancellation after it does not retract the report. Separately,
nothing counts unless that record and `run-end` are durable. The window between check and
durable record is not closed.

**Disk budget.** Retained short-write bytes are not counted, so a later terminal write is
checked against a total that is low by up to that one write (or by one abandoned partial
report, if its removal also fails). The budget check alone therefore does **not** strictly
hold. With the production ceilings, evidence, two reports, audit, reserve and per-file block
slack total less than the 512 MiB budget, so it cannot be exceeded in practice.

**Owner decisions recorded as recommended by the reviewer, not yet confirmed by tests in
CI:** accept the cancellation cutoff behaviour; accept current large-report performance for
pre-release, optimisation tracked for M1-Q. The cancellation window's duration has not been
measured, and this does not relax M1-C's cancellation requirements.

## Local verification of `6261e90` (linux/amd64, go1.27.4)
| Check | Result |
|---|---|
| gofmt, build, vet (amd64; vet also arm64) | Pass |
| `go test ./internal/findings ./internal/store`, no `-race`, no opt-in tests | Pass (`findings` 57 s), including the maximum-size report test |
| Mutation catalogue | 18 of 18 caught |

Failing-first: the new tests for IG-R2-01 to 03 failed before the fix. **Not re-run on
`6261e90`:** `-race`, ext4 store qualification, `govulncheck`, fuzzing. The results below
are for the earlier commits.

## Earlier local verification (linux/amd64, go1.27.4; `evidence/m1-e-r2/final/`)
| Check | Result | Commit |
|---|---|---|
| gofmt, build, vet (amd64, arm64) | Pass | `bbc0707` |
| `go test -race ./...` | Pass (`findings` 943 s) | `bbc0707` |
| Mutation catalogue | 13 of 13 caught | `99cc643` |
| ext4 store qualification, opt-in tests | 37 passed, 2 helper skips | `bbc0707` |
| `govulncheck` | No vulnerabilities found | `bbc0707` |
| Fuzz | evidence 120 s (11,577 inputs), decode 60 s, no failure | working tree / `bbc0707` |

`99cc643` changes only the mutation manifest. The first mutation run on `bbc0707` ended 12
of 13: one snippet no longer matched after a test hook was added.

Failing-first: C-1, the construction gap, C-3 and the cutoff test failed before the fix.
The R2-H02, M01 and M02 tests passed on first run: they verify existing behaviour.

## CI
**Not recorded.** Push starts `ci.yml`. `qualify.yml` (amd64 and arm64, ext4, all fuzzers)
is manual and needs someone with repository access. Run URL and SHA: _to be filled in_.
**arm64 is unqualified until it runs.**

## Risks and open points
| ID | Point |
|---|---|
| K-1 | Slow under `-race` on 12 cores: `findings` 16 min; store qualification 29.6 min (full report: publish 6 min 25 s, inspect 3 min 13 s). Limits raised: ci job 20 to 60 min, qualify job 60 to 180 min, per-step limits likewise. Coverage unchanged. Runner timings unknown |
| K-2 | Publishing the maximum report takes 21 s, inspecting it 10 s (redaction is re-checked on every pass, and publish now decodes) |
| K-3 | `Validate` still does not bound a finding's reference or platform-advice counts; `Publish` now rejects the resulting oversize through `Decode` |
| K-4 | The evidence fuzzer is slow, so its coverage is limited |

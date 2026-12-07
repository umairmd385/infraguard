# M1-E-R2 closure evidence
Date: 2026-12-07. **Not an acceptance.** Branch `remediation/m1-e-r1`; PR #1 stays draft.

## Candidate
| Item | Value |
|---|---|
| Previously reviewed state | `bc7973a` (focused diff baseline for R2: `9ecb1cb`) |
| Fix | `bbc0707` |
| **Candidate (code and tooling)** | **`99cc643`**; later commits are documents only |
| Remediation diff | `git diff bc7973a 99cc643` |

## Closure matrix
| ID | Disposition | Evidence |
|---|---|---|
| C-1 truncated evidence refused | Fixed: bounded re-clean; construction applies `Verify` | `TestTruncationAtEveryOffsetStillVerifies` (7 shapes, 51 offsets), `TestNewEvidenceRefusesWhatVerifyWouldRefuse`, `FuzzNewEvidenceVerifies`, 2 mutations |
| C-2 wrong register entry and comments | Corrected | register |
| C-3 **new**: `Publish` wrote a report `Decode` rejects | Fixed: decode before writing | `TestPublishRefusesWhatDecodeWouldReject`, mutation |
| Maximum report | Qualified | `TestQualifyFullReportLifecycle`: 30,000 checks, 2,000 findings, 32.1 of 33.6 MB evidence, 36 MB report, published and inspected |
| R2-H01 cancellation window | Behaviour pinned; **residual window needs owner acceptance** | `TestCancellationCutoffAndDurability` |
| R2-H02 partial-write accounting | Verified: unaccounted bytes equal exactly the one short write, even after an aborted report | `TestShortWriteLeavesOnlyOneWriteUnaccounted` |
| R2-H03 | Verified | `TestAddEvidenceRefusesAfterCancellation` |
| R2-M01 | Verified not reachable | `TestNoAuditRecordBetweenAnnouncementAndEnd` |
| R2-M02 | Verified | `TestOmissionCounterSaturates` |
| B01-R2, B02-R2 | Still closed | existing regressions and mutations |

**Cancellation, precisely.** The logical cutoff is the last `parent.Err()` check before the
`report-publishing` record. A cancellation after it does not retract the report. Separately,
nothing counts unless that record and `run-end` are durable. The window between check and
durable record is not closed.

## Local verification (linux/amd64, go1.27.4; `evidence/m1-e-r2/final/`)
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
| K-1 | `TestEmbeddedEvidenceTotalIsBounded` takes 69 s, and about 15 min under `-race`, against a 20 min CI timeout. A slower runner could time out |
| K-2 | Publishing the maximum report takes 21 s, inspecting it 10 s (redaction is re-checked on every pass, and publish now decodes) |
| K-3 | `Validate` still does not bound a finding's reference or platform-advice counts; `Publish` now rejects the resulting oversize through `Decode` |
| K-4 | The evidence fuzzer is slow, so its coverage is limited |

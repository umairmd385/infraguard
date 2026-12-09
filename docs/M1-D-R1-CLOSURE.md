# M1-D R1 closure (remediation of the independent review of 2026-12-09)

> **Superseded: all findings here are closed and M1-D is accepted (register, 2026-12-09). Historical.**
Branch `m1-d-r1/remediation`, from `dc4b929` (qualified code `39e53c1`). **M1-D is not accepted.**
Second round (R1b, after the independent re-review of `34cb523`): code candidate `fe5a729`. See the
last section; the first-round text below describes `34cb523`.
Awaiting CI on both architectures and independent re-review. Production NO-GO. Not pushed.

Each finding was reproduced with a failing test before the production code changed. Red logs:
`evidence/m1-d-r1/red-*.log`. The reviewer's four findings were all reproduced.

| Finding | Red result | Correction | Tests | Mutations |
|---|---|---|---|---|
| F01 High: abandoned checks exceed the limit | limit 1: 8 checks live at once | a slot is taken before a check starts and given back only when the check returns; waiting for a slot ends with the run | `TestAbandonedChecksKeepTheirSlot` (limits 1 and 3, live executions counted), `TestFinishedCheckFreesItsSlot` | M1DR1-SLOT-LIMIT, M1DR1-SLOT-RELEASE-ON-RETURN, M1D-CONCURRENCY (re-anchored) |
| F02 High: cancellation lost in publication | SIGINT after assembly: exit 0, `complete`; an incomplete report is never gated | a signal or run timeout also ends the run the storage watches; the store's commit-point gate now applies to every report that is not `aborted` | `TestCancellationDuringPublicationIsAborted` (SIGINT, SIGTERM, timeout, each complete and incomplete), `TestCancellationBeforeTheCommitPointOnlyAllowsAnAbortedReport` (every stage) | M1DR1-RUN-CANCEL, M1DR1-GATE-ENTRY, M1DR1-GATE-CUTOFF |
| F03 Medium: internal failure not aborted | panic gave `complete` and later checks ran | a recovered panic aborts the run; the summary treats an internal failure as aborted; exit code stays 1 | `TestInternalFailureIsAnAbortedExecution`, `TestPanicIsAnErrorAndAnInternalFailure` (expectation changed to the ADR-0008 contract) | M1DR1-INTERNAL-SUMMARY, M1DR1-INTERNAL-STOP |
| F04 Medium: storage failure seen late | failure during the last check: its PASS was believed, report `complete` | `Guard.Ended()` (closed when the run ends or storage fails) aborts the supervisor at once | `TestStorageFailureDuringTheLastActiveChecksStopsThemAtOnce` (1 and 3 checks, PASS after failure discarded, never `complete`) | M1DR1-GUARD-ENDED |

## Decisions the reviewer should confirm
- The store gate for a cancelled or failed run was `complete`-only. It is now "anything but
  `aborted`", at both places (entry, and the commit cutoff). The commit point itself, the
  durable sequence and the post-commit rule are unchanged. `ErrNotComplete` keeps its name.
- The previous test that expected later checks to run after a panic was changed to the
  ADR-0008 contract. No test or mutation was removed. Three mutations were re-anchored to the
  corrected code: M1D-ABORTED-FLAG, M1D-UNSTARTED-SKIPPED, M1E-B03-COMMITPOINT, and
  M1D-CONCURRENCY now removes both bounds (the worker count is no longer the only one).
- With every slot held by an abandoned check, later checks wait until the run ends (its
  timeout, a signal or expiry) and are then SKIPPED `cancelled`. They are not run beyond the limit.
- Signal tests wait 200 ms after delivering a signal and the timeout test waits past
  `run_timeout`; they are ordered by time, not by a hook. Authorization expiry and revocation
  share the run context and are covered by `TestAuditOfAnEndedRunIsAborted`; no separate expiry
  test was added for publication.
- Not changed: `Check()` cost (M1-Q), planner alignment, IG-M1C-F01.

## Test expectations changed by the corrected contract
- `TestPanicIsAnErrorAndAnInternalFailure` (later checks no longer run after a panic).
- `TestStorageFailureAbortsTheAudit` (the failure is seen at once: the first check is
  ERROR failed or cancelled, the rest SKIPPED cancelled or ERROR guard).
- `TestAuditExitCodesFollowTheReport`, row `panic`: the shipped-binary report is now `aborted`
  (was `incomplete`), exit code still 1. The first full run found this one; no production code
  was changed in response.

## Local qualification of the frozen candidate
All 104 mutations caught (`evidence/m1-d-r1/mutations.log`). Full `-race` run of `./internal/...`
and `./cmd/...`: every package passed except the `panic` row above; after correcting that
expectation (a test-only commit) `./cmd/...` was run again and passed. The other packages were
not re-run after that test-only commit.

## Still open
IG-M1C-F01 before M2. Planner destination alignment before operational assessment. TLS and HTTP
outcome records, trust store identification, cross-process budgets before production.

## R1b: the re-review of 34cb523 (2026-12-09)
The reviewer approved the store contract change (`!= "aborted"`, same commit cutoff and durable
sequence) and accepted F01 and F03 in principle, with two blockers and three robustness items.
Code candidate `fe5a7299102b8b8a473dbe7344534a9c5c7921d2`; documents follow it.

| Item | Reproduced? | Correction | Tests |
|---|---|---|---|
| IG-M1D-R1-01 High: cancellation forwarded asynchronously | **Not in practice**: 6 x 40 runs, one processor included, never crossed the cutoff (`red2-cli.log`). The weakness is by construction, so a deterministic red was written at the API: cancel the assessment context, nothing else, and a complete or incomplete report was still published (`red2-r101.log`) | the storage is created under the assessment context (`netguard.OpenIn`, which `audit` uses); the `AfterFunc` forwarding is removed | `TestStorageSeesTheAssessmentContextCancelledAtOnce`; the signal and timeout tests now wait on the context instead of sleeping; `TestExpiryBeforePublicationAllowsOnlyAnAbortedReport` (passed on arrival, as the reviewer expected); revocation by `TestAuditOfAnEndedRunIsAborted` |
| IG-M1D-R1-02 Medium: watcher race | Yes: with the watcher held, a PASS and a finding after the guard ended were believed and the run was not aborted (`red2-engine.log`) | the supervisor reads `Guard.Ended()` directly when accepting a result and for the final state; the watcher stays for prompt interruption and is no longer joined | `TestResultAfterTheGuardEndedIsDiscardedBeforeTheWatcherActs` (the check returns PASS at once) |
| Cancelled partial write: retry and accounting | The retry already worked; the budget kept charging the refused partial file (about 800 bytes, `red2-store-retry.log`) | a refusal at the cutoff removes the partial file and uncharges it; the run is otherwise handled as before | `TestCancelledPartialWriteAllowsAnAbortedRetryWithTrueAccounting` |
| Slot channel per run | Yes: a goroutine abandoned by an earlier run freed a slot of the next, 2 live at once | the channel is local to the run | `TestAbandonedCheckOfAnEarlierRunDoesNotFreeASlotOfThisOne` |
| Concurrent panic | Passed on arrival | none needed | `TestConcurrentPanicCancelsActiveChecksAndStopsScheduling` |
| Recheck cancellation after taking a slot | No deterministic test is possible (the window is between two statements) | the check is made after the slot is taken | none; **rests on review**. No mutation: it would survive |

Mutations: 108, all caught on `fe5a729` (`evidence/m1-d-r1/mutations2.log`). New: M1DR1B-STORE-CONTEXT,
M1DR1B-ENDED-ON-RESULT, M1DR1B-ENDED-ON-FINAL, M1DR1B-UNCHARGE; M1DR1-RUN-CANCEL now targets
`OpenIn`. Re-anchored to the corrected code, not removed: M1D-CANCEL-DISCARD, M1D-CONCURRENCY,
M1DR1-SLOT-LIMIT, M1DR1-SLOT-RELEASE-ON-RETURN, M1DR1-GUARD-ENDED, M1E-B03-COMMITPOINT.
Local `-race` of `./internal/...` and `./cmd/...` on `fe5a729`, one run, all packages passed
(`evidence/m1-d-r1/full-race2.log`). This is a single run of the exact code commit, not CI.

Not done: CI and qualify on amd64 and arm64; independent re-review. Not pushed.

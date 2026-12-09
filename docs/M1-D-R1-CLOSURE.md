# M1-D R1 closure (remediation of the independent review of 2026-12-09)
Branch `m1-d-r1/remediation`, from `dc4b929` (qualified code `39e53c1`). **M1-D is not accepted.**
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

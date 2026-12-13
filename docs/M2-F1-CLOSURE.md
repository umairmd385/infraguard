# M2-F1: final evidence integrity and foundation freeze

Branch `m2/f1-freeze` (a clean worktree), based on the reviewed `601dee6`. Production change `651c0ef`; final production candidate `c4ad896`. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** M1-Q not executed. M2-A to M2-E not started. No check implemented or registered; no networking changed. Production NO-GO.

## The shared checkout
Before any change the checkout was inventoried read-only (`evidence/workspace-inventory.txt`): another session's uncommitted changes, 28 modified and 3 new files at first, more as it went on. None was staged, committed, stashed, reverted or overwritten, and no process was touched. All work was done in a separate worktree. The freeze document records the reconciliation status (NOT_VERIFIED, outside the freeze) and the files that overlap this work (`internal/engine/supervisor.go`, `tools/boundarycheck`).

## IG-M2-P9-M01
**Question:** can the result model say that a finding returned in the finalization window came from evidence established before the soft deadline, without trusting the finding's own timestamp?
| Needed | Before | Now |
|---|---|---|
| independently validated evidence | guard evidence per handle (P11) | unchanged |
| evidence establishment time | none | the guard records when a member first completed (`Handle.ObservedAt`) |
| finding-to-evidence association | none | `Result.Support`, by finding fingerprint: a claim |
| accepted before termination | yes (acceptance point) | unchanged |
| unknown timing or provenance | kept as partial | **left out and counted as omitted** |
Smallest design: no change to `Finding` or the report; one guard map, one result field, one filter in the window path. Findings the filter drops are added to the omission count, so the report cannot look complete; if none remain the check is `ERROR timeout`. Evidence times a check or finding states are never read. Precedence of the end of the run, expiry, cancellation and distrust is unchanged (a supported window result still yields at the acceptance point; earlier commits stay). Results in time are judged as before.
**Not established:** that the named evidence supports the finding; that is the check's claim and part of its implementation review. So the item is proposed **CONDITIONALLY_ACCEPTED**, not closed; the reviewer may instead require per-finding evidence.

## Production changes
`netguard/observe.go`, `netguard/guard.go`: `doneAt`, `Handle.ObservedAt`. `engine/check.go`: `Result.Support`. `engine/supervisor.go`: `supported`, the window filter, the omitted count. Nothing else.

## Existing tests and controls
`TestResultsAroundTheCheckDeadline` (F0): its window finding now names its evidence (invariant kept: a returned finding is kept as partial). `TestNoResultIsAcceptedPastTheHandlesDeadline` (F0-R1): its result is now supported, so the deadline alone refuses it (without this the new rule hid the control). `R1F0-OMITTED` retargeted to the changed line. No control deleted.

## Executed (go1.27.4 linux/amd64), clean checkout of `c4ad896` (`evidence/final2/`)
build, vet, gofmt, `diff --check`, `mod verify`; engine, cli, command, boundary checker, planner, store with `-race`; findings schema, trust, decode, report and observation tests; the window and acceptance tests 5 times with `-race`; netguard `-race` in the no-egress fixture, 124 passed, 0 failed, 4 gated skips; release boundary and shipped-command zero-packet (binary sha256 `bda0ea318837463b036f0aa0d0817db7a5188e9975cc13af05d89185569f3a69`); **44 mutations** (F0, F0-R1, F1 and the observation file): **44 CAUGHT**, one run.
First run, on `651c0ef` (`evidence/final/mutations-first-6-not-caught.log`): 38 of 44: the deadline control was hidden by the new rule, one control was hidden by another outcome, three mutants did not compile, and the "first completion" case was never exercised. Red first (`evidence/red/`): the window test and the guard-time test failed against stubs; the two control tests passed as expected.

## Not rerun (inherited, not claimed)
`make test`; the full manifest (364 entries); other netguard mutations; packet capture; fuzzing; storage and shutdown qualification; findings tests outside the filter above.

## Freeze
`docs/M2-FOUNDATION-FREEZE.md`; the gate and status are updated. Remaining items are implementation-specific and stay visible, not new foundation work.

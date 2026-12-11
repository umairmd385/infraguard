# M2-P6: run locking, with the P5 parser correction

Branch `m2/p1-destination-policy`. Reviewed baseline: `664c266`. P5 correction: `a90b13b`. P6: `b5c07de`; `98ed6b8` fixes one mutation manifest entry. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P7 not started. No check implemented or wired; nothing assessed. Production NO-GO.

## P5 correction (`a90b13b`)
- **IG-M2-P5-M01.** A line containing `-----` inside an open certificate block now refuses the bundle, and the decoded block type must be `CERTIFICATE`. Red first on `664c266` (`evidence/p5-fix/red.log`): four of seven malformed bundles were accepted. One new control, `P5-NESTED-BLOCK`; it and the five other parser and report-source controls are CAUGHT. The block-type check has no control of its own: with exact begin and end lines it cannot be reached.
- **IG-M2-P5-L01.** The exported slice is replaced by `findings.ValidTrustSource`; `P5-REPORT-SOURCE` retargeted to the new call.
- **IG-M2-P5-L02.** Not changed. Other distributions stay unqualified (M1-Q).

## P6 design
`store.Create` takes `flock(LOCK_EX|LOCK_NB)` on the report directory after it has passed the path, ownership, mode and filesystem checks, through the same descriptor the run then writes with, and before the run directory is created. `release` closes that descriptor last, after publication.

**Choice to review: the directory is locked, not a lock file in it.** The requirement preferred a persistent lock file. The directory is already the persistent, verified object; locking it leaves no entry that can be unlinked or replaced under a holder (an operator's `rm .lock` would let a second run lock a new inode), nothing further to validate, and no check between validation and use. Replacing the directory itself still gives a new inode, which a lock file would not prevent either.

`netguard.open` creates storage before anything touches the network, so a refused run has no guard. Errors: `store.ErrLocked`, `store.ErrLock` (any other failure; no fallback). Non-Linux storage already refuses. Behaviour and its limits: `docs/FINDINGS-SCHEMA.md`, "Storage". It is not global exclusion or a cross-process target budget.

## Evidence for P6 (go1.27.4 linux/amd64, ext4)
| Requirement | Test |
|---|---|
| second run refused, leaving nothing; held through publication | `TestOneRunPerReportDirectory` |
| held while cancelled, until closed | `TestCancelledRunKeepsTheLockUntilClosed` |
| real processes; killed holder leaves no stale lock | `TestAnotherProcessHoldsTheDirectory` |
| concurrent acquisition | `TestOnlyOneOfManyConcurrentRunsGetsTheDirectory` |
| other directories independent | `TestDifferentReportDirectoriesAreIndependent` |
| failed creation releases; lock failure refuses | `TestFailedCreationReleasesTheLock`, `TestLockFailureRefusesTheRun` |
| unsafe directory refused before locking | `TestAnUnsafeReportDirectoryIsRefusedBeforeLocking` |
| no guard, so no network, without the lock | `TestNoGuardWhileAnotherRunHoldsTheDirectory` |

On a clean checkout of `b5c07de` (`evidence/final/`):
- build, vet, `mod verify`, gofmt, `diff --check`.
- store (with the real filesystem and cross-process options), engine, cli, command with `-race`; findings report and decode tests; lock tests five times with `-race`.
- netguard `-race` in the no-egress fixture: 103 passed, 0 failed, 4 gated skips; boundary checker.
- release boundary and shipped-command zero-packet: pass; binary sha256 `a8cd7531cf031b514f5828b465d91b44f6026113d19fab8a4793eaa4331e1534`.
- mutations touching the change: 17 selected, 16 CAUGHT, 1 `SOURCE_MISMATCH`; that entry, corrected in `98ed6b8`, CAUGHT. No single 17/17 run.

Red first (`evidence/red/`): without the lock call, five store tests and the netguard test failed. `TestFailedCreationReleasesTheLock`, `TestDifferentReportDirectoriesAreIndependent` and the unsafe-directory test pass with or without it.

## Disclosures
- **Three existing tests changed**, because they held two live runs in one directory, which is now refused. `TestCloseCleansOnlyItsOwnTemporaries`: the other run is one whose descriptors are gone, leaving its temporaries. `TestExistingRunAndConcurrentRuns`: the identifier collision is shown against a dead run, and concurrent runs have a directory each. `TestBudgetsStopOrMarkTheRun`: each run is closed before the next. Their assertions about outcomes are unchanged.
- The first attempt at the affected tests used a filter that did not exclude a slow findings test, which hit the 10-minute limit (`affected-first-timeout.log`); it is unrelated to this change. Findings was then run with the named filter above.

## Residual risk
- `flock` is advisory: it stops InfraGuard runs, not other programs writing there.
- The directory's owner or root can rename it away and make another; the two runs then hold different locks, each writing to its own directory.
- Any process able to open the directory can hold the lock and so block runs; only the owner and root can, with mode 0700.
- Only ext-family filesystems are accepted, as before.

## Inherited, not rerun for these commits
From P5 (`59ee836`): `make test`, the full manifest (230), netguard 20-times repetition, packet capture, ledger and cancellation qualification, isolation and runner self-tests. **None of these is claimed for this candidate.** The manifest now has 235 entries.

## Carried to M1-Q
Hosted CI; arm64; other distributions; full manifest; extended fuzzing; vulnerability assessment; storage and shutdown qualification; CI timeout measurement; integrated release qualification; shared cross-process budgets (production gate).

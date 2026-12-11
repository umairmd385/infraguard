# M2-P9-R1: observation verification, execution completeness and scope integrity

Branch `m2/p1-destination-policy`. Reviewed baseline: `3572639` (P9 as submitted). Fix `126f8bd`; final candidate `e7495e7` (one test). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P10 not started; P11 not implemented. No check implemented or registered. Production NO-GO.

## Corrections
| Finding | Change | Test |
|---|---|---|
| H01 | `observed` requires `Scope.Verified`; otherwise `reported`, which completes nothing; an unverified PASS is `UNKNOWN unverified` | `TestAReportedObservationIsNotAVerifiedOne` |
| H02 | any partial result makes execution `incomplete` (ADR-0008 clarification); complete UNKNOWN does not | `TestPartialIsIncompleteExecutionAndInconclusiveIsNot` |
| M01 | no code change; blocking prerequisite recorded | `TestOnlyAResultReturnedInTimeIsAccepted` (passed before and after) |
| M02 | contradictory scopes refused; `endpoint_coverage` is never "all" | `TestContradictoryScopesAreRefused`, `TestNoResultClaimsFullEndpointCoverage` |
| M03 | report validation matches the above | `TestReportRefusesStrongerClaimsThanItsObservations` |

## Changes to existing tests
Fixtures that stand for completed checks now supply a verifier and `endpoint_coverage`; legacy fixtures carry neither; one partial fixture states `incomplete` execution; the unapproved-sampling case sets a matching endpoint statement so only the sampling rule refuses it. No assertion removed.

## Executed on `e7495e7` (go1.27.4 linux/amd64, `evidence/final/`)
build, vet, `mod verify`, gofmt, `diff --check`; planner, engine, cli, command, store, boundary checker with `-race`; findings schema, trust, decode, report and legacy tests; netguard `-race` in the no-egress fixture (105 passed, 0 failed, 4 gated skips); release boundary and shipped-command zero-packet (binary sha256 `04159e48716e49acaaaeb347f088aacb9e7080d5157a85d1022d20878c610067`); the 72 mutations on `engine`, report and observation validation and `cli/audit.go` (9 new): **72 CAUGHT**, one run.

Earlier on `126f8bd`: 71 of 72, `P9-SAMPLING` surviving because the new endpoint rule refused that input first (`evidence/mutations-first.log`). Three older controls were retargeted to changed lines. Red first (`evidence/red/`): four engine tests and the report test failed.

## Not rerun
`make test`, the full manifest (296), netguard mutations (no netguard production change), other findings tests, packet capture, repetitions, fuzzing, storage and shutdown qualification. **Not claimed for this candidate.**

## Unresolved prerequisites
- **Before any native check is registered:** IG-M2-P9-M01 (keeping confirmed findings across a deadline), IG-M2-P8-L02 and L03.
- **P11:** per-member observation evidence; authoritative endpoint population; absent family versus failed lookup. Until then no network observation can be conclusive.
- IG-M2-P4-L02 (the ledger records a caller deadline as `cancelled`) is unchanged.

## For the reviewer
- `Scope.Verified` is trusted code from the wiring. Nothing checks that a verifier is sound; no production build has one.
- The ADR-0008 clarification changes the exit of a run with a partial optional check from 0 to 4.

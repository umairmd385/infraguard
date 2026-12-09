# Pre-M2 hardening closure (IG-M1C-F01 and IG-M1D-F05)

> **Superseded: IG-M1C-F01 and IG-M1D-F05 are closed and accepted (register, 2026-12-09). Historical; the code candidate is `a5fb7da`.**
Branch `pre-m2/hardening`, on `175cf9f` (M1-D R1b, code `fe5a729`). Code candidate
`a5fb7da0d19f53179074b8cfde7245f56d2d87bc` (second round, after the review of `2ffcb66`). **Not pushed. No CI. Not independently reviewed.** M1-D itself is
still pending its final acceptance. M2 is not started. Production NO-GO.

| Item | Reproduced | Correction | Tests | Mutations |
|---|---|---|---|---|
| IG-M1C-F01 (low): expiry not always accounted for | Yes (`red3-f01.log`): expiry during the intent audit and after the action gave no "expired" record and left the handle unmarked | `authority` is the single expiry decision: it marks the handle failed and records `blocked expired`; `mayAct` calls it, so the gap between its two checks no longer exists | `TestExpiryAtEachBoundaryIsRefusedRecordedAndFailsTheCheck` (intent audit, after the action, before a send) | PREM2-EXPIRY-RECORD, PREM2-EXPIRY-FAILS-CHECK |
| IG-M1D-F05 (medium): `OpenIn` trusted its caller's context | Yes (`red3-f05.log`): a guard opened on an unrelated context published a complete report after the run's authorization ended | `OpenIn` takes an `Assessment`, made only by `Begin(run, timeout)` from the run's own context; nil or zero values are refused with `ErrAssessment`. `audit` uses it | `TestAssessmentKeepsTheRunLifecycleAndRefusesAnythingElse` (negative: nil, zero) and the earlier publication tests on the new API | PREM2-ASSESSMENT-DERIVES-FROM-RUN, PREM2-ASSESSMENT-NOT-FORGED |

Notes
- Gap: the old window between `mayAct`'s two checks cannot be hit by a deterministic test; the fix removes it by structure.
- A Go package cannot make a type unforgeable against code in the same package; `Assessment` fields are unexported, so other packages cannot build one. Code inside `netguard` still can.
- The refusal record for expiry via `use` keeps its operation name (unchanged since M1-C); the new paths use `expired`.
- `M1DR1-RUN-CANCEL` was re-anchored to the new call. No mutation was removed.

## Local qualification of the frozen candidate
112 of 112 mutations caught (`mutations3.log`, `mutation-results3`). One local `-race` run of
`./internal/...` and `./cmd/...` on `2ffcb66`: all 15 packages passed (`full-race3.log`). Not CI.

## Still open
M1-D final acceptance (independent). Planner destination alignment (before operational assessment). TLS and HTTP
outcome records, trust store identification, cross-process budgets (before production). M1-Q items.

## Second round: review of 2ffcb66 (2026-12-09)
Independent review: IG-M1D-F05 accepted and closed. IG-M1C-F01 had one remaining low-severity issue: `mayAct`
and `perform` evaluated `authority` before the contexts, so a deadline reported by a context between the two
could be returned without the expired record and without failing the check. Not an unauthorised-traffic path.
- Reproduced (`red4-f01-order.log`): a context whose `Err()` finds the deadline passed made all three places (before
  a send, before the action, after the action) return the deadline with no record and the handle unfailed.
- Correction: the contexts are read first and the handle's expiry decision is made last, in all three places. A
  deadline from the handle's own context therefore always meets an expired handle. The gap between the last check and
  the system call remains and is not claimed to be closed.
- Test: `TestDeadlineSeenBeforeTheExpiryDecisionIsStillAccountedFor`.
- Mutations: PREM2R2-ORDER-SEND, PREM2R2-ORDER-ACTION, PREM2R2-ORDER-LATE. Re-anchored to the new text:
  M1C-LATE-RESULT, M1CR1-AUTHORITY, M1CR2-OPERATION-CONTEXT. Per the reviewer, only the mutations on
  `internal/netguard/guard.go` and `PREM2*` were run (21; 115 are in the catalogue). All caught; one re-anchor
  needed a second try after a compile error in its mutated text (`mutations4-subset.log`, `mutations4-fixup.log`).
- Targeted: `-race` on netguard, engine, cli, store passed; `targeted-regression.sh` passed at `a5fb7da` on amd64.
  The earlier 112/112 mutation run and the full `-race` run remain evidence for `2ffcb66` only; they were not repeated.
- Still open at this point: the final pre-M2 acceptance decision; remote CI run IDs for the exact SHA.

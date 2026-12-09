# Pre-M2 hardening closure (IG-M1C-F01 and IG-M1D-F05)
Branch `pre-m2/hardening`, on `175cf9f` (M1-D R1b, code `fe5a729`). Code candidate
`2ffcb66aca3655a7fb4e59ca339600924eb2f68a`. **Not pushed. No CI. Not independently reviewed.** M1-D itself is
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

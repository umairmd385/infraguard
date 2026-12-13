# M2-F0-R1: final foundation remediation

Branch `m2/p1-destination-policy`. Reviewed baseline: `75b212b` (F0 documentation). Production changes `b55d062` and `9a0d3da`; final candidate `9a0d3da`. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** M1-Q not executed. M2-A to M2-E not started. No check implemented, registered or wired. No network capability changed. Production NO-GO.

## Findings
| Finding | Classification | Outcome |
|---|---|---|
| IG-M2-F0-R1-H01 result acceptance boundary | confirmed defect | corrected: one acceptance point (`Supervisor.commit`) reads termination again under the run's lock; a rejected result commits no finding and no omission count; earlier findings untouched. Not atomic, and said so (`docs/RESULT-CONTRACT.md`) |
| IG-M2-F0-R1-M01 deadline semantics | specification | four things kept apart (accepted before termination; returned in the finalization window; shown to come from pre-deadline evidence; after the hard deadline). The third is **not implemented**, so IG-M2-P9-M01 stays OPEN_BLOCKING |
| (found while writing M01) the hard deadline began after the handle was issued | confirmed defect, minor | both deadlines now reckoned from a time taken before issue: the window cannot outlast the handle's authorization |
| IG-M2-F0-R1-M02 scope limits | confirmed gap, plus documented limit | non-applicability now needs **exactly** its own observations (`findings.NABasis`): an unrelated absence, another name's, one required member, extras or a repeat are refused. The remaining dependency (a matching population does not show the procedure scope is complete) is documented and stays with implementation review |

## Production changes
`engine/supervisor.go`: `validate`, `terminated`, `commit`; deadlines from a pre-issue time; exact basis. `findings/observation.go`: `NABasis`. Nothing in `netguard`, `cli`, destinations, authorisation, limits, trust, locking or reports' schema.

## Existing tests and controls
No test changed beyond helper fields. Three controls on lines that became early exits (`M1D-TIMEOUT-DISCARD`, `M1D-FAILED-HANDLE`, `M1DR1B-ENDED-ON-RESULT`) and three from F0 and P11 were **retargeted to the acceptance point with the same invariants, not deleted**: mutating the early exit alone is now equivalent, because the point reads the same conditions; the earlier tests still run and still pass. `P11-NA-BASIS` now mutates the supervisor's exact-basis rule; the older rule in `scope.go` has no control of its own (a second layer refuses the same inputs). A first attempt to drop controls instead of retargeting was refused by the harness's permission check and was not run.

## Executed (go1.27.4 linux/amd64), clean checkout of `9a0d3da` (`evidence/final2/`)
build, vet, gofmt, `diff --check`, `mod verify`; engine, cli, command, boundary checker, planner, store with `-race`; findings schema, trust, decode, report and observation tests; the acceptance, deadline and basis tests 5 times with `-race`; netguard `-race` in the no-egress fixture, 123 passed, 0 failed, 4 gated skips; release boundary and shipped-command zero-packet (binary sha256 `1aeda62ef03375c9c659d86ffa396539ea02e4ce933a57dded3b4ef8455fcb4d`); **69 mutations** (F0, F0-R1 and the engine controls): **69 CAUGHT**, one run.
Earlier runs: on `b55d062` (`evidence/final/mutations-first-4-not-caught.log`) 63 of 67 (two controls masked by the new point, one by a second layer, one mutant that did not compile); on `86cc314` 66 of 67 (the basis control; **that log was not kept**); on `6bc8e1e` 67 of 67 (`evidence/final-previous-6bc8e1e/`), before the deadline change added two tests and two controls.
Red first (`evidence/red/`): three tests failed against the code at `75b212b`; the two control tests, the exact-basis duplicate case and both deadline tests were written after.

## Not rerun (inherited, not claimed)
`make test`; the full manifest (356 entries); other netguard mutations; packet capture; fuzzing; storage and shutdown qualification; findings tests outside the filter above.

## Remaining, by significance
- **Confirmed blocking:** IG-M2-P9-M01 (the stronger historical-evidence guarantee); IG-M2-P8-L03 per implementation; P11-E1 (wiring); D-1 (owner).
- **Conditional acceptance:** IG-M2-P9-H01, IG-M2-P9-M02, IG-M2-P8-L02.
- **Implementation review:** each check's delegation, its context handling and its scope.
- **M1-Q:** everything in `docs/M1-Q-QUALIFICATION-CHECKLIST.md`, including a review of controls on early exits (17a).
- **Documented residual:** the audit-record limits; no provenance beyond the question of a shared answer.

# M2-F0: foundation closure and pre-registration review

Branch `m2/p1-destination-policy`. Reviewed baseline: `64f91f0` (P11 documentation). Production changes `7cd284d`; final candidate `59f5bd0`. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** M1-Q not executed. M2-A to M2-E not started. No check implemented, registered or wired; no live traffic. Production NO-GO.

Gate: `docs/M2-PRE-REGISTRATION-GATE.md`. M1-Q plan: `docs/M1-Q-QUALIFICATION-CHECKLIST.md`.

## Findings and what was done
| Finding | Outcome |
|---|---|
| F0-H01 trusted wiring | `PopulationKnown` is now only a claim: `all` needs the guard's `Population` to list exactly the endpoints the members name. `Scope.Verified` cannot verify `dns:`, `tls:` or `http:` members. Wiring itself remains unreviewed and open |
| F0-H02 report assurance | documented four levels (`docs/FINDINGS-SCHEMA.md`); no schema change |
| F0-M01 deadline (IG-M2-P9-M01) | bounded design implemented: soft and hard deadline; a returned FAIL or WARNING with findings is kept as partial; nothing later; precedence of run end unchanged. **Mechanism unreviewed, so the item stays OPEN_BLOCKING** |
| F0-M02 registry (IG-M2-P8-L02) | `Supervisor.Registry`; both sources refused; boundary rule on production use of `Checks` |
| F0-M03 delegation (IG-M2-P8-L03) | review procedure documented; **open** |
| F0-L01 terminology (IG-M2-P4-L02) | a caller's deadline recorded `timeout`; what records can and cannot tell apart is tabulated (`docs/SAFETY-CONTRACT.md`) |

## Production changes
`engine/supervisor.go`, `engine/scope.go`: population check, network members, soft and hard deadlines, registry source. `netguard/guard.go`, `netguard/action.go`: the cause of a caller's end is kept, and a deadline is classified `timeout`. `cli/audit.go`: registry only; fixtures set checks through `checksFor`. `tools/boundarycheck/placement.go`: the registry rule. No change to destinations, authorisation, rates, limits, protocols, trust, locking or what is sent.

## Existing tests changed, and why
- P9 `TestLateResultsAreNotBelieved` and P9-R1 `TestOnlyAResultReturnedInTimeIsAccepted`: a check that returns right after its context ends is now inside the new window and is kept; the "late" case now returns after the hard deadline too. Invariant kept: nothing arrives after authority ends.
- P11 `TestOnlyTheGuardsEvidenceVerifiesAClaim` ("local inputs, nothing seen") and the engine integration test (`dns:` members are not endpoints, so `unverified`): follow the new rules.
- P11 `TestEndpointCoverageNeedsAKnownPopulation` gives the supervisor the guard's list.
- P4 `TestSilenceAndCancellationAreInconclusive`: a caller's deadline is expected as `tls:timeout`, a cancellation as `tls:cancelled`.
- `cli` tests set the fixture checks through the new `checksFor` signature.
- Four mutation entries retargeted to moved lines (same invariants).

## Executed (go1.27.4 linux/amd64), clean checkout of `59f5bd0` (`evidence/final2/`)
build, vet, gofmt, `diff --check`; engine, cli, command, boundary checker with `-race`; netguard `-race` in the no-egress fixture, 123 passed, 0 failed, 4 gated skips; release boundary and shipped-command zero-packet (binary sha256 `b56579bdb860efd50a19d4d196751e1b2ce7c0ceebffa9f1d32f45680d0ac9ed`); **82 mutations** (F0 and the engine, scope, placement, action and registry controls): **82 CAUGHT**, one run.
On `1119dd6` (`evidence/final/`; production code identical): planner, store, findings report and observation tests; `mod verify`; the deadline tests 5 times with `-race`.

## Failed or incomplete along the way
First run: 77 of 82 (`evidence/final/mutations-first-5-not-caught.log`): two controls were masked by a second layer (the count check beside the membership check, the soft deadline beside the hard one), one was equivalent in outcome, and two did not compile. Cases where only one layer can refuse were added, and the controls made precise. Red first (`evidence/red/`): 5 of 5 engine tests, the checker rule test and the P4 classification test failed.

## Foundation review (P1 to P11)
Source spot-checks: `InsecureSkipVerify` only in the two handshake-only paths; no production use of `unsafe`, `os/exec` or `plugin`; networking only in `netguard`; the only environment reads are the refused trust variables; the checker passes. Documents reviewed for contradictions between milestones:
- RESULT-CONTRACT said a check deadline discards everything: corrected.
- CHECK-REGISTRY described the fixture hook as supplying checks to the supervisor: corrected.
- The plan's budget section (4.4) speaks of per-check operation counts; P10 counts per run. Per-check counts would need a new record; recorded, not changed.
- The M2-A to M2-E sections of the plan are consistent with the foundation: `tls.protocols` and `http.response` use `first-address`, `tls.certificate` `first-four-addresses`; `dns.zone` non-applicability needs observed absence (`NotApplicableBasis`); `no_mx` is not used; `dns.resolution` reports a blocked destination as `ERROR blocked`. The `dns.resolution` row still says "Uses P11" in the future tense.
No refactoring of accepted components.

## Not rerun (inherited, not claimed)
`make test`; the full manifest (346 entries); other netguard mutations; packet capture; fuzzing; storage and shutdown qualification; findings tests outside the filter above.

## Bundle verification
The incremental bundle was verified against a repository holding only the history up to `64f91f0` (`evidence/bundle-verify.log`).

## Unresolved
See the gate. Blocking: IG-M2-P9-M01 (review), IG-M2-P8-L03, the wiring, D-1, per-check registration.

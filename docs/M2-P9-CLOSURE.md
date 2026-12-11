# M2-P9: mixed results, partial coverage and observation completeness

Branch `m2/p1-destination-policy`. Reviewed baseline: `d86d788`. Implementation `39eb1aa`; test and control corrections `adb1a14`, `f886ebb` (the latter also removes one duplicated line of production code). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P10 not started. No check implemented or registered; nothing assessed. Production NO-GO.

Contract: `docs/RESULT-CONTRACT.md`. Schema 1.2: `docs/FINDINGS-SCHEMA.md`.

## Production changes
- `findings`: observation types and closed sets (`observation.go`); schema 1.2 validation and legacy reading (`report.go`).
- `engine`: `Scope`, `Supervisor.Expect`, grading; partial results not conclusive; registry refuses every nil kind (IG-M2-P8-L01).
- `netguard`: `Handle.Unfinished`, noted by `perform`, `reachable` and `Addresses`. No change to what is permitted or sent.
- `cli`: `audit` passes an `expectFor` that returns nothing; the fixture build sets it. `tools/boundarycheck` treats it as a fourth inert hook.

## Test-only changes
New: `engine/observation_test.go`, `findings/observation_test.go`, `netguard/unfinished_test.go`, `TestNamedNilValuesAreRefused`.
Existing tests changed because a verdict now needs a scope and observations, none removed:
- check fakes and report fixtures gained one observation, and their supervisors a one-member scope;
- non-applicability fixtures use `asset_kind` for `no_mx`, with the reason established in the scope;
- `TestEverySummaryIsAValidReport` now supplies a finding behind each FAIL and WARNING, which 1.2 requires;
- the maximum-sized report test carries 16 observations on each of 30,000 checks;
- schema strings moved to 1.2.

## Tests executed (go1.27.4 linux/amd64)
On `f886ebb` (`evidence/final2/`): build, vet, gofmt, `diff --check`; engine, cli, command with `-race`; findings schema, trust, decode, report and legacy tests; release boundary and shipped-command zero-packet (binary sha256 `2ea338867341bc1deb2cab29e8f9b67e8c59f21bb83ab9042eb0898f8f02e984`); 65 mutations on `engine`, report validation, audit and P9: **65 CAUGHT**; the 40 earlier mutations on `guard.go` and `resolve.go`: **40 CAUGHT**.
On `adb1a14` (`evidence/final/`; netguard, planner, store and checker sources identical to `f886ebb`): netguard `-race` in the no-egress fixture, 105 passed, 0 failed, 4 gated skips; planner, store, checker with `-race`; `mod verify`.

## Failures along the way
- The first mutation run, on `adb1a14`, had 3 of 65 not caught (`evidence/final/mutations-first-3-not-caught.log`): `P5-LEGACY` and `M1D-NA-LISTED` survived because the new rules refused those inputs first (the legacy test now strips observation fields; the duplicate applicability check was removed and that control retargeted), and `P9-UNEXPECTED` did not compile.
- `M1D-REASON-LIST` and `P5-REPORT-SOURCE` were retargeted to changed lines, same invariants.
- Red first (`evidence/red/`): the contract tests failed against stubs. `TestPartialMandatoryCheckForcesInsufficientCoverage`, `TestARefusedDestinationMarksItsHandle` and the mutation controls were written after.

## Not rerun (inherited, not claimed for this candidate)
`make test`; the full manifest (287 entries), including earlier netguard mutations outside `guard.go` and `resolve.go`; findings tests outside the filter above; packet capture; repetitions; ledger, cancellation, storage and shutdown qualification; fuzzing.

## Decisions for the reviewer
1. **A partial optional check does not make execution `incomplete`.** Within the ratio, a run can report `no_findings` and exit 0 with an optional check partial, as it already can with an optional UNKNOWN. The report shows it. Changing this changes ADR-0008.
2. **A check's own deadline discards its findings** (`ERROR timeout`), as do a refused handle and the end of the run. A check must bound each observation inside its deadline to keep what it confirmed.
3. A PASS contradicting its scope is `ERROR invalid_result`; without any scope it is `UNKNOWN`.
4. `no_mx` is no longer a reason in new reports.
5. IG-M2-P4-L02: observation reasons and check states now separate check deadline from run end; the guard's ledger still records a caller deadline as `cancelled`. Accept, or schedule before wiring.

## Known limitations
- `observed` is the check's word; a check that performs no operation and claims it is not detected.
- The supervisor cannot confirm that a sampled scope matches the endpoints that exist; that depends on whoever supplies it (P11).
- An address lookup with no address marks the handle, so a legitimately absent family reads as partial until P11.

## Follow-ups open
IG-M2-P8-L02 and L03 (before production wiring); IG-M2-P3R1-L02 is enforced here through the handle mark, for the reviewer to close; M1-Q items as before.

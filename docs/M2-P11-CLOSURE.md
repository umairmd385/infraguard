# M2-P11: resolution observation API and observation evidence

Branch `m2/p1-destination-policy`. Reviewed baseline: `6733da2` (P10 as submitted). Implementation `74f5ce2`; final candidate `d58941b`. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** No later milestone started. No check implemented or registered; no live DNS; shipped `audit` unchanged. Production NO-GO.

Contract: `docs/RESOLUTION-OBSERVATION.md`. Status of the whole foundation: `docs/M2-FOUNDATION-STATUS.md`.

## What changed
**Production**
- `netguard/observe.go` (new): `Resolve` (typed result, absence separate from failure, blocked addresses reported and recorded); `Handle.Observed` (what completed, by member, outcome); `Population` (known only from both families, permitted).
- `netguard`: `Query`, `Handshake`, `HandshakeAt`, `Get` leave evidence on success only; `Addresses` is now a wrapper over `Resolve` with the same refusals.
- `engine`: a claimed member is verified by the guard's evidence or by validated local input, never by the claim; `all` endpoint coverage needs a known population; non-applicability resting on an observation needs guard-evidenced absence.
- `findings`: `endpoint_coverage` accepts `all` under the rules above; `NeedsObservation`.
- `tools/boundarycheck`: `Resolve` is a method a check may call; `Population` one no check interface may declare; `Resolution` and `Family` are nameable.

**Test-only**: `observe_test.go`, `engine/r11_test.go`, `findings/r11_test.go`, a real-guard integration test with a local responder in the engine fixture.

## Existing tests changed
- P9-R1 `TestReportRefusesStrongerClaimsThanItsObservations`: its "full coverage" case set `all` on a valid result, which is now legitimate. It now sets `all` on a sampled result; refusal of sampled, partial, untested and reported `all` is asserted in the new report test. Invariant kept: no report claims more than its evidence.
- The engine fixture `open()` can answer queries when told to; default unchanged.
- Mutation entries retargeted to moved code, same invariants: `M1C-DNS-DESTINATION`, `M1D-NA-LISTED`, `P4-UNKNOWN`, `P9-NA-SUPPORT`, `R1P9-VERIFY`, `R1P9-REPORT-ENDPOINTS`.

## Invariants preserved
Authorisation, destination refusal, audit and fail-stop (an unrecordable `blocked` record returns no resolution), run isolation, accounting, partial-never-conclusive, trust identity, report limits and legacy reading all unchanged; their tests ran (below). No new transport, trust override or network operation.

## Executed (go1.27.4 linux/amd64), clean checkout of `d58941b` (`evidence/final2/`)
build, vet, gofmt, `diff --check`, `mod verify`; engine, cli, command, store, planner, boundary checker with `-race`; findings schema, trust, decode, report, legacy, observation tests; netguard `-race` in the no-egress fixture, 123 passed, 0 failed, 4 gated skips; the new netguard tests 5 times with `-race`; release boundary and shipped-command zero-packet (binary sha256 `ca7a02b14d154731b01466882b996acfde91f7686f98b6a50ab97c28c7f9df28`); **66 mutations** (P9 to P11, the retargeted ones, the observation files): **66 CAUGHT**, one run.

## Failed or incomplete along the way
- First candidate (`74f5ce2`, `evidence/final/`): `TestEveryGuardMethodIsClassified` failed, correctly, until the new guard methods were classified; of 68 mutations 62 were caught: three of my mutants did not compile, one survived because its fixture failed earlier for another reason (the alias reply was refused by the reply checks, so the alias rule was never reached), and two were equivalent (`P11-POP-EMPTY`, `P11-NA-EVIDENCE`: the rules they remove are covered by the next condition) and were dropped.
- Red first (`evidence/red/`): all seven netguard tests, all three supervisor tests and both report tests failed against stubs. `TestTLSAndHTTPOperationsLeaveEvidenceWhenTheyComplete`, the real-guard test and the mutation controls were written after the implementation.

## Not rerun (inherited, not claimed)
`make test`; the full manifest (330 entries); other netguard mutations; packet capture; repetitions beyond 5; fuzzing; ledger, cancellation, storage and shutdown qualification; findings tests outside the filter above.

## Architectural limitations
See `docs/RESOLUTION-OBSERVATION.md`, "What this does not establish". In short: the supervisor cannot verify that future wiring builds scopes from guard evidence; population comes from answers kept for the run; evidence is not in the report.

## Findings proposed for closure
IG-M2-P9-H01 and IG-M2-P9-M02, on the guard side only, conditional on the wiring review above. Not closed: IG-M2-P9-M01, IG-M2-P8-L02 and L03, IG-M2-P4-L02, the P10 follow-ups, IG-M2-P5-L02, IG-M2-P7-L01.

## Prerequisites before native check registration
IG-M2-P9-M01; IG-M2-P8-L02 and L03; wiring built from guard evidence; owner authorisation (D-1); M1-Q.

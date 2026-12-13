# M2 pre-registration security gate

Nothing in this gate registers, enables or authorises a check. It lists what must hold
before the first native check is registered, and says plainly which of it does.
Statuses are this repository's own assessment, **proposed** until the independent
reviewer confirms them: `CLOSED`, `CONDITIONALLY_ACCEPTED`, `OPEN_BLOCKING`,
`OPEN_NONBLOCKING`, `DEFERRED_M1Q`, `NOT_VERIFIED`. A blocking item is never
reclassified by an implementation that has not been reviewed.

## 1. Prerequisites
| ID | Invariant required | Status | Evidence | Remaining limitation | Acceptance criteria | Review | Owner |
|---|---|---|---|---|---|---|---|
| IG-M2-P9-H01 | A check cannot certify its own completeness | CONDITIONALLY_ACCEPTED | guard-recorded evidence (`Handle.Observed`); a claim without it is `reported`; local validation cannot support `dns:`, `tls:` or `http:` members (F0) | the wiring that will build scopes does not exist; the supervisor cannot check that it uses guard evidence | wiring reviewed: every network member of `Expected` is a guard member name and nothing else is | yes | no |
| IG-M2-P9-M01 | Findings confirmed before a deadline are not lost; nothing arrives after authority ends | OPEN_BLOCKING | F0 mechanism: a check's own deadline is soft, the supervisor waits to the hard one and keeps a returned FAIL or WARNING with its findings as a partial result; nothing after the hard deadline or the end of the run; synthetic tests and 5 repetitions | unreviewed mechanism; a check that ignores its context, or does not bound each observation, still loses everything | reviewer accepts the soft and hard deadline design; each check's implementation review shows it honours its context | yes | no |
| IG-M2-P9-M02 | Unknown population stays unknown; sampled is not complete | CONDITIONALLY_ACCEPTED | `all` needs `PopulationKnown` **and** the guard's `Population` listing exactly the endpoints the members name (F0); `sampled` and `unverified` otherwise | `PopulationKnown` is still set by wiring; population comes from answers kept for the run | wiring reviewed as for H01 | yes | no |
| IG-M2-P8-L02 | Production checks reach the supervisor only through the validated registry | CONDITIONALLY_ACCEPTED | `Supervisor.Registry`; both sources refused; the checker refuses production code that sets `Checks` by literal or assignment (F0) | `Checks` remains an exported field for fixtures; the rule is syntactic | reviewer accepts the rule; no production file other than the approved fixture file mentions `Checks` as a supervisor input | yes | no |
| IG-M2-P8-L03 | A check cannot delegate security-sensitive behaviour across the capability boundary | OPEN_BLOCKING | capability and placement rules (P7, P8); `docs/CHECK-BOUNDARY.md` | package names, concrete types and imports cannot show delegation through values and callbacks | for each check, an independent implementation review of every function value, interface value and goroutine that crosses into or out of it | yes, per check | no |
| IG-M2-P4-L02 | Audit terms claim only distinctions the records can make | CONDITIONALLY_ACCEPTED | a caller's deadline is recorded `timeout` (F0); `docs/SAFETY-CONTRACT.md` states what each record can and cannot distinguish | DNS cancellation is recorded `failed`; expiry, revocation and cancellation are all `cancelled` though their causes exist | reviewer accepts the stated limits, or asks for finer records before wiring | yes | no |
| P11-E1 | Scopes are built from guard evidence | OPEN_BLOCKING | the guard side exists (P11) | no wiring; shipped `audit` supplies none | wiring (a later, separately reviewed change) builds `Expected`, `PopulationKnown` and `NotApplicableBasis` only from `Handle.Observed` and `Guard.Population` | yes | no |
| P11-E2 | Evidence provenance | OPEN_NONBLOCKING | per-handle evidence; `served` records name the question (P10) | evidence is in memory and not in the report; a shared answer names no attempt (IG-M2-P10-L02) | decide at M1-Q whether published reports need per-member provenance; until then no text claims it | yes | no |
| IG-M2-F0-H02 | Report assurance is stated accurately | CONDITIONALLY_ACCEPTED | `docs/FINDINGS-SCHEMA.md`, "What a report establishes" | none beyond the model itself | reviewer accepts the four levels | yes | no |
| D-1 | The owner authorises wiring checks into the shipped command | OPEN_BLOCKING | none; the shipped command registers none | — | written owner authorisation naming the checks, after every blocking item above | no | **yes** |
| Per check | Each check is separately registered | OPEN_BLOCKING | none | — | the requirements in section 2, an independent implementation review, and separate owner approval | yes | **yes** |

## 2. Requirements on every future module
A module is not registered until all hold, and each is shown by a test or a review, not a
statement:
1. **Authorisation:** it acts only under a handle for its asset and its operations; no
   operation outside the matrix of ADR-0011.
2. **Capability boundary:** it passes `tools/boundarycheck`; it implements no callback or
   goroutine that carries guard capability out of itself (IG-M2-P8-L03).
3. **Provenance:** each member of its scope is a guard member name; every claim is backed
   by `Handle.Observed`; nothing it asserts about completeness is believed.
4. **Conservative results:** failure is never absence; unavailable evidence is UNKNOWN or
   partial; NOT_APPLICABLE only for its own listed reasons, independently supported.
5. **Accurate classification:** severity and confidence follow the plan's tables; a finding
   states what was observed and where; no finding without an observation.
6. **No unsupported coverage:** a sampled procedure says so; `all` only with the guard's
   population.
7. **Bounded resources:** declared logical and physical operations inside the existing
   limits; no limit raised.
8. **Redaction:** evidence is derived and named-field only; planted secrets appear in no
   persisted artefact.
9. **Deterministic isolated tests:** loopback fixtures in the no-egress namespace; no
   external target.
10. **Independent implementation review**, then **separate owner approval**.

## 3. Still outside this gate
Everything in `docs/M1-Q-QUALIFICATION-CHECKLIST.md`.

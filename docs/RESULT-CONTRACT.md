# Results, completeness and coverage (M2-0 P9)

Four things are separate: a finding's severity; the check's state; whether the approved
procedure **completed**; and whether every **endpoint** was covered.

## Who decides
The check reports a state, findings and what became of each member of its scope. The
**supervisor** decides completeness, from:
1. the expected scope, supplied by `Supervisor.Expect`, never by the check;
2. the observations the check reported against it;
3. `Scope.Verified`: evidence from the supervisor's side, other than the check's word, that
   a member was observed;
4. `Handle.Unfinished()`: set by the guard when any operation under the handle was
   refused, failed, abandoned or unrecorded. Nothing clears it.

**Evidence is distinguished by kind.** A member naming a network observation (`dns:`,
`tls:`, `http:`) is verified only by the guard's evidence under the checking handle;
`Scope.Verified` (validated local input) cannot support it. `PopulationKnown` is honoured
only if the guard's own `Population` lists exactly the endpoints the members name.
An assertion never substitutes for evidence, and evidence of another handle, target or
operation supports nothing.

**Reported is not observed.** A member the check says it observed is recorded `observed`
only if `Verified` holds it; otherwise `reported`, which completes nothing. A check
decided entirely from validated local inputs can be verified by whoever validated them.
Since P11 the guard's own evidence (`Handle.Observed`, `docs/RESOLUTION-OBSERVATION.md`)
verifies a member it saw complete, and `Scope.PopulationKnown` and
`Scope.NotApplicableBasis` carry population and absence evidence. No build supplies a
scope (`audit` gives none), so nothing in a shipped run is conclusive.

## Scope
`Expected` members of the procedure; `Untested` members that exist but are left out under
`Sampling`; or an independently established `NotApplicable` reason. At most 16 members;
identifiers match `[A-Za-z0-9_.:-]{1,128}`.

| Sampling policy | Checks |
|---|---|
| `first-address` | `tls.protocols`, `http.response` |
| `first-four-addresses` | `tls.certificate` |

A scope is refused (`invalid_result`) if a member is empty or repeated, appears both as
expected and untested, the sampling policy does not apply to the check, members are left
untested without a policy, or a non-applicable scope also names members or a policy.

Procedure complete: every expected member observed (verified) and nothing unfinished. A
sampled procedure can be complete and conclusive. `endpoint_coverage` is `sampled` when a
policy applies; `all` only for a complete, unsampled result whose scope says the guard's
evidence lists every endpoint (`PopulationKnown`); `unverified` otherwise. An empty
untested list proves nothing about endpoints nobody enumerated.

## Outcomes
| Case | Recorded state, completeness | Findings | Conclusive |
|---|---|---|---|
| complete, none / WARNING / FAIL | PASS / WARNING / FAIL, complete | kept | yes |
| complete, cannot decide | UNKNOWN, complete | none | no |
| partial, with confirmed findings | WARNING or FAIL, partial | **kept** | no |
| partial, none, check says UNKNOWN | UNKNOWN, partial | none | no |
| PASS or NOT_APPLICABLE despite a gap or unfinished operation | ERROR `invalid_result` | none | no |
| PASS, every member reported, some unverified | UNKNOWN `unverified`, partial | none | no |
| no expected scope: PASS / other | UNKNOWN `scope_unavailable` / as claimed, partial | kept | no |
| check returns an error with valid findings | WARNING or FAIL, partial | kept | no |
| check returns an error, no findings | ERROR `failed` | none | no |
| returns between its own and the hard deadline | FAIL or WARNING, partial, reason `timeout` (any other verdict: ERROR `timeout`) | kept | no |
| not returned by the hard deadline | ERROR `timeout` | none | no |
| refused use of a handle (ADR-0011) | ERROR `refused` | none | no |
| run cancelled, expired, revoked, storage ended | ERROR `cancelled`, run aborted | none | no |
| not implemented | SKIPPED `not_implemented` | none | no |
| independently supported non-applicability | NOT_APPLICABLE, no completeness | none | excluded |
| duplicate or unexpected observation, free-text reason, FAIL without finding | ERROR `invalid_result` | none | no |

An observation is `observed`, `reported`, `incomplete` (`cancelled`, `failed`, `refused`, `timeout`,
`unreported`) or `untested` (`sampling`, added by the supervisor only). A member the
check does not mention is `unreported`.

## Coverage and execution
ADR-0008 is unchanged: coverage needs the ratio (default 0.8) and every mandatory check
conclusive or not applicable; conclusive now also means **complete**. Any partial result,
optional ones included, makes execution `incomplete` (ADR-0008 clarification); outcome is
then never `no_findings` and the exit is never 0. Findings are kept.

## The acceptance point (F0-R1)
A result is **accepted** at one place, `Supervisor.commit`. Before it, the result is only
graded and validated, and nothing is kept. At the point, under the run's lock, termination
is read once more in the order used on arrival: the run ended or the guard ended
(`cancelled`), the hard deadline passed by the context or by the clock (`timeout`), the
handle refused (`refused`). If any holds, the result is rejected as `ERROR` with that
reason and **no finding and no omission count is committed**. Otherwise its findings and
omission count are added together. Findings committed earlier, by this or other checks,
are never touched. Aborted-publication, distrust and run-end precedence are unchanged.

This is a decision at one point in time, not an atomic guarantee: termination that comes
after the commit does not undo it, and the supervisor is not atomic with the guard, the
clock or the world. The two earlier reads on arrival are early exits; the point decides.

## Deadlines and findings (F0, F0-R1)
A check has `CheckTimeout`. Its **hard** deadline is reckoned from before its handle is
issued, so it is never later than the handle's own: the window below cannot extend
authorization. The context the check receives ends a little sooner (a fifth of the
timeout, at most 2 s), its **soft** deadline. Four things are kept apart:

| What | Treatment |
|---|---|
| a finding **accepted** before termination | committed at the acceptance point; stays |
| a result **returned during the finalization window** (after the soft deadline, before the hard) | at the acceptance point, only a FAIL or WARNING with valid findings is kept, as a **partial** result with reason `timeout`; any other verdict is `ERROR timeout` |
| a finding **shown to come from evidence the guard recorded before the soft deadline** (F1) | in the window a finding is kept only if the result's `Support` names, for its fingerprint, members the guard recorded complete under the handle no later than the soft deadline (`Handle.ObservedAt`, the guard's own clock). A finding with no support, with a member the guard never saw, or with one recorded later, is **left out and counted as omitted** (if none remains the check is `ERROR timeout`). Timestamps inside a finding, or any time a check states, are never read |
| a result **after the hard deadline**, or after the run ended | `ERROR timeout` or `ERROR cancelled`; nothing kept |

What F1 establishes, and what it does not. Established, by the guard: each named member
completed, without error and on record, under this handle, no later than the soft
deadline; the time is the guard's. **Not established:** that the named evidence actually
supports the finding. The association is the check's claim; whether it is true is part of
that check's implementation review. A window finding is therefore never promoted to
confirmed by arriving; a finding with unknown provenance stays out. Soft-deadline results
stay partial and hard-deadline results rejected, the end of the run takes precedence, and
earlier commits are untouched. A result in time needs no support (it is judged as
before). No callback or background submission exists. IG-M2-P9-M01 is proposed as
CONDITIONALLY_ACCEPTED, not closed: the reviewer decides whether guard-timed evidence with
a claimed association suffices, or whether each finding must carry its own evidence.

## What wiring must still supply (before any native check is registered)
`Expect` must build `Expected` from guard evidence members, `PopulationKnown` from
`Guard.Population`, and `NotApplicableBasis` from the members that justify an absence.
The supervisor cannot verify that it did. See `docs/RESOLUTION-OBSERVATION.md`.

## Limits
The report records what the supervisor concluded; it cannot itself prove that a verifier
was sound. `Scope.Verified` is trusted code supplied by the wiring.

## Four things that are not one (F0-R1)
1. **Correct observation evidence:** the guard saw a member complete.
2. **Complete expected procedure:** the scope names every observation the approved
   procedure needs. Nothing in the supervisor can tell that a scope is the right one.
3. **Known endpoint population:** the guard lists every address of the asset.
4. **Full endpoint coverage:** (1) for every member of (2), naming exactly the endpoints
   of (3).
A matching population does not show that (2) is complete: a procedure that needs a TLS
handshake and a request, scoped as the handshake alone, is complete and `all` for what it
names. That scope is built by future wiring and checked in each implementation review.
What the supervisor does hold: a required member without evidence is incomplete; evidence
for one observation never supports another (non-applicability needs exactly its own
observations, `findings.NABasis`); unsupported scope metadata is refused or nonconclusive.

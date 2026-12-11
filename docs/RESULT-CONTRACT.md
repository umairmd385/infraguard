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

**Reported is not observed.** A member the check says it observed is recorded `observed`
only if `Verified` holds it; otherwise `reported`, which completes nothing. A check
decided entirely from validated local inputs can be verified by whoever validated them.
Anything that needs the network has no verifier until P11, so it stays nonconclusive. No
build supplies a scope or a verifier (`audit` gives none).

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
sampled procedure can be complete and conclusive. **No result claims that every endpoint
was covered:** `endpoint_coverage` is `sampled` when a policy applies and `unverified`
otherwise. An empty untested list proves nothing about endpoints nobody enumerated.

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
| check deadline | ERROR `timeout` | none | no |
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

## Deadlines and findings
A result is accepted when `Run` returns in time, and at no other moment, so a check
deadline leaves nothing previously accepted to preserve: the check is `ERROR timeout` and
a late result is discarded. Keeping findings confirmed before a deadline needs a
submission step that does not exist (**blocking prerequisite IG-M2-P9-M01**: before any
native check is registered).

## Non-applicability
| Reason | Checks |
|---|---|
| `asset_kind` | any |
| `no_https_listener_declared` | `tls.certificate`, `tls.protocols`, `http.response` |
| `no_dkim_selectors_declared` | `email.dkim` |
| `no_zone_data_at_name` | `dns.zone` |

The reason must also be the one the scope established. `no_mx` is no longer accepted: a
missing record is not non-applicability. Old reports that used it stay readable.

## What P11 and later wiring must supply
- Per-member evidence for `Scope.Verified`, from what the guard actually completed under
  the check's handle, not from the check.
- The authoritative endpoint population of a target. Only with it could a third
  `endpoint_coverage` value meaning "all" be defined.
- Expected, untested and sampling members derived from that population.
- A distinction between an absent address family and a failed lookup.

## Limits
The report records what the supervisor concluded; it cannot itself prove that a verifier
was sound. `Scope.Verified` is trusted code supplied by the wiring.

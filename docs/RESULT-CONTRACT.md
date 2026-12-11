# Results, completeness and coverage (M2-0 P9)

Four things are separate: a finding's severity; the check's state; whether the approved
procedure **completed**; and whether every **endpoint** was covered.

## Who decides
The check reports a state, findings and what became of each member of its scope. The
**supervisor** decides completeness, from:
1. the expected scope, supplied by `Supervisor.Expect`, never by the check;
2. the observations the check reported against it;
3. `Handle.Unfinished()`: set by the guard when any operation under the handle was
   refused, failed, abandoned or unrecorded. Nothing clears it.

No build supplies a scope yet (`audit` gives none), so no registered check could be
conclusive until P11 and later wiring provide one.

## Scope
`Expected` members of the procedure; `Untested` members that exist but are left out under
`Sampling`; or an independently established `NotApplicable` reason. At most 16 members;
identifiers match `[A-Za-z0-9_.:-]{1,128}`.

| Sampling policy | Checks |
|---|---|
| `first-address` | `tls.protocols`, `http.response` |
| `first-four-addresses` | `tls.certificate` |

Procedure complete: every expected member observed and nothing unfinished.
Every endpoint covered: procedure complete **and** no `untested` member. A sampled
procedure can be complete and conclusive; its report lists what was not tested.

## Outcomes
| Case | Recorded state, completeness | Findings | Conclusive |
|---|---|---|---|
| complete, none / WARNING / FAIL | PASS / WARNING / FAIL, complete | kept | yes |
| complete, cannot decide | UNKNOWN, complete | none | no |
| partial, with confirmed findings | WARNING or FAIL, partial | **kept** | no |
| partial, none, check says UNKNOWN | UNKNOWN, partial | none | no |
| partial, check says PASS or NOT_APPLICABLE | ERROR `invalid_result` | none | no |
| no expected scope: PASS / other | UNKNOWN `scope_unavailable` / as claimed, partial | kept | no |
| check returns an error with valid findings | WARNING or FAIL, partial | kept | no |
| check returns an error, no findings | ERROR `failed` | none | no |
| check deadline | ERROR `timeout` | none | no |
| refused use of a handle (ADR-0011) | ERROR `refused` | none | no |
| run cancelled, expired, revoked, storage ended | ERROR `cancelled`, run aborted | none | no |
| not implemented | SKIPPED `not_implemented` | none | no |
| independently supported non-applicability | NOT_APPLICABLE, no completeness | none | excluded |
| duplicate or unexpected observation, free-text reason, FAIL without finding | ERROR `invalid_result` | none | no |

An observation is `observed`, `incomplete` (`cancelled`, `failed`, `refused`, `timeout`,
`unreported`) or `untested` (`sampling`, added by the supervisor only). A member the
check does not mention is `unreported`.

## Coverage and execution
ADR-0008 is unchanged: coverage needs the ratio (default 0.8) and every mandatory check
conclusive or not applicable; conclusive now also means **complete**. Partial does not by
itself make execution `incomplete`.

## Non-applicability
| Reason | Checks |
|---|---|
| `asset_kind` | any |
| `no_https_listener_declared` | `tls.certificate`, `tls.protocols`, `http.response` |
| `no_dkim_selectors_declared` | `email.dkim` |
| `no_zone_data_at_name` | `dns.zone` |

The reason must also be the one the scope established. `no_mx` is no longer accepted: a
missing record is not non-applicability. Old reports that used it stay readable.

## Limits of what the supervisor can know
`observed` is the check's statement. The handle mark proves only that the operations the
check did make finished; a check that performs none and reports `observed` is not
detected. Implementation review is the control until the guard reports what completed.

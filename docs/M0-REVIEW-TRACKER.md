# M0 review tracker (review 1 verdict: CONDITIONAL NO-GO)
Status after review 2 is in the table below; the other tables record the author's
dispositions from review 1. Design closure is not implementation correctness: every
associated test remains mandatory.

## Final status (closure review and owner approval, 2026-12-04)
**M0: GO, design approved.** M0-B01 to M0-B07 are **closed at design level**. This does not
establish implementation correctness; all acceptance tests remain mandatory.
M1-A is authorised. M1-B onwards, external scanner execution and production assessment
are NO-GO. The sections below are preserved history.

## Status after review 2 (historical)
| Finding | Status |
|---|---|
| M0-B02, B04, B05, B06, B07 | **Closed at design level** by reviewer |
| M0-B01 | Clarification applied (inventory advisory; in-flight cancellation). **Awaiting reviewer's closure check** |
| M0-B03 | Clarification applied (denylist precedence, ports, reply validation, budgets, library). **Awaiting reviewer's closure check** |
| H01-H14 | Accepted at design level, deferred implementation items included |
| H15 | Withdrawn by reviewer |

## Blocking
| ID | Disposition | Change | Departure from the suggestion | Residual risk | Where |
|---|---|---|---|---|---|
| M0-B01 | Accepted | Immutable Snapshot; watcher; cancel running work; monotonic expiry; one grant | Any file change cancels; no re-evaluation | Latency of seconds | ADR-0006 |
| M0-B02 | Accepted, alternative | Opaque per-check Handles with operations and ports | A validated `Target` value is not authority at all | In-process code | ADR-0011, ARCHITECTURE |
| M0-B03 | Accepted | Controlled DNS client, one resolver, bounds, no fallback | No DNSSEC validation: reported UNKNOWN | Lying resolver | ADR-0010 |
| M0-B04 | Accepted | `internal` removed; activity x network | Private baseline also requires a grant | | CAPABILITY-MATRIX, ADR-0011 |
| M0-B05 | Accepted | Limit for each listed resource plus several more | | Values untested | RESOURCE-LIMITS |
| M0-B06 | Accepted | Directory handles, no-replace publish, crash rules | Not `os.Root` alone | Same user, root | ADR-0007 |
| M0-B07 | Accepted | Execution, outcome, coverage; exit 7 | Ratio plus mandatory checks | Ratio can hide a gap | ADR-0008 |

## High priority
| ID | Disposition | Response |
|---|---|---|
| H01 | Accepted; anchoring deferred to M10 | Limit documented; final digest printed to CI log |
| H02 | Accepted | Embedded reviewed manifest with recorded verification method |
| H03 | Accepted | `passive.providers` is explicit consent |
| H04 | Accepted, alternative | Use `GET /` with body unread instead of HEAD; coverage stated |
| H05 | Accepted | Separate DNS, TCP and HTTP budgets |
| H06 | Accepted | Closed vocabulary and matrix |
| H07 | Accepted | Four protocol results; alert required to claim rejection |
| H08 | Accepted; enforcement at M4 | Path and containment rules |
| H09 | Accepted | Qualification suite; canary is smoke test only |
| H10 | Accepted | Single output sink |
| H11 | Accepted | Fingerprint v1 encoding and migration rule |
| H12 | Accepted | Linux-only audit; matrix (needs O-7) |
| H13 | Accepted; M3 | Provider bounds |
| H14 | Accepted | Hash before execute; sandboxed version query |
| H15 | **Rejected as stated** | `SECURITY.md` already existed at the repository root; it was not among the 16 files reviewed. Updated anyway |

## Other review points
| Point | Response |
|---|---|
| M3/M4 sandbox inconsistency | Fixed: M3-S qualifies before any external execution; M4-S adds active |
| Threats T21-T35 | All accepted (THREAT-MODEL) |
| Config specification areas | Added, with expected-result fixtures |
| 24 acceptance tests | AT-01 to AT-24; AT-11 gated at M2 |
| Split M1 | Accepted; order changed to A, B, E, C, D, Q |
| Eight documents | `SECURITY`, `LIMITATIONS`, tracker, traceability, platform, capability, limits, acceptance report: all separate files |
| Four ADR topics | ADR-0006 to 0009; 0010 and 0011 added |

## Gaps in what the author received
- The sentence under B02 "The authorization decision should cover:" had no list.
- Section 7's refined architecture had no content (probably a diagram).
The author's own versions are in ARCHITECTURE. Please check them against what was meant.

## Not seen by review 1
The design overview (nine challenges to the brief) and `SECURITY.md`. Review 2 should
include them.

## Found by the author during remediation
| ID | Issue in v1 | Fix |
|---|---|---|
| R01 | Metadata list missed IPv6 endpoints inside private space, which the v1 `internal` profile could have permitted | Added; blocked on every network. Verify at M1-C |
| R02 | `GODEBUG`, `SSL_CERT_FILE`, `SSL_CERT_DIR` could change TLS results | Startup refusal |
| R03 | Parallel runs multiply target load | Documented limitation, not solved |
| R04 | Passive queries could disclose private names | Passive refuses special-use suffixes; other internal names remain a limitation |
| R05 | `secrets --repo` flag could name a path outside config | Command removed |

## Owner confirmation (2026-12-04)
The owner **explicitly confirmed** M0 approval, including O-1 to O-9, replacing the earlier
record taken from a pasted prompt. ADR-0012 is approved.

## M1-A closure
**M1-A accepted within its implementation scope.** Baseline `43145d9`, verified code
`cb0ae32`, report `6ab6e62`.
| Finding | Disposition |
|---|---|
| B01 | Closed |
| B02 | Closed within documented filesystem assumptions |
| H01, H03 | Closed |
| H02 | Accepted with measured resource limitations |
| H04 | Closed for M1-A configuration validation |
| M01 | Accepted with residual redaction limitations |
| M02, M04 | Accepted |
| M03 | Deferred to M1-E |
| E01 | Correction accepted; CI remains unverified |

The reviewer verified the archive checksum and all 131 manifest entries and inspected
relevant source, but **did not rerun the Go tests**. arm64, macOS, Windows, old kernels and
unqualified filesystem types are not runtime-qualified.

M1-B is authorised. M1-E, M1-C, M1-D, M1-Q and later are not.

## Repository and CI (2026-12-04)
`6ab6e62` was pushed to the existing repository on the owner's authorisation (fast-forward,
no history change). **No CI result could be obtained:** `gh` and unauthenticated requests
return "not found", and no signed-in browser was available. A local replay of the workflow
steps passed on amd64; it is not CI evidence and says nothing about arm64.

## M1-B review (2026-12-04)
Independent source-level review of `37a84d6` / `df93b21`: **M1-B NO-GO**, remediation
M1-B-R1 authorised. H1-H12 accepted subject to the qualifications. The reviewer verified
the archive and 130 manifest entries but could not run the Go suite. CI is unverified (a
local replay is not CI evidence). Repository stays private.

## M1-B acceptance (2026-12-04)
Owner approved ADR-0013 and gave conditional acceptance on two narrow items, both met:
copied `Run` values share one lifecycle (the tests passed without a code change), and
`validate`/`plan` release output only after a final check (the failure was reproduced,
then fixed). Unit, race, vet and 29 authorization plus 9 M1-A mutations passed.
**M1-B accepted at verified commit `903d452`.**

| Finding | Disposition |
|---|---|
| B01, M01 | Closed |
| B02 | Closed after copy tests |
| H01 | Closed after the CLI final check |
| H02 | Accepted; qualification at M1-D |
| M02 | Accepted; report enforcement at M1-D, M2 |
| E01 | CI remains unverified |
| E02 | Sanitization required before public release |

Reviewed package: `6ece313`. The reviewer verified the archive and 132 manifest entries and
inspected relevant source, and **did not run the Go tests**. Fuzzing was not repeated for
the follow-up. M1-E is authorised; M1-C, M1-D, M1-Q and later are not.

## M1-C (2026-12-08)
Accepted by the owner after independent review of `a45c846`. Open: IG-M1C-F01 (low), due
before M2. M1-E-R2 findings IG-R2-01 to 03: closure verified by the same review.
M1-D resumed. M1-Q, M2 and production: not authorised.

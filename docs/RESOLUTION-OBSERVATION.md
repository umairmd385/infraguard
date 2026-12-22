# Resolution observation and observation evidence (M2-0 P11)

Completing internal work proves nothing about a target. What the supervisor may treat as
observed is what the **guard** saw complete, under the handle, with its audit records
written. A check's own statement is never evidence.

## `Guard.Resolve(ctx, handle) (Resolution, error)`
Asks for A and AAAA of the handle's asset through `Query`, so both operations must be
granted and the usual authorisation, rates, budget, single flight, accounting and audit
apply. Nothing new is sent.

| Result | When |
|---|---|
| `A`, `AAAA` each `{Outcome, Count}`, `Outcome` answer, nodata or nxdomain | the resolver replied: **absence is a result** |
| `Addresses` (A before AAAA, resolver order), `Aliases` | usable addresses, and the alias names (validated: `[a-z0-9_.-]`, at most 253) |
| `Blocked` | addresses the destination policy refuses; `Addresses` is then empty; recorded as `blocked`; no error |
| error | any failure: servfail, malformed, timeout, refusal, budget, cancellation, expiry, an unrecordable step. A `Resolution` is never returned with one |

`Outcome` is set only by a reply, so a failed lookup cannot look like absence.
`Addresses` keeps its old meaning: it still refuses a blocked or address-less name.
Everything returned is the caller's own copy.

## Evidence: `Handle.Observed(member) (outcome, ok)`
Recorded by the guard after an operation finished without error, and surviving the
handle's release. A failed, refused, cancelled or late operation leaves none.

| Member | Outcome |
|---|---|
| `dns:NAME:TYPE` | answer, nodata, nxdomain |
| `tls:ADDR` | verified, unverified (a handshake, `Handshake`) |
| `tls:ADDR:VERSION` | the negotiation (`HandshakeAt`; inconclusive is a completed observation with an inconclusive result) |
| `http:ADDR` | the status |

## Population: `Guard.Population(handle) ([]Addr, known)`
Known only if both address families were answered, the handle could have asked both,
there is at least one address and all are permitted. Supervisor wiring, not checks (a
check interface may not declare it).

## What the supervisor does with them
- A member the check claims observed is `observed` if `Handle.Observed` has it, or
  `Scope.Verified` holds it (validated local inputs); otherwise `reported`, which completes
  nothing.
- `endpoint_coverage` is `all` only if the scope says `PopulationKnown`, there is no
  sampling and nothing is untested, and the result is complete. Otherwise `sampled`, or
  `unverified`. An empty untested list alone proves nothing.
- Non-applicability that rests on an observation (`no_zone_data_at_name`) needs
  `NotApplicableBasis`: each member must be guard-evidenced as nodata or nxdomain. A
  failed, missing or positive observation refuses it. Reasons that rest on validated
  local input (`asset_kind`, `no_dkim_selectors_declared`, `no_https_listener_declared`)
  take no basis, and `no_mx` is not a reason.

## What this does not establish
- `Expect` is supplied by `expectWithGuard` in `internal/cli/wire.go`. The supervisor cannot
  check that it built `PopulationKnown` from `Guard.Population` or `Expected` from the
  evidence's members; reviewing that wiring is a prerequisite of native check registration.
  **Not met:** the checks are registered and no record of that review is in the repository.
- A member's name says what was asked, not what a check concluded from it.
- Population comes from answers kept for the run, whichever handle asked.
- Evidence is per handle and in memory; it is not in the report.
- The ledger names the question of a shared or cached answer, not the attempt behind it
  (IG-M2-P10-L02), so provenance is no stronger than that.

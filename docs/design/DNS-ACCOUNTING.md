# DNS single-flight and attempt accounting (M2-0 P10)

Sharing saves attempts and nothing else. Every caller is authorised, cancelled, recorded
and graded under its own handle.

## Answering a query
After the handle's authorisation, in this order:
1. **Cache.** A successful answer (`answer`, `nodata`, `nxdomain`) for the name and type
   is kept for the run, as before.
2. **Join** an identical query in progress and wait for it, no longer than the caller's own
   context.
3. **Lead:** make the attempt on the caller's own goroutine, under the caller's authority,
   rates and budget. No attempt runs detached.

| How the leader ended | Followers |
|---|---|
| answer | receive it (`shared`) |
| the resolver failed or gave nothing usable, with the leader still entitled to ask | receive that failure (`shared`) |
| leader cancelled, timed out as an operation, released, expired, refused, over budget | nothing is passed on; a follower looks again and may lead |
| a record could not be written | the guard stops (fail-stop); followers get that error |

Failures are not kept: a later query asks again. Runs share nothing.

## Counts
| Count | Meaning |
|---|---|
| `logical` | authorised queries, however answered; a refused handle is not one |
| `physical` | attempts admitted by the budget: every UDP send, retry, TCP fallback and alias step; one whose send is then refused or unrecorded still counts |
| `cached` | answered from the cache |
| `shared` | answered by another caller's attempt, failures included |
| `refused` | attempts refused by the run's query budget |

## Records
- Attempts: the existing `query` intent and outcome, attributed to the handle that led.
- A cached or shared answer: a `query` record with `check`, `asset`, `name`, `qtype`,
  `served` (`cache` or `shared`). If it cannot be written the answer is not given.
- At publication: one `query` record with `summary: dns` and the five counts. A run that
  can no longer take records (cancelled, revoked, failed storage) has no summary; none is
  reconstructed. The counts are in the ledger, not the report.

## Limits
No limit is added or raised. The 50,000 per run (RESOURCE-LIMITS) limits **physical**
attempts, as before; `logical` is counted and not limited.

## Since P11
`Guard.Resolve` states absence and blocking without an error and sits on `Query`, so it
is counted, shared and recorded as above. Observation evidence and the population are in
`docs/design/RESOLUTION-OBSERVATION.md`.

## What P10 did not provide (provided in part by P11)
Completion of internal work is not an observation. Still unavailable: per-member evidence
for `Scope.Verified`; the authoritative endpoint population; the difference between data
that is legitimately absent and an observation that failed (`Addresses` still fails and
marks the handle when no address exists); provenance linking an answer used by a check to
the attempt that produced it (the `served` record names the question, not the attempt).

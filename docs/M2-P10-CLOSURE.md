# M2-P10: DNS single-flight and attempt accounting

Branch `m2/p1-destination-policy`. Reviewed baseline: `f0f43f2`. Implementation `b1140b8`; final candidate `61a5cc8` (one test and two detecting-test names). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P11 not started. No check implemented or registered; no live DNS. Production NO-GO.

Contract: `docs/DNS-ACCOUNTING.md`.

## Previous behaviour and defects
| Behaviour at `f0f43f2` | Against the plan |
|---|---|
| successful and negative answers kept per name and type | correct |
| concurrent misses each sent their own query; the first answer stored won | P10 requires one attempt |
| only attempts counted, in a counter that also advances on refusals | logical, cached, shared, refused not counted |
| a cached answer left only the operation record | how it was answered was not on record |
| attempts: rate, budget, intent and outcome per send, retries and TCP included | correct, unchanged |

## Production changes
`internal/netguard/flight.go` (new): cache, join, lead; counts; `served` and summary records. `resolve.go`: `Query` calls it; counts budget refusals. `publish.go`: records totals. `guard.go`: two fields. No change to authorisation, destinations, rates, limits, retries, record validation, protocols or what is asked.

## Design decisions for review
- Followers receive the resolver's failure, so a failing resolver is asked once, not once per waiter. A leader's own ending is never passed on.
- The 50,000 limit stays on physical attempts; logical queries are not limited.
- Totals are a ledger record at publication, not report fields (no schema change).

## Test-only changes
`internal/netguard/flight_test.go` (new; local fixture resolver, held replies as barriers, bounded waits). No existing test changed.

## Evidence (go1.27.4 linux/amd64)
Red first (`evidence/red/`): 7 of 8 tests failed; run isolation already held. `TestNeitherCacheNorFlightGrantsAnything` and `TestEachServedPathWithholdsAnUnrecordedAnswer` were written after the implementation.

On `61a5cc8` (`evidence/final2/`): build, vet, gofmt, `diff --check`; netguard `-race` in the no-egress fixture, 115 passed, 0 failed, 4 gated skips; release boundary and shipped-command zero-packet (binary sha256 `17247ebae73489f28dda94f2dc299d32d0b9c16ba20fb1393ea1ec436a881b53`); 57 mutations on `flight.go`, `resolve.go`, `publish.go`, `guard.go` (12 new): **57 CAUGHT**, one run.
On `b1140b8` (`evidence/final/`; production code identical): engine, cli, command, store, boundary checker with `-race`; `mod verify`; the new tests 5 times with `-race` (45 passed).

First mutation run, on `b1140b8`: 55 of 57; `P10-CACHE-RECORD` and `P10-SHARED-RECORD` survived because the fail-stop latch also refuses the result. `61a5cc8` tests each path with the latch disarmed. `M1C-DNS-PIN` was retargeted to the moved cache line.

## Not rerun (inherited, not claimed)
`make test`; the full manifest (308); other netguard mutations; findings tests (unchanged); packet capture and its DNS counting; long repetitions; ledger-exhaustion and cancellation qualification; fuzzing.

## Known limitations
- A cached or shared answer adds one ledger line.
- The attempt is attributed to the leader; a follower's record names the question, not the attempt.
- After a leader's own failure, each follower may in turn lead: at worst one attempt per caller, as before P10.
- Cancelled or distrusted runs have no totals record.

## Prerequisites open
P11: observation evidence, endpoint population, absent versus failed, provenance. Before native check registration: IG-M2-P9-M01, IG-M2-P8-L02 and L03. IG-M2-P4-L02. M1-Q.

# M2-P3-R1: publication, concurrent fail-stop and HTTP outcome classes

Branch `m2/p1-destination-policy`. Base: `ef67665` (P3 as reviewed, `ca0b98f` and `c42c5b9`, plus the empty `[skip ci]` commit with which the branch was published to `origin` after P3's documentation said "not pushed"). Qualified candidate: `6458fd4`. Documentation follows.
**Submitted for independent review. The P3-R1 commits are not pushed. No hosted CI.** P4 not started. No check implemented or wired; nothing assessed. Production NO-GO.

## Findings
| ID | Confirmed on the base | Correction |
|---|---|---|
| IG-M2-P3-H01 | yes: a complete report published after a refused record | The store has `Distrust`: ordinary records and evidence are refused, derived work is cancelled and only an aborted report can be published. It is checked on entry to `Publish` and again at the commit point. The guard calls it when it latches; the store applies it itself, under the append's lock, when the ledger refuses a record |
| IG-M2-P3-H02 | yes: with the failing append held, a connection left and later records were written | `Guard.records` (read/write lock) is held from an append until its failure is latched; admission (`healthy`) reads under it. No record is attempted after the failed one |
| IG-M2-P3-M01 | yes: EOF and reset were recorded `invalid` | New outcome `incomplete`: the response head was not received. `invalid` now means a head that arrived and is wrong, or exceeds the size limit. The transport's error is kept for classification only and is not returned or recorded |
| IG-M2-P3-M02 | coverage only: the write-failure path behaved correctly | The write and read step is `exchange(ctx, io.ReadWriter, ...)`, an unexported function that `Get` calls with its own verified connection. Tests call it with a synthetic connection. No field, setting or transport override was added |

## Synchronization boundary (H02)
- An action is **admitted** when its intent is on file and the admission check immediately before it leaves has passed.
- Once an append has failed, no later admission check passes and no later intent reaches the ledger, including while the failure is still being latched.
- An action admitted **before** the failed append returned is already in flight. It is cancelled (its context ends and its socket is closed), its result is refused and its outcome stays unrecorded.
- What cannot be retracted: a system call already made, bytes already written, kernel acknowledgments, retransmissions and connection teardown.
- The lock is never held across network input or output. An admission can wait for one ledger write that is under way.

## Publication boundary (H01)
- A distrust seen at the commit point removes the partial file; the aborted report can then be published.
- A distrust after the commit point does not retract the report, the same rule as for cancellation.
- Nothing reopens authorization or ordinary audit writes. The existing `cancellation` record type is unchanged.

## Records
HTTP outcomes: `response`, `invalid`, `incomplete`, `not-sent`, `failed` (the request write failed), `timeout`, `cancelled`. TCP and TLS are unchanged. An intent with no outcome means unknown.

## Tests
| Requirement | Test |
|---|---|
| H01: refused intent, refused outcome, refused outcome of a failed action; report prepared before the failure; aborted publication (real store) | `TestRefusedRecordReachesPublication` |
| H01: a refusal by the real ledger itself, nothing injected | `TestRecordRefusedByTheRealLedgerStopsTheGuard`, `TestRefusedRecordForbidsACompleteReport` |
| H01: failure during publication, before and after the commit point | `TestDistrustDuringPublication` |
| H02: admitted but not yet sent; new intents; in flight | `TestNothingLeavesOnceAnAppendHasFailed`, `TestNoIntentFollowsAFailedAppend`, `TestAdmittedActionsAreCancelledAndNotBelieved` |
| M01 | `TestResponseEndingsAreDistinguished`, `TestExchangeTransportFailures` |
| M02: write fails, partial, timeout, cancelled, past deadline; each also with the outcome unrecordable | `TestExchangeTransportFailures`, `TestRequestWriteFailureOnASocket` |
| On the wire | `TestQualifyPacketsFailStop`: complete publication refused after each of the six refusals; a request beside a failing append sends nothing |

## Mutation controls
13 new (`M2-0-P3-R1`), 202 in total. Retargeted to the same invariants: `M1E-B03-COMMITPOINT` and `M1DR1-GATE-ENTRY` (the commit-point and entry conditions gained the distrust term), `P3-LATCH-HEALTHY` (the latch is read through `latched`), and `P3-HTTP-OUTCOME` (mutated expression only; the code moved into `exchange`).

## Results
Clean checkout of `6458fd4`, go1.27.4 linux/arm64, ext4. All 15 steps exited 0.

| Step | Result |
|---|---|
| build, vet, gofmt, `diff --check`, `mod verify`; gating self-tests | pass |
| `make test` | outside netguard 259 passed, 0 failed, 7 skipped; netguard in the no-egress fixture 80 passed, 0 failed, 3 skipped |
| netguard with `-race`, 20 times | 1600 passed, 0 failed, 60 skipped (83 tests) |
| store and authz with `-race`, 20 times; real-ledger failure test; store opt-in qualification; repeated cancellation | pass |
| packet capture | pass. Control: 1 SYN, 1711 bytes, 1 request. Refused tcp intent 0/0/0, tcp outcome 1/0/0, tls intent 1/0/0, tls outcome 1/1592/0, http intent 1/1592/0, http outcome 1/1711/1 (SYN/bytes/requests). Beside a failing append: 0 queries, 0 SYN, 0 bytes |
| release boundary and shipped-command zero-packet | verified; binary sha256 `f235453d98e96ede99dbbce506cd2a000e84f8302b799a8be04d4f53812c60af` |
| shutdown latency, 100 runs each, worst | SIGTERM 13 ms, revocation 596 ms, expiry 20 ms |
| `FuzzReadHead`, 3 minutes | 16,302,198 executions, no failure |
| mutations | 202 of 202 CAUGHT |

## Chronology and disclosures
- The H01, H02 and M01 tests were run and failed before the production change (`evidence/red/`). The store's `Distrust` was a no-op stub for that run so that the tests compiled.
- `TestExchangeTransportFailures`, `TestRequestWriteFailureOnASocket`, `TestRecordRefusedByTheRealLedgerStopsTheGuard`, the added assertions and the packet additions were written **after** the production change.
- The first targeted mutation run had one survivor, `R1-NO-APPEND-AFTER`: queued requests stopped at admission and never reached the append. The assertion was added to `TestAdmittedActionsAreCancelledAndNotBelieved` and the control retargeted.
- The first qualification, of `bffb563`, **failed** `make test` and the release boundary: two new tests overrode `permit` and `port` without calling the isolation gate in the same function. `6458fd4` adds the calls (tests only; the boundary checker is unchanged) and every step was run again. The failed run's logs are in the evidence package.
- Qualification ran on **Linux arm64** (Docker Desktop VM, kernel 7.0.12-linuxkit). P3 and earlier evidence was amd64. **amd64 runtime has not been run for this candidate.**
- The VM adds fallback tunnel devices to new network namespaces, which the isolation check refuses. With the owner's approval `net.core.fb_tunnels_only_for_init_net` was set to 2 in that VM for the runs and restored to 0. The isolation check was not changed.

## Residual risk
- An unmatched intent remains whenever authority ended or the ledger failed. No outcome is invented. After a run-level audit failure, distrust, cancellation, expiry or revocation only an aborted report can be published. An individually abandoned operation does not by itself abort the run; its outcome stays unknown and must never become PASS (IG-M2-P3R1-L02, enforcement at P8/P9).
- An action still in flight when a report is published (a check the supervisor abandoned) may keep its intent without an outcome in a published ledger. Its check is reported as an error, not as passed. No check exists yet; revisit when the first one is wired.
- `incomplete` does not separate a clean close from a reset.
- With a ledger other than the real store, there is a moment between its refusal and `Distrust` in which a concurrent publication could commit. The real store closes it under its own lock.
- Authority can end between the last check and the system call or write.
- `action_id` is unique within one guard's records, not across runs.

## Not verified, carried to M1-Q
Hosted CI; amd64 runtime of this candidate; Linux arm64 on real hardware; final mutation manifest on the integrated release candidate; extended fuzzing; vulnerability assessment (`govulncheck` not run); CI timeout measurement; integrated release qualification.

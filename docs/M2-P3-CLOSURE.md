# M2-P3: TLS and HTTP outcome auditing

Branch `m2/p1-destination-policy`. Reviewed base: `08c1792`. Qualified candidate `47cd642`; one later commit `ca0b98f` adds one test file. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P4 not started. No check implemented or wired; nothing assessed. P1 destination policy unchanged. Production NO-GO.

**Review outcome:** revision required (IG-M2-P3-H01, H02, M01, M02). See `docs/M2-P3-R1-CLOSURE.md`; the text below describes P3 as submitted.

## Inventory at `08c1792`
| Network step | Gate before it | Ledger before | Ledger after | Gap |
|---|---|---|---|---|
| DNS query | authority, pin, budget | `query` intent | `query` outcome | a non-persistent record error did not stop later actions |
| TCP connect | budget, per-target limit, `mayAct`, dial `Control` | `connection` | none of its own | no outcome |
| TLS handshake | none of its own | none | none | no intent, no outcome |
| HTTP GET | verified TLS, budget, per-target limit | none of its own | none of its own | no intent, no outcome |

Only a persistence failure of the store ended the run. `audit.ErrRecord` returned the error to the caller and left the guard usable.

## Design
- `internal/netguard/action.go` (new): TCP, TLS and HTTP are each an action. `begin` writes the intent before the step; `end` writes the outcome before anything else starts.
- Every ledger write the guard makes after opening goes through `record`. The first failure latches the guard, cancels what is in flight, and is returned by `healthy()` from then on. Each step also checks its own write, so there are two independent layers.
- `internal/audit`, `store`, `engine`, `authz`, `netaddr` and `cmd` are unchanged.

### Records (type `connection`)
Fields, and no others: `check`, `asset`, `action` (`tcp`, `tls`, `http`), `action_id` (`a1`, `a2`, ... unique per guard), `address` and `transport` (TCP), `connection` (TLS and HTTP: the TCP action's id), `outcome`, `status` (HTTP response code). No headers, bodies or remote text.

| Action | Outcomes |
|---|---|
| tcp | `connected`, `not-sent`, `failed`, `timeout`, `cancelled` |
| tls | `verified`, `unverified` (handshake-only inspection), `untrusted`, `not-sent`, `failed`, `timeout`, `cancelled` |
| http | `response`, `invalid`, `not-sent`, `failed`, `timeout`, `cancelled` |

An intent with no outcome means the outcome is unknown. Nothing is written in its place.

## Invariants
| ID | Evidence |
|---|---|
| I01 separate actions, I04 identifiers | `TestRequestIsThreeAuditedActions`, `TestHandshakeOnlyRecordsVerificationAndSendsNothing` |
| I02 intent first, I03 outcome or handled failure, I05 fail-stop | `TestAuditFailureStopsEveryLaterAction`, `TestUnrecordableOutcomeOfAFailedActionStopsTheGuard`, `TestEachStepStopsOnItsOwnUnrecordedAction`, `TestQualifyPacketsFailStop` |
| I06 authority, cancellation, limits | `TestAuthorityEndingBetweenStepsIsRecordedAsNotSent`, `TestEveryEndingOfEveryActionIsRecorded`, `TestPendingAndRefusedConnectionsAreRecorded`, existing M1-C tests and mutations |
| I07 no HTTP without verified TLS | `TestUnverifiedPeerEndsAtTheHandshake` |
| I08 bounded codes | field allowlist in `checkRecords` |
| I09 concurrency | `TestConcurrentActionsKeepTheirOwnIdentifiers` (8 concurrent requests, 24 identifiers) |
| I10 shipped command silent | `TestShippedAuditSendsNoPacket`, release boundary |

## Packets at each boundary (isolated fixture, capture in `evidence/final/packet-capture/`)
| Record refused | SYN | client payload bytes | requests received |
|---|---|---|---|
| none (control: whole request) | 1 | 1711 | 1 |
| tcp intent | 0 | 0 | 0 |
| tcp outcome | 1 | 0 | 0 |
| tls intent | 1 | 0 | 0 |
| tls outcome | 1 | 1592 | 0 |
| http intent | 1 | 1592 | 0 |
| http outcome | 1 | 1711 | 1 |

The test also asserts that nothing further leaves after each refusal.

## Results
**Clean checkout of `47cd642`** (`evidence/final/`, go1.27.4 linux/amd64, `TMPDIR` on ext4):
- `make test` exit 0: 258 passed, 0 failed, 6 gated skips outside netguard; 71 passed, 0 failed, 3 gated skips in the namespace; Python tools 58 and 16 passed.
- Workflow blocks as written: netguard `-race -count=20` 1420 passed, 0 failed, 60 gated skips; ledger; cancellation; packet capture; release; zero-packet.
- Release boundary, harness controls (25), runner end-to-end (15 statuses), gating, `go vet`, `gofmt`: pass.
- Full mutation manifest in one run: **189 of 189 CAUGHT** (13 new for P3).

**Clean checkout of `ca0b98f`** (`evidence/addendum/`): the new test 20 times with `-race`: 20 passed; netguard `-race`: 72 passed, 0 failed, 3 gated skips; boundary checker, `go vet`, release boundary and `TestShippedAuditSendsNoPacket`: pass. With context endings deliberately reported as `failed`, the `timeout` and `cancelled` cases fail.
`make test`, the full manifest, packet capture and the 20-times repetition of all netguard tests were **not** rerun on `ca0b98f`. It adds one test file and changes no other file. The two release binaries differ in their embedded VCS revision stamp.

## Disclosures
- The first contract tests were red on `08c1792` (`evidence/red/contract.log`). `TestUnrecordableOutcomeOfAFailedActionStopsTheGuard`, `TestEachStepStopsOnItsOwnUnrecordedAction`, `TestPendingAndRefusedConnectionsAreRecorded`, the packet fail-stop test and the new ledger assertions were written **after** the implementation.
- The first targeted mutation run had 5 survivors: the latch hid each step's own check. A test with the latch disarmed was added and the detecting tests retargeted. `evidence/mutations-p3-targeted.log` is the later 16 of 16 run.
- Three M1-C mutations (`M1C-DNS-AUDIT`, `M1C-DIAL-AUDIT`, `M1C-TLS-VERIFY`) had their source snippets retargeted to the moved code. The invariants are the same; two have a new detecting test.
- The accepted ledger test was strengthened (larger extra range; GETs must not exceed TLS and HTTP records).
- The timeout, cancellation and refusal rows of the TCP matrix were missing from `47cd642` and were found while writing this document.

## Residual risk
- When the run is cancelled, expired or revoked, the store refuses ordinary records, so an action in flight may keep its intent with no outcome.
- Authority can end between the last check and the system call or write. The window is small and not zero.
- The HTTP `failed` ending (the request write itself fails) has no test.
- `action_id` is unique within one guard's records, not across runs.
- The operation-level record of `perform` carries no action id. DNS keeps its `query` intent and outcome records and is not part of the action scheme.
- A request refused by a per-target limit or a rate wait before its intent produces no action record.

## Not verified, carried to M1-Q
Hosted CI; Linux arm64 runtime; final mutation manifest on the integrated release candidate; extended fuzzing; vulnerability assessment; remaining storage and shutdown qualification; CI timeout measurement (`make test` took 28 minutes here against a 60-minute job limit); integrated release qualification.

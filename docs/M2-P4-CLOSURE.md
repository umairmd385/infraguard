# M2-P4: version-pinned TLS handshake

Branch `m2/p1-destination-policy`. Base: `347ee22` (P3-R1 as accepted). Qualified candidate: `2759fc2` (production code is `ce4641c`; `2759fc2` changes two test lists). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P5 not started. No check implemented or wired; nothing assessed. Production NO-GO.

## What was added
`Guard.HandshakeAt(ctx, h, addr, version) (Probe, error)` in `internal/netguard/probe.go`.

- `version` is TLS 1.0 to 1.3, as both minimum and maximum. Anything else is `ErrVersion` before any action.
- Same handle operations (`tcp:443`, `tls`), pinned address, destination policy, rates, per-target connection limit, deadlines and audited TCP and TLS actions as the other connections.
- One connection per probe, closed on every path. Nothing is written after the handshake, not even `close_notify`.
- No ALPN. Cipher suites and curves are Go's defaults. No caller or environment setting reaches the TLS configuration.
- `Handshake` and `Get` behave as before. `dial.go` changes: the TCP connect and retry loop moved into `socket`, and `boundedConn` notes whether anything was written.

## Result contract
| Negotiation | When |
|---|---|
| `accepted` | the handshake completed at the pinned version, whatever the certificate |
| `rejected_by_server` | a received `protocol_version` alert, or a ServerHello choosing a version that was not offered |
| `client_cannot_test` | the client failed before offering anything to the socket |
| `inconclusive` | everything else: other alerts, no shared cipher, reset, close, silence, timeout, cancellation, non-TLS bytes |

Verification is evaluated only when accepted: `verified`, `untrusted`, `expired`, `hostname_mismatch`, `other_error`; otherwise `not_evaluated`. With several faults the first one Go's verifier reports is named. A chain longer than 10 is `other_error` and is not examined.

What the peer did is a result, with a nil error. An error means the guard could not complete the observation (refusal, limit, TCP connection, deadline, ledger), and the `Probe` returned with it is `inconclusive`, never blank.

## Records
TLS intent adds `version`. TLS outcome adds `negotiation` and `verification`. Outcomes use the existing set: `verified` or `unverified` when accepted, `failed`, `timeout`, `cancelled`, `not-sent`. No remote text.

## Results
Clean checkout of `2759fc2`, go1.27.4 linux/arm64, ext4. All 9 steps exited 0.

| Step | Result |
|---|---|
| build, vet, gofmt, `diff --check`, `mod verify`; gating self-tests | pass |
| `make test` | outside netguard 259 passed, 0 failed, 7 skipped; netguard in the no-egress fixture 91 passed, 0 failed, 4 skipped |
| handshake and concurrency tests with `-race`, 20 times | 380 passed, 0 failed, 20 skipped |
| packet capture | pass. Eight probes (four versions, trusted and untrusted): 1 SYN each, 264 to 1549 handshake bytes, **0 application bytes decrypted at the peer**. The P3 fail-stop and M1-C capture tests also passed |
| shipped-command zero-packet; release boundary | pass; binary sha256 `1a27fcdc1fb3aa267032a6ae847aedceeba598a071bd9f83d7613b05ba5ed282` |
| mutations | 214 of 214 CAUGHT (202 earlier, 12 `M2-0-P4`) |

Not rerun for this candidate, so P3-R1's results are **not** claimed for it: store opt-in qualification, repeated cancellation, shutdown latency, `FuzzReadHead`.

## Chronology and disclosures
- `probe_test.go` was written before the implementation and run against a stub (`red/`): 10 tests failed and 1 passed, and the run then hit the 10-minute timeout because the barrier test waited for a connection the stub never made. The stub run already had the `boundedConn.wrote` field, which the test reads.
- Written **after** the implementation: `TestQualifyPacketsHandshake`, the optional listen address on two test helpers, and the 12 mutation controls.
- The first qualification, of `ce4641c`, was **incomplete** in `make test` and the repeat step (no test failed): the new packet test was missing from the runner's list of tests that skip outside packet capture. `2759fc2` adds it there and to the tests the packet step requires, including in `.github/workflows/qualify.yml` (not run). Logs: `failed-run-ce4641c/`.
- No existing mutation was retargeted.
- No control was added for closing the connection or for ignoring a record error in the probe: the operation's own context cancellation and the ledger latch give the same behaviour, so such a mutant is not distinguishable.
- `net.core.fb_tunnels_only_for_init_net` was set to 2 in the Docker Desktop VM with the owner's approval and restored to 0 (`vm-restore.txt`, IG-M2-P3R1-L03).

## Residual risk
- Only Go's default suites are offered. A legacy server needing RSA key exchange or 3DES reads as `inconclusive`, not `accepted`.
- A server that refuses a version by closing or by another alert is `inconclusive`, so a later check will report UNKNOWN for it.
- The alert or ServerHello is whatever answered on that address; a middlebox cannot be told apart from the server.
- The unoffered-version case is recognised by Go's local error text. A Go change would turn it into `inconclusive`; the fixture test would fail.
- `client_cannot_test` is exercised with SSL 3.0. In this build the client can offer all four requested versions.
- A not-yet-valid certificate is `other_error`.
- `accepted` means the client completed the handshake. A TLS 1.3 server may still refuse the client afterwards (client certificates).
- A probe returns no certificate chain, and trust is still the system store without identity (P5).
- Each probe uses one of the 30 connections per target.

## Not verified, carried to M1-Q
Hosted CI; amd64 runtime; Linux arm64 on real hardware; final mutation manifest on the integrated candidate; extended fuzzing; vulnerability assessment (`govulncheck` not run); CI timeout measurement; integrated release qualification.

## Follow-ups from the P4 acceptance (documentation only, recorded during P5)
- **IG-M2-P4-L01.** "One connection per probe" and "one of the 30 connections per target" were imprecise. A logical probe establishes at most one TLS connection, but may make several TCP connection attempts under the configured retry policy. Every attempt, retries included, consumes the per-target connection budget. Limits and retry policy are unchanged.
- **IG-M2-P4-L02.** A caller's own deadline reaches the operation context as a cancellation, so the TLS action is recorded `cancelled`, as for explicit cancellation, while the call returns the deadline error. The guard's operation deadline records `timeout`. The observation is `inconclusive` in every case. Telling caller deadline, operation deadline, cancellation, and run expiry or revocation apart must be resolved or explicitly accepted at P8/P9, before any native check is wired.

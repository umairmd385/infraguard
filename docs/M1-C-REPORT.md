# M1-C qualification report
Date: 2026-12-07. **Not an acceptance.** Branch `m1-c/network-guard`, not pushed.
Plan: `docs/superpowers/plans/2026-12-07-m1c-network-guard-plan.md`.

## Built
Destination table (`netaddr`); `netguard`: scoped handles, audit before action, one resolver
with pinned answers, pinned dial with TLS and one `GET /`, pacing, revocation watch.
**`netguard` is not linked into the command**; no InfraGuard binary sends traffic yet.

## Qualification of candidate `79ce787` (linux/amd64, go1.27.4, one development host)
All 17 recorded steps exited 0. Raw logs: `evidence/m1-c/79ce787/` (not in git).

| Check | Result |
|---|---|
| gofmt, `go mod verify`, `tidy -diff`, build, vet | Pass (arm64: build and vet only) |
| `go test -race ./...` | Pass |
| `netguard`, and `store` + `authz`, `-race -count=20` | Pass |
| `store` opt-in real filesystem, resource limits, cross-process | Pass |
| Fuzzing, all 9 targets, 3 min each | No failure (`FuzzJudge` 8.1 million inputs, `FuzzReadHead` 6.0 million) |
| Cancel in flight, 100 times each: DNS query, connect, handshake, header read | Worst 3.8 ms |
| Revoke in flight, 100 times each, same four | Worst 452 ms |
| Cancel while waiting for a rate slot, 100 times | Worst 0.9 ms |
| Mutation catalogue | 60 of 60 caught; each failure message checked against its intended invariant |
| Packet capture | Pass (below) |
| `govulncheck` v1.10.0 | No vulnerabilities found |
| `Check()` cost (measured at step 2) | 44 us small document; 27 ms with 10 MiB |

For handshake and header read the time is to the server seeing the socket close; for DNS and
connect it is to the call returning. Not a guarantee under every kernel or filesystem
condition, and packets already sent cannot be recalled.

## Packet capture
`scripts/qualification/packet-capture.sh`: user, mount and network namespaces, every packet
leaving `lo` recorded, real audit ledger. Production destination policy, port 443 and default
rates; the differences are a fixture root certificate and a loopback resolver. 52 packets.
- No packet for: empty scope, ended run, failed audit (the real ledger, unable to grow).
- Blocked destination: DNS queries only, as many as audit records; nothing to port 443.
- Permitted: 2 queries and 3 connections, matching the audit records.
- Gaps: DNS 204 ms (limit 200), connections 1.003 s and 1.003 s (limit 1 s).
- Nothing else left the interface.

HTTP request rate is not measured on the wire (it is encrypted); tests cover it.

## After independent review (M1-C-R1)
Six findings, all reproduced and fixed. Candidate `f6cf0f9` replaces `79ce787`; the figures
above describe `79ce787`. See `M1-C-R1-CLOSURE.md` and `M1-C-ACCEPTANCE-REQUEST.md`.

## Defects found and fixed
| # | Found at | Defect |
|---|---|---|
| 1 | Step 3 | An empty first `nameserver` line fell through to the next one |
| 2 | Step 6 | Rates could be exceeded: a slot was counted before the audit write (51 ms apart under a 200 ms limit) |
| 3 | Step 6 | A `000` status line was returned as an HTTP response |
| 4 | Final review | Every DNS reply was recorded as "reply"; ADR-0010 requires distinct outcomes |
| 5 | Final review | An expired handle wrote an intent record and timed out instead of being refused (ADR-0011) |

The final review was made by the author of the code. **It is not an independent review.**

## Open
| Item | Note |
|---|---|
| CI and arm64 | NOT RUN. The branch is not pushed |
| Runner namespaces | Unknown whether capture can run there; the workflow warns "NOT RUN" if not |
| Independent review | None |
| Longer fuzzing | 3 min per target |
| M1-D | Linking into the command, `assessment.concurrency`, report fields for resolver and trust store, the shipped-binary loopback test |
| M2 | TLS protocol-version probing |
| Trust store | Recorded as "system" only |
| Planner | Still flags declared public ranges with the coarse M1-B list |
| Rate across runs | Per process (existing limitation) |

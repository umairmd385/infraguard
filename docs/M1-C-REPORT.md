# M1-C qualification report
Date: 2026-12-07. **Not an acceptance.** Branch `m1-c/network-guard`, not pushed.
Plan: `docs/superpowers/plans/2026-12-07-m1c-network-guard-plan.md`.

## Built
Destination table (`netaddr`); `netguard`: scoped handles, audit before action, one resolver
with pinned answers, pinned dial with TLS and one `GET /`, pacing, revocation watch.
**`netguard` is not linked into the command**; no InfraGuard binary sends traffic yet.

## Qualification (linux/amd64, go1.27.4, one development host)
| Check | Result |
|---|---|
| Fuzz `FuzzJudge` (DNS replies) | 3 min, 7.9 million inputs, no failure |
| Fuzz `FuzzReadHead` (HTTP headers) | Found a defect (below); after the fix, 3 min, 6.1 million inputs, no failure |
| Cancel in flight, 100 times each: DNS query, connect, handshake, header read | Worst 1.5 ms |
| Revoke in flight, 100 times each, same four | Worst 452 ms |
| Cancel while waiting for a rate slot, 100 times | Worst 0.9 ms |
| Packet capture | Pass (below) |
| `Check()` cost | 44 us small document; 27 ms with 10 MiB |
| gofmt, vet, `-race`, mutations, `govulncheck` | See the last section |

For handshake and header read the time is to the server seeing the socket close; for DNS and
connect it is to the call returning. Not a guarantee under every kernel or filesystem
condition, and packets already sent cannot be recalled.

## Packet capture
`scripts/qualification/packet-capture.sh`: user, mount and network namespaces, every packet
leaving `lo` recorded, real audit ledger. Production destination policy, port 443 and default
rates; the differences are a fixture root certificate and a loopback resolver.
- No packet for: empty scope, ended run, failed audit (that case uses a fake ledger).
- Blocked destination: DNS queries only, as many as audit records; nothing to port 443.
- Permitted: 2 queries and 3 connections, matching the audit records.
- Gaps: DNS 205 ms (limit 200), connections 1.004 s and 1.004 s (limit 1 s).
- Nothing else left the interface.

HTTP request rate is not measured on the wire (it is encrypted); tests cover it.

## Defects found at this step, fixed
1. **Rates could be exceeded.** A slot was counted before the audit write, so a slow write
   followed by a fast one bunched sends (reproduced: 51 ms apart under a 200 ms limit). The
   interval now runs from the send.
2. A `000` status line was returned as an HTTP response.

## Open
| Item | Note |
|---|---|
| CI and arm64 | Nothing here has run in CI or on arm64 |
| Runner namespaces | Unknown whether capture can run there; the workflow warns "NOT RUN" if not |
| Independent review | None |
| Longer fuzzing | 3 min per target |
| M1-D | Linking into the command, `assessment.concurrency`, report fields for resolver and trust store, the shipped-binary loopback test |
| M2 | TLS protocol-version probing |
| Trust store | Recorded as "system" only |
| Planner | Still flags declared public ranges with the coarse M1-B list |
| Rate across runs | Per process (existing limitation) |

## Final checks
Code at `3f932f6`:
- gofmt, build, vet (amd64, arm64; `netguard` also darwin): pass.
- `go test -race`: `netguard` 8 repeats, other packages once, all pass. `findings` was run
  without `-race` (pass); its code is unchanged by M1-C.
- Mutation catalogue: 58 of 58 caught.
- Packet capture re-run: pass.
- `govulncheck` v1.10.0: no vulnerabilities (run before a test-only fix).

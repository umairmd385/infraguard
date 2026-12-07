# M1-C: guarded networking, implementation plan (revision 2)
Status: **authorised 2026-12-07** (M1-E-R2 accepted). Step 0 approved (ADR-0014, `docs/M1-C-DESTINATIONS.md`); steps 1 to 6 done; see `docs/M1-C-REPORT.md`. Final local qualification: `docs/M1-C-ACCEPTANCE-REQUEST.md`. Not accepted. `netguard` is not linked into the command (M1-D).

Step 5 notes: pacing has no bursts. The guard re-reads authorization every 500 ms while
open, so revocation interrupts work in flight (the `Check()` cost above applies: about 5%
of one core with a 10 MiB approval document). Waiting for a rate slot counts against the
operation and check deadlines. `assessment.concurrency` is not enforced here (M1-D). The
1 s cancellation target was tested once per run and phase, not the planned 100 times
(step 6).

Step 4 notes: the per-target TCP (30) and HTTP (10) caps are in; rate limits are step 5.
The trust store is recorded as "system" only: the bundle in use is not identified.
Cancellation is tested during handshake and header read, not yet during TCP connect.
TLS protocol-version probing for `tls.protocols` is not built (M2). Loopback is reachable
only through unexported fields set by this package's tests.

Step 3 notes: `miekg/dns` v1.1.74 added; `govulncheck` v1.6.0 found no vulnerabilities.
DNS rate limits arrive at step 5 (the 50,000 per-run cap is in). Reply fuzzing is step 6.
The import rule is enforced by a test in `netguard`.

Step 2 notes: budgets, and the re-check after waiting for them, arrive at step 5. `Check()`
cost (O-C1) measured on the 12-core development host: about 44 us with a small approval
document, 27 ms with a 10 MiB one; each action checks twice. No optimisation made.
Spec: ADR-0002, 0010, 0011, 0013; SAFETY-CONTRACT; CAPABILITY-MATRIX; RESOURCE-LIMITS.

## Structure
| File | Responsibility |
|---|---|
| `internal/netaddr` | Full destination table, IPv4 and IPv6 |
| `internal/netguard/guard.go` | `Open(run *authz.Run, root string)` creates the storage itself from that run; no caller supplies a store or an identifier. Issues handles |
| `netguard/handle.go` | Opaque, bound to run, check, asset, operations, ports, budget, deadline |
| `netguard/resolve.go` | One resolver, UDP and TCP, validation, run-local pinning |
| `netguard/dial.go` | Pinned dial, dial-time re-check, TLS, one `GET /` |
| `netguard/budget.go` | Global, per-name and per-IP limits |

## Handle permissions
Exact: asset, operation (`dns:<name>:<type>`, `tcp:<port>`, `tls`, `http:GET`). Derived names
(`_dmarc.`, `<selector>._domainkey.`, CAA parents, CNAME targets) are **query-only**:
deriving or discovering a name never creates authorization. A name that is independently in
scope keeps its own authorization even when another name's CNAME points to it. Zero, closed, foreign or out-of-set use is refused,
recorded and fails the check.

## Order of every network action
1. Handle open; `authz.Run.Check()` passes; store healthy.
2. Wait for budget (interruptible).
3. Re-run `Check()`; append the intent to the audit ledger durably.
4. Act under a context cancelled by either run, with its own deadline.
5. Before releasing any result: `Check()` again; otherwise discard.

Cached DNS answers are addresses only, never an authorization: steps 1-5 apply to each use.

## DNS
- Library: evaluate first against A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, DS, DNSKEY.
  Candidates: `miekg/dns` (all types parsed, new dependency, check maintenance and where
  its successor lives) and `x/net/dns/dnsmessage` (present, but CAA, DS and DNSKEY would
  need our own decoders). **Prefer a library that parses all ten**, so we write no wire
  parser. Decide at step 0 with a short ADR.
- Reply: source, port, ID, question, type, class; bounded size, records, CNAME depth, loop
  detection; TCP fallback to the same endpoint.
- A and AAAA both resolved and **all** addresses validated before any target connection;
  one forbidden address blocks the target. Pinned for the run.
- No OS resolver, search list, hosts file, proxy or second resolver.

## Destinations, TLS, HTTP
- Tables checked against the current IANA special-purpose registries and cloud provider
  documentation, with the date and sources recorded; cloud endpoints blocked everywhere,
  including as resolvers (O-9). Configure another resolver explicitly where the host
  default is blocked (for example a local stub); nothing is chosen automatically.
- Address and authorization re-checked in the dial control hook.
- TLS: recorded system trust store; start refused with `GODEBUG`, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`; no application data over an unverified connection.
- HTTP/1.1, no reuse, no proxy, headers at most 64 KiB, body never read or stored.

## Limits and cleanup
Global, per-hostname **and per-destination-IP** buckets (names sharing an address share its
budget). Per-operation, per-check and run deadlines. Every socket and goroutine closed on
completion, error or cancellation.

## Enforcement of the boundary
A test over the whole module's imports and selected identifiers: outside `netguard`, refuse
`net` (but `net/netip` and `net/url` allowed), `net/http`, `crypto/tls`, socket syscalls
(`syscall`/`unix` Socket, Connect, Bind, Sendto), DNS client packages and `os/exec`. This
is a development safeguard, not an operating-system sandbox. Dependencies are reviewed
separately.

## Loopback in tests
An unexported test policy inside `netguard`, unreachable from config, flags or environment.
The production policy still refuses loopback targets, with a test on the shipped binary.
The resolver exception stays as ADR-0010 defines it.

## Sequence (test-first)
| # | Step | Evidence |
|---|---|---|
| 0 | DNS library ADR; destination table sources | Reviewed before code |
| 1 | Destination policy | AT-07, 09, 10; every range |
| 2 | Handles, run-identity match, audit-before-action | AT-05, 06; failed audit sends nothing |
| 3 | Resolver and pinning | AT-08, N26, N40-N43 |
| 4 | Dial, TLS, HTTP | No proxy, no reuse, no body |
| 5 | Budgets, cancellation, cleanup | AT-12, N37 |
| 6 | Qualification | DNS fuzzing, mutation per control, packet capture, `Check()` cost measured |

## Cancellation tests
During: limiter wait, DNS query, TCP connect, TLS handshake, header read. Each: operation
returns, late result rejected, socket closed, no goroutine left. Target for qualification:
socket closed within 1 s in 100 repetitions on the test host. **Not a guarantee** under
every kernel or filesystem condition, and packets already sent cannot be recalled. A gap
remains between the last check and the system call.

## Packet-level verification
In an isolated network namespace with local fixtures:
- **Zero prohibited target traffic** for empty scope, ended run, failed audit, blocked
  destination. DNS queries needed to learn a destination are expected and listed
  separately, each matching an audit record.
- Rates never above configuration.
- If a namespace cannot be created unprivileged on the CI runner, say so; do not
  substitute a mock and call it packet evidence.

## Open items
| ID | Item |
|---|---|
| O-C1 | `Check()` re-reads files (up to about 10.5 MiB). Measure at step 2; propose any optimisation explicitly. Not weakened meanwhile |
| O-C2 | The M1-A test bans `net` from the binary; replaced by the module-wide rule when M1-D links `netguard` |
| O-C3 | Whether unprivileged namespaces work on the runners |

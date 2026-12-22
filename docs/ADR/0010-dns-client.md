# ADR-0010: Controlled DNS client against one explicit resolver
Status: Accepted at M0 (2026-12-04). Resolves M0-B03.
Note (2026-12-22): library chosen in ADR-0014. **Not met** by the provider egress proxy, which uses the system resolver without audit records (SAFETY-CONTRACT G2).

**Decision.** `netguard` controls DNS exchanges with exactly one resolver per run. Wire
format encoding and parsing use a maintained library (chosen at M1-C); InfraGuard does
not write its own parser.
- Resolver: `dns.resolver` (IP and port) from config; if empty, the first `nameserver`
  in `/etc/resolv.conf`. Recorded in report and audit. No fallback to another resolver
  or to the OS stub.
- No search suffixes (names are fully qualified), no `/etc/hosts`, no mDNS.
- UDP with random ID and source port; TCP on truncation. Bounds in RESOURCE-LIMITS.
- A and AAAA are both queried. An empty answer is fine. A failure of either query fails
  the target. Every address in both is validated; one forbidden address blocks all.
- CNAMEs are followed to a bounded depth, loops rejected. CNAME names never become
  targets; their addresses face the same destination policy.
- Cache lives for one run. Pinned addresses do not change within a run.
- DNSSEC: report presence of DS/DNSKEY records. The resolver's AD bit is recorded as a
  resolver claim. Validation is not performed and is reported UNKNOWN.

### Resolver address and precedence
Checks run in this order; the first failure wins.
1. The address is a literal IP (no hostname, no zone identifier), unmapped first.
2. **The always-blocked cloud endpoint list (SAFETY-CONTRACT) applies. The resolver
   exception never overrides it**, whether the address came from config or `resolv.conf`.
   Unspecified, multicast and broadcast addresses are refused too.
3. Otherwise private, loopback, link-local and public addresses are allowed, for DNS
   messages to that address and port only, never for target traffic.

A refused configured resolver is exit 2; a refused or unusable system resolver is exit 6.
The next `nameserver` is not tried.

IPv6 forms that carry an IPv4 address are refused as resolvers: NAT64 (`64:ff9b::/96`,
`64:ff9b:1::/48`), IPv4-compatible, IPv4-translated, 6to4, Teredo and ISATAP (M1-A-R1).
Operator-chosen NAT64 prefixes cannot be recognised.

### Port and transport
Default port 53. `dns.resolver` is `IP` or `IP:port` (IPv6 with a port in brackets). A
different port is used only when written there; `resolv.conf` always means 53. Allowed
1-65535 except 853. Any port speaks plain, unencrypted, unauthenticated DNS over UDP, with
TCP fallback on the same address and port. DoT and DoH are unsupported. The port is
recorded in report and audit.

### Reply validation
A reply is used only if: it comes from the queried address and port on the query's own
socket; transaction ID matches; it is a response to a standard query; exactly one
question, matching name (case-insensitive), type and class; it parses completely within
limits. Address records count only when owned by the queried name or by a name on its
CNAME chain; other records, including additional and authority addresses, are ignored.
Mismatched or malformed datagrams are discarded and never yield destinations; waiting
continues until the deadline, up to the discard limit, then ERROR. A truncated reply's
data is discarded before TCP retry. SERVFAIL, REFUSED and other failures are ERROR;
NXDOMAIN and empty answers are distinct, recorded outcomes.

### Budgets, cancellation, audit
Every query, retry and TCP fallback counts against the DNS rate and run budgets, runs
under the Snapshot context (interrupted on cancel), and is audited: name, type, resolver
address and port, transport, outcome, discarded count. If audit fails, no query is sent.

**Alternatives.** `net.Resolver`: applies host files and search rules and cannot query
CAA, DS or DNSKEY. Local DNSSEC validation: large, error-prone, deferred.
DNS-over-HTTPS: adds a third party by default.
Hand-written wire parser: needless attack surface. Exempting provider resolver addresses
from the blocked list: see residual risk and O-9.

**Residual risk.** A hostile or poisoned resolver can lie, including to public addresses
the operator does not control. Pinning does not establish ownership. Split-horizon
setups must name their resolver.
**Known consequence:** Azure's default resolver is `168.63.129.16`, and Compute Engine
Linux VMs use `169.254.169.254` (`fd20:ce::254` on IPv6-only). Both are on the blocked
list, so a host whose `resolv.conf` names them directly is refused until `dns.resolver`
names another resolver, which may not resolve private zones. A local stub such as
`127.0.0.53` is allowed even if it forwards to those addresses: the rule governs only the
address InfraGuard itself contacts.

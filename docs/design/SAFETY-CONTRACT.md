# Safety contract
Status: Accepted at M0 (2026-12-04). Implemented except for the gaps listed below; not qualified (M1-Q) and not externally reviewed. These rules cannot be relaxed by configuration or flags.
Limits: RESOURCE-LIMITS.

Live quick scans have a separate trust boundary described in
[ADR-0016](ADR/0016-explicit-live-scan-targets.md). They require explicit targets
and operator acknowledgement, plus an explicit unsafe compatibility opt-in.
Their collectors run outside `netguard`. Native Kubernetes audit collection uses
the pinned transport described in [ADR-0017](ADR/0017-pinned-kubernetes-collection.md).
The connection belongs to `netguard` ([ADR-0019](ADR/0019-guard-owned-cluster-transport.md)); responses are
processed in the same process ([ADR-0020](ADR/0020-remove-collector-worker.md)). The only socket call outside
the guard is the unnamed local pair of the sandbox worker, which has no production caller.
Native AWS audit collection uses the pinned connection of
[ADR-0021](ADR/0021-pinned-aws-collection.md).
Generated legacy collection scripts require `INFRAGUARD_UNSAFE_LEGACY_COLLECTION=1`.

## Requirements
| ID | Requirement | Enforcement | First |
|---|---|---|---|
| S01 | Deny by default | netguard acts only on a Handle it issued from the Snapshot | M1-B |
| S02 | Exact hostname, canonical | Rules below; no wildcard or suffix match | M1-B |
| S03 | Rebinding protection | Resolve, validate all, pin, dial IP, re-check at dial | M1-C |
| S04 | Block private, loopback, link-local, metadata | Destination policy below | M1-C |
| S05 | IPv4 and IPv6 validation | `net/netip`; unmap first | M1-C |
| S06 | Redirect validation | Not followed; `follow_redirects: true` is refused in this build. If ever enabled: each hop is authorized again; same port and https only; max 3 | M2 |
| S07 | Global and per-target rate limits | Separate DNS, TCP and HTTP budgets | M1-C |
| S08 | Timeouts, cancellation | `context` everywhere; sockets closed on cancel | M1-D |
| S09 | No shell execution, except the embedded collector scripts that `scan` runs with bash (ADR-0015) | argv arrays; verified absolute path; import and lint checks | M1-A |
| S10 | Scanner isolation | ADR-0003 qualification before any execution | M3-S |
| S11 | Redaction | Allowlist capture, then redaction, on every output path | M1-A |
| S12 | Secure report storage | ADR-0007 | M1-E |
| S13 | Fail-closed config | Any error means no traffic | M1-A |
| S14 | No scope expansion | Discovery cannot create scope or Handles | M1-B |
| S15 | Audit trail | If it cannot be written, no traffic; mid-run failure stops | M1-E |
| S16 | Dependency integrity | go.sum; embedded reviewed manifest; execute the verified private copy | M1-A (Go), M3-S (binaries) |
| S17 | Resource limits | RESOURCE-LIMITS | M1-A onwards |
| S18 | No modification | Only read operations; cloud modules need read-only identities | M2 |
| S19 | No exploitation, destructive tests, credential guessing | No such code or option | all |
| S20 | Explicit completion | ADR-0008 | M1-D |

No silent fallback: if a control cannot be established, refuse.

**Gaps closed on 2026-12-22.** G1-G8 are closed in code and their numbers are not reused.
One scanner is enabled since 2026-12-23: Nuclei v3.11.1 on linux/amd64, for
`active.vuln-check`, labelled **experimental**. No other scanner control has been exercised by
a real scanner, and M1-Q, M4-S qualification on arm64 and external review are still pending.
This is an owner decision against the M4-S wiring gate. Note:

- `active.port-scan`, `active.service-detection` and `active.web-passive` are switched off
  (`SKIPPED`): the nmap ones because nmap's port scan does not go through the proxy, ZAP until
  a passive-only invocation exists (S19).
- `active.vuln-check` runs only the hash-pinned `GET` templates in `internal/active/templates`,
  and only with the grant activity `vuln-check-reviewed` and control proof. Its requests travel
  inside TLS tunnels: S07's request rate is kept by the scanner itself, and S18 rests on the
  template rules that `internal/active` tests.
- The scanner's loopback bridge opens a connection to the egress proxy only once the scanner
  sends a byte; a connection that sends none is closed and not recorded.
- A sandboxed program that connects to the proxy socket directly may not also read a repository
  or input directory. A named pipe inside a scanned directory has not been tested.
- The sandbox needs Linux 5.12 or later. The process limit is exact from 5.14; on older
  kernels it counts every task of the user and fails early. Its memory limit is per process.
- The sandbox system-call filter is a denylist and has been run on amd64 only.
- Requests inside a proxy tunnel are not visible: the connection is recorded and paced.
- With only `subfinder` or `amass` consented, no destination is permitted: their source hosts
  have not been reviewed.

## Hostname canonicalisation
Lowercase; strip one trailing dot; IDNA lookup rules, match on the ASCII form. Reject
empty or over-length labels, `%`, userinfo, embedded ports, anything an IP or legacy
`inet_aton` parser would read as an address (`2130706433`, `0x7f.1`, `010.0.0.1`), and an
all-numeric final label. Derived names (`_dmarc.<name>`, `<selector>._domainkey.<name>`,
CAA parents) may be queried at the resolver only and never become connectable.

## Destination policy
Applies to connections to targets. The resolver exception (ADR-0010) lets the configured
resolver be private or loopback, for DNS messages only. **The cloud endpoint list below is
unconditional and takes precedence over that exception.**
Unmap `::ffff:0:0/96` first. `public` network: globally routable unicast only. Blocked:

- IPv4: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`,
  `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`,
  `203.0.113/24`, `224/4`, `240/4`
- IPv6: anything outside `2000::/3`, plus `2001::/23`, `2001:db8::/32`, `2002::/16`,
  `3fff::/20`; zone identifiers
- Cloud endpoints, **blocked on every network**: `169.254.169.254`, `169.254.170.2`,
  `169.254.170.23`, `fd00:ec2::254`, `fd00:ec2::23`, `fd20:ce::254`, `100.100.100.200`,
  `168.63.129.16`, `fd00:c1::a9fe:a9fe`
- Never a target on any network, though usable as the resolver: `fd00:ec2::253`
- IPv4 transition forms (NAT64, IPv4-compatible and -translated, 6to4, Teredo, ISATAP)

The last two entries, and `fd00:c1::a9fe:a9fe`, were approved at M1-C step 0 (2026-12-07).

`private` network: only addresses inside the grant's CIDRs, which must lie within
`10/8`, `172.16/12`, `192.168/16`, `100.64/10` or `fc00::/7`. Never loopback, link-local
or the cloud endpoints.

If any address returned for a name is blocked, the whole target is blocked. Verify both
lists against IANA registries and provider documentation at each release.

## Environment (boundary B7)
Proxy variables, `SSL_CERT_FILE`, and `SSL_CERT_DIR` are ignored (netguard uses only
the pinned OS trust snapshot below and never Go's system pool). Startup is refused
if `GODEBUG` is set, because it can change Go runtime and TLS behaviour. Child
processes (M3+) get a constructed environment without `GODEBUG`, `SSL_CERT_FILE`, or
`SSL_CERT_DIR`.

## Trust snapshot (M2-0 P5)
Certificates are verified only against a snapshot taken once per run, before any storage
or network action. The Go runtime's system pool is never used.

| Order | Source ID | File |
|---|---|---|
| 1 | `debian-ca-certificates` | `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Alpine) |
| 2 | `rhel-ca-trust` | `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` |
| 3 | `suse-ca-bundle` | `/var/lib/ca-certificates/ca-bundle.pem` |

- The first file that exists is selected. If it cannot be used the run is refused; no
  later source is tried. There is no configuration option and no environment override.
- File rules are those of ADR-0012: no symbolic link in the path, regular file with one
  link, owned by root or the current user, not group or world writable, in directories of
  the same kind. At most 4 MiB and 1000 certificates.
- Only `CERTIFICATE` blocks without headers, blank lines and `#` lines are allowed. Any
  other content, an unparsable certificate or no certificate refuses the whole bundle.
- The bytes are read once; the SHA-256 and the pool are made from them. Later changes to
  the file affect only later runs.
- Source ID and digest are written to the ledger and the report.
- A snapshot says what was trusted, not that a root is publicly trusted: locally added
  roots are in these bundles too. No finding may infer public trust from it.

Refused, with no fallback: hosts or images without one of these files (`scratch`,
distroless without the Debian path), and user namespaces in which root-owned files show
another owner.

## Output
All report, log, error and panic text passes through one sink that redacts, strips
control characters and bounds length (in HTML and JSON documents, control
characters are replaced and layout kept; redaction happens where findings are built). Errors carry a code and safe fields; raw remote
bytes and file contents are not echoed. A recovered panic prints a code, not its value.
Runtime fatal traces bypass the sink (LIMITATIONS).

## How operations end, and what the records can tell apart (IG-M2-P4-L02)
| Ending | Connection actions (TCP, TLS, HTTP) | DNS attempts | Check result |
|---|---|---|---|
| the caller's own deadline | `timeout` | `failed` | `ERROR cancelled` or `timeout` by who ended first |
| the operation's own timeout | `timeout` | `timeout` | `ERROR timeout` |
| the handle's deadline (the check's hard deadline) | `timeout` | `failed` | `ERROR timeout` |
| explicit cancellation by the caller | `cancelled` | `failed` | as the caller ended |
| the handle released | `cancelled` | `failed` | n/a |
| run cancelled, authorisation expired, or revoked | `cancelled` | `failed` | `ERROR cancelled`, run aborted |
| authority ended before the step | `not-sent` | `not-sent` | as above |

What the records cannot distinguish: a caller's deadline from the operation's or the
handle's, in connection actions (all `timeout`); explicit cancellation from the run's end,
and cancellation from expiry from revocation (all `cancelled`, though the run's context
carries a distinct cause); a cancelled DNS attempt from any other failure (`failed`).
Nothing in this repository claims otherwise. A caller's deadline was recorded as
`cancelled` before F0.

# Threat model: the auditor itself
Status: Accepted at M0 (2026-12-04). Controls are implemented (see SAFETY-CONTRACT for the limits of the scanner controls); not qualified (M1-Q) and not externally reviewed. Update at every milestone. Boundaries B1-B8: ARCHITECTURE.

**Assets:** authorization decisions, provider keys, reports, audit log, the operator's
host and network position, third parties who could be scanned.
**Untrusted:** DNS answers, target and provider responses, scanner binaries, templates
and output, discovery data, repository contents, input files until validated.
**Trusted:** the operator, host kernel, Go toolchain. A malicious operator is out of
scope; these controls address mistakes and hostile inputs. The configured resolver is
trusted only to the extent ADR-0010 states.

## T01-T20
| ID | Threat | Controls | Residual risk |
|---|---|---|---|
| T01 | Unauthorised target | S01, S02, S14, grants | Operator declares falsely |
| T02 | SSRF / rebinding to internal or metadata | S03-S05 | New metadata addresses |
| T03 | Redirect escape | S06 | |
| T04 | Proxy, resolver bypass or spoofed reply | Proxies ignored; ADR-0010 address rules and reply validation | Hostile resolver; on-path forgery of plain DNS |
| T05 | Command or argument injection | S09; values never begin with `-` | Tool parsing |
| T06 | Scanner escapes scope | S10 | Kernel flaws |
| T07 | Trojaned binary or template | S16 | Bad when pinned |
| T08 | Template executes code or calls out | Reviewed allowlist (not implemented, so the check is switched off) | Review error |
| T09 | Hostile output exhausts or corrupts | S17, fuzzing | |
| T10 | Terminal or HTML injection | Output sink; contextual escaping | |
| T11 | Secret leak | S11 | Tools needing keys in files; fatal traces |
| T12 | Report theft or overwrite | S12 | No encryption at rest |
| T13 | Audit or report tampering | Hash chain; external copy made with `anchor` | Rewrite by writer without an external copy |
| T14 | Production disruption | S07, S08 | Fragile services; parallel runs |
| T15 | Config tricks | S13 | |
| T16 | Compromised Go dependency or release | Few deps, `govulncheck`, publisher signatures required by the release workflow | Upstream compromise, stolen signing key or untrusted key enrollment |
| T17 | Privilege abuse | Unprivileged | Sandbox helper if chosen |
| T18 | Malicious repository | Offline sandbox; containment | Parser flaws |
| T19 | False assurance | S20, ADR-0008 | Readers ignore coverage |
| T20 | InfraGuard used to attack | No exploit code; identifying User-Agent | Source can be modified |



## T21-T35 (all accepted)
| ID | Threat | Boundary | Preventive control | Enforcement point | Negative test | Residual risk | Milestone |
|---|---|---|---|---|---|---|---|
| T21 | Authorization changes mid-run | B1 | Snapshot; cancel on change | authz watcher | AT-03, N21 | Seconds of latency; sent packets | M1-B |
| T22 | Clock rollback | B7 | Monotonic deadline; drift abort | authz | N22 | Wrong clock at start | M1-B |
| T23 | Path replacement races | B5 | Directory handles | store, config | AT-13, AT-14 | Same user or root | M1-A, M1-E |
| T24 | Concurrent runs corrupt reports | B8 | Unique run directory; exclusive create | store | AT-15 | Exclusive lock on the report directory: a second audit is refused | M1-E |
| T25 | Disk exhaustion | B5 | Caps, free-space check, reservation | store | AT-16 | Others filling disk | M1-E |
| T26 | Excessive aliases or records | B2 | DNS bounds | netguard | N26 | | M1-C |
| T27 | Confused deputy between modules | B8 | Scoped Handles | netguard | AT-05 | Malicious in-process code | M1-C |
| T28 | Reuse or HTTP/2 bypasses accounting | B3 | HTTP/1.1, no reuse, request budgets | netguard | AT-12 | | M1-C |
| T29 | Sensitive data in temporaries | B5 | In run dir, 0600, cleaned | store | N29 | Crash leftovers; swap; no secure erase | M1-E |
| T30 | Malicious environment | B7 | Refuse listed variables; ignore proxies | cmd, runner | N30 | Unknown variables; loader variables act before the program | M1-A |
| T31 | Incomplete report read as success | B5 | Publish marker; three dimensions | store, policy | AT-18, AT-23 | Consumers ignoring fields | M1-D, M1-E |
| T32 | Authorization leaks between runs | B8 | Handles bound to run ID; no persisted permission | netguard | AT-06 | | M1-C |
| T33 | Unsupported platform weakens security | B7 | Probe and refuse | cmd | AT-24 | Probe incomplete | M1-A |
| T34 | Oversized or malicious config | B1 | Bounds before and during parse | config | AT-19 | Parser library flaws | M1-A |
| T35 | Report schema downgrade | B5 | Version checks | report, diff | N35 | Hand-edited reports | M1-E, M6 |

T21/T22 and T24/T32 are related but kept separate because their tests differ.

## Live collection and release trust

Live `scan` invokes trusted local tools with the operator's credentials. Its
explicit target and acknowledgement reduce accidental targeting. Kubernetes
credential plugins and changes to local configuration can still redirect traffic
or execute code. Collector traffic is outside `netguard`, and a target name does
not prove authorization. Use offline snapshots or the recorded `audit` path when
those boundaries are required. See [ADR-0016](ADR/0016-explicit-live-scan-targets.md).

Release signatures authenticate artifact bytes and names against an independently
enrolled key. A compromised runner or signing key can produce valid signatures
for malicious artifacts. Protect workflow changes, release tags and key access.
Runner-generated provenance is not independent evidence of a clean build.

Native Kubernetes collection uses the grant-pinned transport in [ADR-0017](ADR/0017-pinned-kubernetes-collection.md), owned by `netguard` ([ADR-0019](ADR/0019-guard-owned-cluster-transport.md)). Its restrictions are application-enforced. A compromised process or overprivileged token remains a risk. The process that holds the token also parses the responses ([ADR-0020](ADR/0020-remove-collector-worker.md)) and is not OS-confined. Native AWS collection ([ADR-0021](ADR/0021-pinned-aws-collection.md)) holds static or session keys in the same process under the same limits.

## Unified assessment and vault boundary

Unified live plans require separate per-source authorization and confidential
reporting. Plan files alone confer no authority. Local publication verification
establishes consistency within the local store. Independent anchors are
required to detect full rewrites and establish publisher authenticity.

The Linux vault protects stored keys with ownership and permissions. A
compromised process, account or host administrator can access key material or
roll back the complete vault. Rotation preserves historical keys and does not
re-encrypt old evidence. Backups, external anchors and recovery drills require
separate controls. Crash, exhaustion and power-loss durability remain
unqualified for the current candidate. See the
[Phase 18A review](../project/PHASE-18A-SECURITY-REVIEW.md).

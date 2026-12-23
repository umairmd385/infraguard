# Scanner adapter specification
**Implementation status:** adapters exist (`internal/passive`, `internal/active`,
`internal/repo`, `internal/sandbox`). `internal/sandbox/manifest.json` holds one entry, Nuclei
v3.11.1 for `linux/amd64` (TLS download only: the release's checksum file carries no signature
that was verified), so `active.vuln-check` runs, **experimental and not independently
reviewed**. Native Shodan and Censys clients do not need a binary. **Not met:** arm64, M4-S
qualification and independent review. ZAP stays switched off (its quick scan is not passive).

**Nuclei:** command line fixed in `internal/active/nuclei.go`; the proxy is passed with `-p`,
because Nuclei ignores the proxy variables. Templates are copied unmodified from
nuclei-templates v10.5.4 (MIT), pinned by SHA-256 in `internal/active/templates.go` and held to
`GET`/`HEAD`, `http` only, inline paths, no redirects, credentials, out-of-band or code, by
`templates_test.go`. Adding or updating one is a code review. `-dut` also requires each
upstream signature.

**Canary:** before the first scanner of a run starts, probes inside a sandbox must fail to write
to the read-only trees and to reach a listener on the host's loopback; otherwise no scanner
starts. It runs in the runner, not in the adapter's `Preflight`, and builds only the no-egress
profile: the egress-proxy profile of active scanners is not probed.

**Gitleaks:** it is given its own configuration (built-in rules only) and ignore path, and
`gitleaks:allow` comments are ignored. A `.gitleaksignore` at the top of the tree is masked with
an empty file; if it is not a regular file, the check is `SKIPPED repository_ignore_file`. This
has been checked against the Gitleaks source and fake binaries only, not a real Gitleaks.

Status: Accepted at M0 (2026-12-04). Boundary and qualification: ADR-0003. **No external program
runs before its sandbox class is qualified (M3-S offline and passive; M4-S active).**

## Contract
| Step | Obligation |
|---|---|
| `Describe` | ID, class (`passive`, `active`, `offline`), versions, capabilities |
| `Preflight` | Manifest digest matches; sandbox established; canary passes |
| `Plan` | argv from Snapshot values and pinned settings; no free-form arguments |
| `Execute` | Runner starts it, bound to the Snapshot context |
| `Parse` | Strict and bounded; unknown or malformed is ERROR |
| `Attribute` | Drop and log out-of-scope results (passive: record as `discovered`) |

## Runner
Verified private copy by absolute path; no shell; constructed environment; empty HOME and
working directory; stdin closed; no inherited descriptors; unprivileged; no update,
telemetry or template download; limits per RESOURCE-LIMITS; whole cgroup or namespace
killed on cancel. Non-zero exit, timeout or truncation is never PASS.

## Manifest and trust source
The manifest is a reviewed file in the InfraGuard repository, embedded in the binary.
Operators cannot add or override entries. Each entry: name, version, platform, SHA-256,
source URL, how it was verified (upstream signature or signed checksum where published;
otherwise "TLS download only", stated), licence, reviewer, date. Templates likewise.
InfraGuard does not download or bundle scanners. Licences need review before
redistribution. Consequence: a new scanner version needs an InfraGuard change.

## Providers (passive)
Responses are untrusted: TLS verified, size, page and record bounds, strict decoding, no
following of provider-supplied URLs off the provider host, rate and quota errors reported
as partial. Keys come from named environment variables and never appear in argv or logs.
Native API clients use netguard with a provider-endpoint operation.

## Per-tool constraints (verify when adopted)
| Tool | Constraint |
|---|---|
| Subfinder, Amass | Passive only, proven by sandbox: no route to targets |
| Shodan, Censys | Prefer native API clients |
| Nmap | TCP connect first; closed flag and script allowlist; no intrusive scripts |
| httpx | Probably redundant with native HTTP; justify before adding |
| Nuclei | Hash-allowlisted templates; no code, headless or out-of-band |
| ZAP | Passive baseline only; active scan needs its own design |
| Gitleaks | No network; never validates a secret; values not retained |

## Repository containment (M4)
The declared path is resolved once; the tree is exposed read-only to the sandbox from an
opened directory; symlinks leaving it are not followed; repository-supplied scanner
config and hooks are ignored.

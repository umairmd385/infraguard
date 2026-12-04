# Results, findings, evidence and storage
Status: Accepted at M0 (2026-12-04); not yet verified by implementation.

## Check states
| State | Meaning |
|---|---|
| PASS | Ran fully; control satisfied |
| FAIL | Ran fully; control violated |
| WARNING | Ran fully; needs human judgement |
| UNKNOWN | Ran, but evidence cannot decide |
| ERROR | Attempted and broke |
| SKIPPED | Planned, not attempted; reason required |
| NOT_APPLICABLE | Does not apply; reason code required (`no_mx`, `no_https_listener_declared`, `asset_kind`) |

A refused connection is not NOT_APPLICABLE. Run results are the three dimensions of
ADR-0008: execution, outcome, coverage.

## Severity and confidence
Severity `critical, high, medium, low, info` is impact if true. Confidence `high`
(directly observed), `medium` (strong inference), `low` (heuristic). Independent.
FAIL and WARNING create findings.

## TLS protocol results (per version 1.0 to 1.3)
| Result | Meaning | State mapping |
|---|---|---|
| `accepted` | Handshake negotiated that version | by policy: 1.0/1.1 FAIL |
| `rejected_by_server` | Server answered with a protocol-version alert | PASS for 1.0/1.1 |
| `inconclusive` | Other failure, possibly no shared cipher | UNKNOWN |
| `client_cannot_test` | This build cannot offer it (SSLv2/3, some ciphers) | UNKNOWN |

A failed handshake alone never proves the server disabled a version.
Certificates are inspected with verification done explicitly, reporting expiry, name and
trust errors separately; no application data is sent on an unverified connection.

## HTTP observations
One `GET /`, headers only, body unread. Findings state the method, path and status.
Other paths, methods and authenticated behaviour are not covered.

## Finding
```
finding_id, fingerprint, fingerprint_version, check_id, check_version,
asset {kind, name, resolved_ips}, state, severity, confidence, title, impact,
evidence[] {type, data, observed_at, truncated, sha256},
remediation {general, platform_specific[]}, verification, references[]
```

## Fingerprint v1
SHA-256 over the concatenation, each field prefixed by its 4-byte big-endian length, of
UTF-8: `ig-fp-1`, check ID, asset kind, canonical ASCII asset name, check-defined stable
key. Excludes time, IPs, evidence, severity and check version. A check that changes the
meaning of its key takes a new check ID. `diff` refuses to compare different fingerprint
versions. Published test vectors accompany M1-E.

## Report envelope
`schema_version` (major.minor), tool version, run ID, activity, network, config, grant and
document digests, effective policy, resolver, trust store, platform, start, end,
execution, outcome, coverage with counts and ratio, omitted counts, every planned check
with state and reason, findings.
Readers reject an unknown major version and never reinterpret an older report as a newer
one. Unknown fields within a major version are ignored only by readers, never by config.

## Evidence and redaction
Capture named fields only: selected headers, cookie names and attributes (never values),
public certificate fields, DNS records. No bodies; URL queries and userinfo removed.
Pattern redaction is a second layer and cannot catch every secret. No switch.
Temporaries live only inside the run directory with the same permissions.

## Storage
ADR-0007. `<output>/<run-id>/report.json` exists only when fully published. No encryption
at rest. A directory without it is an incomplete run; tools must not treat it as success.

## Audit log
One per run, JSON lines: start and end, operator account, digests, authorization
decisions, handles issued, blocked destinations, each query and connection, cancellations,
subprocess argv (redacted) and binary digest. Each line hashes the previous one. The
final hash and report digest are printed to stderr so CI logs hold an external copy.
This detects partial edits; it does not prevent a rewrite (external anchoring: M10).

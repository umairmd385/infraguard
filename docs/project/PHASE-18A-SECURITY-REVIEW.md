# Phase 18A source review

Review basis is source inspection of the proposed working tree. No build,
test, static analyzer, benchmark, fuzz, mutation or live assessment ran.
Review does not establish runtime correctness.

## Corrections

Historical live-plan imports now require a sealed report in addition to
successful local store integrity verification. This prevents a plaintext
publication from satisfying a confidential history requirement. The prepared
`TestHistoryRequiresSealedPublication` covers plaintext and wrong-key
selection. Store verification authenticates the envelope and ledger before
the selection check is used.

Vault management now refuses unsupported platforms with the standard
unmet-environment exit code before attempting filesystem operations.
`TestVaultRefusesUnsupportedPlatform` is prepared for qualification.

## Review boundaries

| Area | Source review and remaining concern |
|---|---|
| Authorization | Live plans require explicit opt-in, per-source authorization, bounded scope and existing guard bindings. Offline manifests only read local inputs. Revocation uses watched files and context cancellation. Timing under failure remains unverified. |
| Credentials and network | Bound AWS and Kubernetes paths reuse the guard. Application-only isolation remains the stated boundary. Independent network enforcement and real endpoint denial require separate evidence. |
| Publication | Missing, partial or unverified publications remain incomplete. Local ledger consistency does not authenticate a publisher. Independent signed anchors remain necessary. |
| Vault | Private owner-checked directories and files, no-follow access, nonblocking lock, exclusive key files and synced atomic metadata are used. Rotation retains old keys. Whole-vault rollback and host compromise remain possible. Crash and power-loss behavior are unqualified. |
| Lifecycle | Matching scope and conclusive check coverage are required for resolution. Unsigned baselines remain advisory. Local audit integrity lacks independent authenticity. |
| Policy | Bounded inheritance, exact finding IDs, expiry, revocation and coverage constraints remain in effect. Approval names are operator supplied and unauthenticated. |
| Parsers | Bounded static evaluation and strict JSON limit ambiguous inputs. Unsupported syntax and version forms remain incomplete. Independent version vectors and fuzzing are pending. |
| Secrets and output | Source minimization, redaction and contextual escaping reduce exposure. Unknown free-text secrets and downstream rendering require qualification. Explicit plaintext exports must be protected. |
| Filesystem and concurrency | Safe directory traversal, private files and exclusive publication are used. Real exhaustion, concurrent crash recovery and filesystem semantics remain unverified. |
| Errors and exits | Incomplete source results and policy violations remain distinct. CLI integration, cancellation timing and error propagation require native regression evidence. |

No new provider or product capability was added during Phase 18A. Runtime
findings may require changes and a new candidate identity.

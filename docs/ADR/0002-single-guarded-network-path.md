# ADR-0002: All native network traffic goes through one guard
Status: Accepted at M0 (2026-12-04).
Note (2026-12-22): **not met** by the provider egress proxy, which resolves with the system resolver (SAFETY-CONTRACT G2).

**Decision.** Only package `netguard` may resolve names or open sockets. It resolves
with its own client, validates every answer, and dials the validated IP literal while
keeping the hostname for SNI and Host. A dial-time control hook re-checks the address.
Environment proxies are ignored. CI fails if another package imports networking APIs.

**Alternatives.** Validate then let `net/http` resolve again: open to DNS rebinding.
Per-check validation: one forgotten check is a bypass. OS firewall for everything:
stronger, but needs privilege for harmless baseline checks.

**Consequences.** An import rule is a convention backed by review, not a sandbox. It
does not protect against a malicious dependency. Networks that require an HTTP proxy
are unsupported until an explicit design exists, because a proxy resolves names itself.

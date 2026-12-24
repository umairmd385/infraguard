# ADR-0001: Go, modular monolith
Status: Accepted at M0 (2026-12-04).

**Decision.** One Go binary with internal modules. Minimal dependencies. Persistence is
files, with no database in M1-M5.

**Alternatives.** Python: faster to write, harder to distribute and a larger runtime
supply chain. Rust: stronger guarantees, slower for this team. Plugin processes
(RPC): isolation we do not yet need, plus a new protocol to secure. Go `plugin`
package: platform limits and no isolation. SQLite: useful for history, not before M6.

**Consequences.** Adapters are compiled in; adding one needs a release. That is
deliberate: runtime-loaded adapters would be unreviewed code holding network access.
Revisit worker separation if InfraGuard ever runs as a shared service.

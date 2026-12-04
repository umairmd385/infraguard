# ADR-0004: Scope in config, grants in a separate file, DNS proof as evidence
Status: Accepted at M0 (2026-12-04). Execution binding is in ADR-0006.

**Decision.** Configuration declares scope and names at most one grant. A separate
grants file records authorization with assets, addresses, ports, activities, window,
approver and a reference to the written approval. DNS TXT is evidence of domain
control only.

**Alternatives.** One file: simpler, but routine edits can widen permission.
Cryptographically signed grants: useful where approver and operator differ; for the
single-operator model self-signing adds no assurance. `signature` is rejected as
unsupported until designed. Central authorization service: out of scope.

**Consequences.** Authorization is attested, not proven. Reports say so.

# InfraGuard M0-R1 design: overview and review guide

Status: **M0 APPROVED by the owner 2026-12-04. Only M1-A is authorised.**
Date: 2026-12-04. "InfraGuard" is a working name.

## Intent
A potentially open-source Go framework that assesses infrastructure its operator is
authorised to assess, correlates evidence and helps engineers remediate and verify.
External scanners are optional, untrusted components.

## Review order
1. [M0-REVIEW-TRACKER](../../M0-REVIEW-TRACKER.md) and [M0-ACCEPTANCE-REPORT](../../M0-ACCEPTANCE-REPORT.md)
2. [PRODUCT-REQUIREMENTS](../../PRODUCT-REQUIREMENTS.md), [ARCHITECTURE](../../ARCHITECTURE.md), [THREAT-MODEL](../../THREAT-MODEL.md)
3. [SAFETY-CONTRACT](../../SAFETY-CONTRACT.md), [AUTHORIZATION-MODEL](../../AUTHORIZATION-MODEL.md), [CAPABILITY-MATRIX](../../CAPABILITY-MATRIX.md), [RESOURCE-LIMITS](../../RESOURCE-LIMITS.md)
4. [CONFIG](../../CONFIG-SPECIFICATION.md), [FINDINGS](../../FINDINGS-SCHEMA.md), [CLI](../../CLI-SPECIFICATION.md), [ADAPTERS](../../SCANNER-ADAPTER-SPEC.md), [PLATFORM](../../PLATFORM-SUPPORT.md)
5. [TEST-STRATEGY](../../TEST-STRATEGY.md), [TRACEABILITY](../../REQUIREMENTS-TRACEABILITY.md), [ROADMAP](../../DEVELOPMENT-ROADMAP.md)
6. [ADR/](../../ADR/), [LIMITATIONS](../../LIMITATIONS.md), [SECURITY](../../../SECURITY.md)

## Approaches considered
| Approach | Trade-off | Verdict |
|---|---|---|
| A. Wrapper that runs scanners | Fast; safety depends on each tool | Rejected |
| B. Modular monolith, guarded native network, sandboxed scanners | One binary; native safety enforceable in-process; external needs OS support | Accepted in principle by review 1 |
| C. Controller and isolated workers | Strongest isolation; much more to secure | Deferred |

## Challenges to the original brief (not yet reviewed)
1. Scanners cannot be confined from inside Go.
2. "Assessed" is history, not an asset state.
3. No safety toggles.
4. Grants are separate from configuration.
5. Written authorization cannot be verified by software.
6. A local audit log is not tamper-proof.
7. Go may exit 2 on a crash.
8. JSON reporting arrives in M1; M7-M9 are independent.
9. Authenticated API testing is out of scope.

Open owner decisions: [LIMITATIONS](../../LIMITATIONS.md#open-owner-decisions).

# Release feature freeze

Scope is frozen for preparation of a standalone Linux CLI candidate.
The working tree remains **IMPLEMENTED_UNVERIFIED**. This document grants no
release approval. See the [capability matrix](PRODUCT-CAPABILITY-MATRIX.md) for
the exact included and excluded capabilities.

## Implementation and scope

- [x] Document scoped unified assessment and confidential vault integration.
- [x] Document provider, IaC, supply-chain and compliance exclusions.
- [x] Prepare source catalogue, implementation inventory and regression fixtures.
- [x] Record application-only isolation and local integrity limitations.
- [x] Preserve the Phase 9 candidate and historical evidence.
- [x] Stop feature expansion pending qualification.

Checked items indicate preparation and scope documentation only. They do not
assert runtime correctness or release readiness.

## Candidate and acceptance gates

- [ ] Authorize and freeze a canonical candidate with a recorded source identity.
- [ ] Complete Phase 18 build, static analysis and unit/integration tests.
- [ ] Complete race, fuzz, mutation, end-to-end and golden report campaigns.
- [ ] Complete native Linux amd64 and arm64 qualification.
- [ ] Verify independent confinement and packet evidence.
- [ ] Demonstrate bounded filesystem exhaustion and encrypted recovery.
- [ ] Verify publisher authenticity, provenance, SBOM and dependency review.
- [ ] Complete controlled SARIF ingestion and hosted qualification.
- [ ] Complete independent security review and resolve findings.
- [ ] Complete approved hardware durability acceptance and controlled pilot.
- [ ] Obtain separate authorization for tagging and publication.

All unchecked gates remain NOT_RUN or externally BLOCKED. Any source change
requires a new identity and appropriate requalification. Do not transfer
historical passes to this working tree.

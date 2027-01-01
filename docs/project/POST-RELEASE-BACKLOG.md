# Post-release backlog

These are proposals outside the frozen candidate. Prioritize them using
controlled pilot feedback, measured correctness and explicit owner decisions.
Version labels are planning suggestions without release commitments.

| Priority | Proposed work | Acceptance focus |
|---|---|---|
| 1 | Expand bounded AWS collection, proposed v1.1 | Read-only permissions, pagination, target binding and negative fixtures |
| 2 | Native Azure and GCP collection, proposed v1.2 | Explicit grants, credential expiry, denial tests and provider fixtures |
| 3 | Effective identity and Kubernetes runtime coverage, proposed v1.3 | Admission evidence, group and identity boundaries, conservative path claims |
| 4 | Container filesystem and provenance assessment, proposed v1.4 | Bounded layer handling, independent signatures and provenance trust |
| 5 | Additional vulnerability ecosystems, proposed v1.4 | Version-ordering vectors, feed provenance and freshness |
| 6 | Additional IaC formats and resolution | Terraform modules, Helm, Bicep and Ansible with bounded static processing |
| 7 | Authenticated enterprise workflows, proposed v1.5 | Approval identity, revocation, separation of duties and audit evidence |
| 8 | Advanced security graph and compliance mappings | Evidence-backed relationships and reviewed mapping scope |
| 9 | Optional integrations and centralized management | Explicit outbound authorization, tenant isolation and independent review |

Defer autonomous remediation and hosted dashboards until a separate product
and threat-model decision. No item is implemented as part of Phase 18A.

## Publication recovery follow-up

Qualification manifest creation can leave an incomplete local file if the
writer is interrupted. Verification rejects malformed or mismatched
manifests. Preserve the interrupted evidence and use a fresh evidence
directory for a new run. Consider atomic local manifest creation in a
separately reviewed maintenance change.

# Release capability matrix

This is a scope proposal for the standalone CLI. New code is
**IMPLEMENTED_UNVERIFIED**. The frozen Phase 9 evidence applies only to its
original identity. No current candidate has passed Phase 18.

| Area | Release scope and status | Limits and exclusions |
|---|---|---|
| Frozen baseline | Previously verified only where recorded in [Phase 9C](PHASE-9C-QUALIFICATION.md) | No inherited passes for changed files |
| Unified assessment | New, unverified. Local manifests and separately authorized private-domain, AWS and Kubernetes audit adapters; local host snapshots | Public, active, passive and legacy live paths excluded. Each live source requires its own bound configuration and confidential reporting |
| AWS | Existing guarded IAM, S3, VPC/EC2 and CloudTrail collectors; selected offline normalized facts | Additional service APIs, exhaustive regional coverage and effective IAM analysis excluded |
| Azure and GCP | New, unverified offline normalized facts for selected resource types | Native adapters disabled/unavailable. No ambient credentials or live APIs |
| Kubernetes | Existing snapshot rules, declared workload, RBAC, namespace, network, exposure and identity checks. New ephemeral container and effective UID handling | Native collector coverage remains limited. Full admission, Gateway, effective RBAC and runtime reachability excluded |
| Domain and host | Existing guarded baseline checks and host snapshot evaluation. New protocol check descriptors | Descriptors group findings and are not separate finding rules. Host live collection excluded from unified plans |
| IaC | New, unverified bounded static Terraform, Dockerfile, Compose, CloudFormation, ARM, Kustomize and workload YAML checks | No remote module resolution, Helm rendering, Bicep or Ansible evaluation, general expression execution |
| Containers | New, unverified OCI descriptor shape and image configuration checks | Local layer digest verification, filesystem inspection and provenance verification excluded |
| Secrets | New, unverified contextual heuristics, minimization and output redaction | Unknown free-text secrets remain possible. No online credential validation; full configurable detector policy excluded |
| Supply chain | New, unverified CycloneDX/SPDX inventory, dependency links, pinned advisory matching and license metadata | Canonical subsets of Go, npm, Cargo, Python and NuGet. Maven, Ruby and distribution package comparison excluded. No persistent advisory rollback watermark |
| Policy and lifecycle | New, unverified bounded inheritance, expiry, thresholds, coverage, source criticality and history derived from retained local audit publications | No independently authenticated approval workflow or durable external lifecycle service. Unsigned baselines cannot affect policy |
| Intelligence | New, unverified declared asset and dependency links, stable finding IDs and explainable additive risk | Complete IAM, network path and exploitability inference excluded |
| Compliance | New, unverified limited NIST SP 800-53 technical mappings | Other requested frameworks unassessed. No certification claim |
| Reporting | New, unverified JSON, HTML, SARIF, CSV, Markdown, JUnit and JSONL local exports, policy and rule discovery | Presentation copies are non-authoritative. External delivery and ticket creation excluded |
| Confidential storage | New, unverified Linux persistent vault, rotation, historical selection, retirement and recovery; sealed assessment exports | No hardware key store, escrow or migration. Independent authenticity and durability remain external gates |
| Distribution | Existing gated Linux amd64 and arm64 packaging | Independent confinement, native qualification and hardware acceptance blocked pending evidence |

**Experimental** existing active scanning retains its separate opt-in and is
outside unified release scope. **Disabled** native Azure/GCP and unrestricted
collection have no unified execution path. **Unsupported** features are listed
above and must report unknown or incomplete coverage where applicable.
**Externally blocked** gates include independent packet review, publisher trust,
native qualification, filesystem exhaustion and hardware durability.

See [rule catalogue](IMPLEMENTED-RULE-CATALOGUE.json),
[implementation inventory](PRODUCT-IMPLEMENTATION-INVENTORY.json),
[feature freeze](RELEASE-FEATURE-FREEZE.md) and
[verification plan](PHASE-18-VERIFICATION-PLAN.md).

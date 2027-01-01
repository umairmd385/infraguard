# Proposed release notes

## v0.9.0-rc.1 candidate

InfraGuard is a unified infrastructure security assessment CLI for authorized
security engineering workflows. This is a proposed version label. No release
has been built, qualified or published for this candidate.

### Implemented scope

- Unified local assessment combines explicitly selected manifests and snapshots
  with coverage, policy, evidence inventory and baseline comparison.
- Authorized live plans reuse bounded existing collection paths for private
  domains, pinned AWS and Kubernetes connections. Host inputs use local
  snapshots. Each source requires its own authorization and confidential
  reporting.
- Selected normalized AWS, Azure and GCP facts can be assessed offline.
  Kubernetes checks cover selected workloads, RBAC, exposure and security
  contexts. Infrastructure and protocol checks have bounded scope.
- Static IaC and container configuration checks cover supported Terraform,
  Compose, CloudFormation, ARM, Kustomize and Dockerfile subsets. Unsupported
  syntax remains incomplete. OCI checks examine selected configuration and
  descriptors without inspecting image filesystems.
- Contextual secret detection and pinned offline advisory matching cover
  supported package formats. Advisory matches do not establish exploitability.
- Versioned policies, expiring exceptions, evidence-linked prioritization and
  coverage-aware lifecycle comparison support local review. Control mappings
  cover a limited technical subset and do not certify compliance.
- Linux vault operations support rotation, historical key selection and
  explicit recovery. Confidential exports and audit reports require protected
  key handling. Rotation leaves historical evidence unchanged.
- Local JSON, HTML, CSV and SARIF outputs are available where supported by the
  command. Explicit rendering and recovery can produce plaintext.

### Platforms and limits

Linux amd64 and arm64 are intended targets. Native qualification remains
pending on both. Durable audit storage has strict filesystem and kernel
requirements. Offline assessment and vault support are subject to their Linux
safe-file implementations. Other platforms have limited utility commands and
lack qualified assessment support.

Local ledgers cannot authenticate a publisher or detect a complete rewrite
without independent anchors. Application guards need independent network
confinement for stronger isolation. Secret detection is heuristic. Whole-vault
rollback, compromised hosts and memory exposure remain risks. Crash,
exhaustion and hardware durability behavior require qualification.

Known open work includes native regression, fuzz and mutation campaigns,
independent confinement and security review, publisher verification,
performance and hardware evidence, and controlled pilot acceptance. See the
[acceptance matrix](PHASE-18A-ACCEPTANCE.md) and
[limitations](../reference/LIMITATIONS.md).

### Excluded

Native Azure and GCP collection, expanded AWS services, exhaustive effective
IAM and Kubernetes admission or runtime analysis, Terraform module resolution,
Helm rendering, Bicep and Ansible evaluation, OCI layer inspection, full
provenance verification, additional package ecosystems, authenticated enterprise
approvals, additional compliance frameworks, SaaS dashboards and autonomous
remediation are outside this candidate. Future work is recorded in the
[post-release backlog](POST-RELEASE-BACKLOG.md).

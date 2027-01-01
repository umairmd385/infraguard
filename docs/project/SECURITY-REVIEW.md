# Independent security review

Status BLOCKED pending an independent reviewer and qualified Linux hosts.

## Scope and evidence

Review the [threat model](../design/THREAT-MODEL.md), [architecture](../design/ARCHITECTURE.md),
[safety contract](../design/SAFETY-CONTRACT.md), [traceability matrix](../design/SECURITY-TRACEABILITY.md)
[pinned collection decision](../design/ADR/0017-pinned-kubernetes-collection.md)
[isolated worker and broker](../design/ADR/0018-isolated-collector-and-broker.md)
and [transport and result check](../design/ADR/0019-guard-owned-cluster-transport.md).
Review the authorization, network guard, native Kubernetes transport, scanner
sandbox, safe file handling, storage, cryptography and release workflows.

The Go dependency inventory is [go.mod](../../go.mod) and [go.sum](../../go.sum).
Generate the release SBOM with `infraguard sbom` from the exact release binary.
Review the embedded scanner manifest and its licenses separately.

## Changes since the Phase 4 review base

Review first what changed since commit `d9c2ded`: the in-process collectors
([ADR-0020](../design/ADR/0020-remove-collector-worker.md)), AWS collection and signing,
S3 and IAM posture reads, Kubernetes RBAC and network reads, confidential reporting,
offline Terraform, Dockerfile and SBOM parsing, and `Guard.InspectPublished`.

Supporting records: [gate results and test changes](PHASE-9-QUALIFICATION.md),
[storage matrix](STORAGE-ACCEPTANCE.md), [confinement package](../../deploy/confinement/README.md),
[release keys](RELEASE-KEY-GUIDE.md).

To reproduce: run `scripts/qualification/preflight.sh`, then the
[qualification workflow](../../.github/workflows/qualify.yml) for the commit under review.

## Findings

| ID | Severity | Component | Finding | State |
|---|---|---|---|---|
| P9-1 | Medium | boundary checker | `Guard.InspectPublished`, which uses the run's key, was unclassified, so a check interface could declare it | Fixed; negative check confirms rejection |
| P9-2 | Low | qualification | A run with no evidence files could still satisfy the release check | Fixed; regression test |
| P9-3 | Low | tests | Linux-only tests and one skip list lagged the Phase 8 changes | Fixed |

Severities are internal estimates.

## Reviewer checklist

- Record the commit, binary digest, host, kernel, filesystem and tool versions.
- Run the [qualification workflow](../../.github/workflows/qualify.yml) on both
  supported Linux architectures in an approved isolated environment.
- Inspect every mandatory step, skipped test, artifact and packet capture.
- Exercise grant revocation, endpoint substitution, wrong credentials, redirects,
  partial collection, storage failure, cancellation and concurrent runs.
- Review native collector trust in the CA, identity enrollment and Kubernetes RBAC.
  Verify all bindings for the token, not only the proposed minimal role.
- Independently enroll the release public key and verify artifact signatures,
  checksums and provenance for the same commit.
- Check signed anchors against a separately retained copy and a trusted key.
- Try to make the guard send anything outside its typed cluster reads, and to leave
  the unused sandbox worker. Run `scripts/qualification/pinned-collector.sh`.
- Try to make the AWS connection reach another host, action or account, and to
  make an unread service appear secure (ADR-0021).
- Record findings, reproduction steps, owners and remediation evidence.
- Sign the review record independently. This checklist does not substitute for review.

## Evidence integrity

See [results](../guide/results.md#show-a-run-was-not-altered) for anchor verification.
Keep signed anchors and trusted public keys outside the report directory. A
local hash chain alone cannot detect a complete rewrite. Protected exports
authenticate their bytes with a separately managed key and do not replace anchors.


## Phase 6 review scope

Review [AWS signing and binding](../design/ADR/0021-pinned-aws-collection.md),
including session expiry, S3 expected owner, region filtering, error handling
and partial results. Review controller collection and the effective permissions
of the enrolled Kubernetes identity.

Review [confidential reporting](../design/ADR/0023-confidential-reporting.md),
key separation, nonce generation, metadata exposure, interrupted publication,
recovery and external anchors. Test the [offline parser and advisory workflow](../guide/offline-assessment.md)
with hostile YAML, JSON, paths, secrets and stale or incomplete feeds. Inspect
the distinction between observed settings and effective access.

The [network review](PHASE-6-NETWORK-REVIEW.md) records the independent
confinement blocker. Review dependency licenses, the release SBOM, signing
keys and release workflows on the exact candidate. Local review and automated
tests do not constitute independent acceptance.

## Phase 7 review scope

Review the S3 Control account endpoint and signed account header, expected
bucket owner enforcement, policy minimization, partial responses and session
expiry during a request. Check the independent fixture generator and published
signing vectors in `internal/netguard/testdata`. The Python reference covers
only the fixed fixture shapes.

Review the HCL parser dependency and MPL-2.0 obligations, input budgets,
unknown-expression handling and no-provider execution in
`internal/offline/terraform.go`. Review Kubernetes List traversal and
inherited security contexts. Verify native Linux storage and network behavior,
all output channels, and release gates independently. Local tests do not
constitute independent acceptance.

## Phase 8 review scope

Review the fixed IAM authorization-details, password-policy and per-user
credential metadata reads in `internal/netguard` and `internal/awscollect`.
Confirm account binding, pagination, request budgets, missing documents,
conditions, explicit denies and permission boundaries. Observed statements
cannot establish effective access without session, organization and resource
policy context. Verify that access key identifiers and MFA serial numbers are
not persisted.

Review Kubernetes role resolution, namespace scope, aggregated role rules,
subject handling, resource-name restrictions and missing references in
`internal/kubecollect`. Review declared NetworkPolicies, services and ingresses
against the minimal native ClusterRole. Network policy declarations do not
prove enforcement or reachability. Admission configuration and Gateway API
collection remain unimplemented.

Review the [confidentiality matrix](../guide/confidential-reporting.md), key
ownership at the network guard boundary and every plaintext output channel.
Current local tests are not independent acceptance. Native Linux qualification,
administrator-owned network enforcement and hardware durability remain open.

## Phase 9C candidate review

Status BLOCKED pending independent review. Review the candidate fingerprint in
the [tracker](TRANSFORMATION-TRACKER.md) and the [qualification record](PHASE-9C-QUALIFICATION.md).
Prioritize confidential ledger authentication, downgrade resistance, storage
failure paths and the release evidence manifest. Verify the workflow trust
boundary and artifact retention independently. Reproduce the named tests and
run the complete native qualification on the approved commit.

Open high-risk assumptions include administrator control of the network
namespace, credential and CA enrollment, protection of historical storage keys,
independent retention of anchors, and trusted workflow and runner operation.
The confinement fixture does not establish deployed enforcement. Real disk
exhaustion and physical power loss remain unverified. Record reviewer identity,
findings, remediation and verification in a separately signed review record.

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
- Try to make the guard send anything but its four cluster reads, and to leave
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

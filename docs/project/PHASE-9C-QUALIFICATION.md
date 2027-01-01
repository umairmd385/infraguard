# Phase 9C qualification record

Status IN_PROGRESS. InfraGuard remains pre-release. The working candidate is
based on `c6036404e0dea7aebecd8e97d69b2c51f95a2eac` on
`phase-9-candidate`. The tracker records the proposed source fingerprint.
The canonical commit requires fresh owner approval.

## Recovery and environment

The local Git object check passed. The earlier `202cacd` object is present.
The `e43db14` and `1f4e4b0` objects, historical gate directories, proposed
patch and retained scratch bundle were unavailable in this workspace. Their
reported results remain historical. Their digests and patch application could
not be independently checked. Obtain the retained bundle and evidence from
the owner to complete that check.

The available host is Darwin arm64. Approximately 251 GiB was free during
inspection, with a 2.9 GiB Go build cache and 2.2 GiB module cache. The
qualification evidence found locally occupied about 56 MiB. No active Go or
qualification processes were observed. No cache was cleared. Linux preflight
correctly reports BLOCKED on this host. The 15 GiB minimum and suggested
25–30 GiB working margin must be checked on each native Linux host.

## Local verification

| Check | Result |
|---|---|
| Build, vet, module verification | LOCALLY_VERIFIED on Darwin |
| Targeted audit, protection, signing and supply-chain race tests | LOCALLY_VERIFIED on Darwin |
| Production boundary checker | LOCALLY_VERIFIED across its build variants |
| Preflight and release-gate regression tests | LOCALLY_VERIFIED with synthetic fixtures |
| Candidate dependency inventory and CycloneDX SBOM | LOCALLY_VERIFIED on Darwin |
| Mutation source snippets | LOCALLY_VERIFIED for all 370 entries |
| New audit mutation | LOCALLY_VERIFIED, baseline passes and forged-event mutant fails for the intended assertion |
| Encrypted process crash, concurrent publication, rotation and injected storage failures | IMPLEMENTED, Linux runtime execution BLOCKED |
| Linux store test binaries | Cross-built for amd64 and arm64, execution BLOCKED |
| Native filesystem exhaustion | BLOCKED, no approved disposable bounded filesystem |
| Network namespace fixture and deployed confinement | BLOCKED, Linux namespaces and administrator verification required |
| Native amd64 and arm64 full qualification | BLOCKED, no native Linux environment or hosted authorization |
| Hardware power loss and independent review | BLOCKED, separate owner and reviewer authorization required |

Local logs and the proposed patch are in the ignored
`evidence/phase9c-local/` directory. They are local evidence and have not
been published. The negative mutation log intentionally contains a test failure.

## Security changes

Confidential report inspection authenticates every sealed ledger event and
rejects conflicting report names and plaintext downgrades. Failed confidential
sealing stops the run. The release gate checks the evidence manifest, candidate,
architecture, workflow run and attempt, mandatory statuses, mutation results
and fuzz schedule. These checks rely on trusted workflow code and artifact
delivery. Local digests do not establish independent authenticity.

Storage keys are selected per run. Retain the corresponding old keys for
historical reads. Automatic migration and key selection are unsupported.
Publisher signing and evidence-anchor signing use separate keys. See the
[confidential reporting guide](../guide/confidential-reporting.md) and
[release key guide](RELEASE-KEY-GUIDE.md).

## Remaining acceptance

Run the full workflow on native Linux amd64 and arm64 against the same frozen
commit. The current manifest has 370 mutations and the fuzz schedule has 26
targets. Record actual counts and results from each run. A cross-build does
not qualify either platform.

Arrange an approved disposable bounded filesystem for real ENOSPC tests.
Install and verify the [confinement package](../../deploy/confinement/README.md)
under independent administration, with external packet observation. Obtain
independent review, publisher key enrollment and separately authorized hardware
power-loss qualification. The [durability protocol](DURABILITY-QUALIFICATION.md)
remains open. No host policy, production key, release or hosted workflow was
changed by this work.

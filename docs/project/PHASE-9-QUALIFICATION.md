# Phase 9: production qualification and release readiness

InfraGuard is pre-release. Task IDs are the Phase 7 IDs in the transformation tracker.

## Gate runs

| Run | Source | Result | Evidence (local, git-ignored) |
|---|---|---|---|
| 1 | `202cacd` (approved Phase 8 candidate), fingerprint `0760fd60…` | FAIL: race, collection, repeat_netguard, status | `evidence/phase9-202cacd-gate1/` |
| 2 | `e43db14` (scratch, not approved), fingerprint `471e0758…` | PASS: every step, 368 of 368 mutations caught, fuzz 3 minutes per target | `evidence/phase9-e43db14-gate2/` |
| 3 | The next approved candidate | NOT_RUN | |

Both runs used one native linux/amd64 host (Ubuntu, kernel 7.0.0-56, ext4, Go 1.27.5). A local
runner executed the `run:` blocks of `qualify.yml`; this was not hosted CI. The namespace setup
step was replaced by a probe, and `go mod verify` and SBOM generation were added. The SHA-256
manifest in each folder detects later change; it is not independent authenticity.

Gate 2 does not qualify any later source, including the candidate built from it.

## Changes made to get from run 1 to run 2

| Failure | Root cause | Change | Still detects the fault? | Security effect |
|---|---|---|---|---|
| `TestAWSCollectionThroughTheGuard` | Fixture DNS and certificate lacked the S3 and S3 Control hosts | Add both | Yes: dropping the policy status fails it | Test only |
| `TestEveryRuleHasATitle` | Six S3 rules not listed | List them | Yes: removing one rule fails it | Test only |
| `TestConfidentialAuditRequiresKeyForVerifiedReads` | Expected exit 0 for a partial snapshot | Expect 4 (incomplete) | Yes: exit 0 fails it | Keeps exit-code meaning |
| `TestEveryGuardMethodIsClassified` | `InspectPublished` unclassified | Privileged | Yes: a check declaring it is rejected, and accepted without the change | Tightens the boundary |
| Unexpected skip of `TestExportOfflineSARIF` | Missing from the race-step allow list | Allow it there; require it in the SARIF step | Yes: a skip in that step is INCOMPLETE; the validator also requires its file | No lost coverage |
| `TestEscalationManyNamespacesIsQuick` 6.0 s over 5 s | Load (average about 35); 3.1 to 4.1 s alone under race | None | | Threshold unchanged |

## Added after run 2 (unqualified)

- `scripts/qualification/preflight.sh` with positive and negative tests.
- The qualification evidence upload now fails when there are no files.
- `deploy/confinement/`, [storage matrix](STORAGE-ACCEPTANCE.md), [release key guide](RELEASE-KEY-GUIDE.md),
  updates to the review and durability records.

## Acceptance

| Gate | Status |
|---|---|
| Canonical candidate approval | NOT_STARTED: awaiting the owner |
| Linux amd64 qualification | Passed on `e43db14` only |
| Linux arm64 qualification | BLOCKED: no host; hosted run not authorized |
| Functional, race, mutation, fuzz, application guard | LOCALLY_VERIFIED on `e43db14` |
| Independent confinement and packet verification | BLOCKED: needs an administrator and a reviewer |
| Confidential storage recovery and output channels | IN_PROGRESS: see the matrix gaps |
| Vulnerability scan, SBOM | LOCALLY_VERIFIED on `e43db14` |
| Publisher key enrollment, signature verification | BLOCKED: owner. Tooling checked with a throwaway key |
| Hosted workflow, SARIF ingestion | NOT_STARTED: not authorized |
| Independent security review | BLOCKED |
| Hardware durability | BLOCKED |

## Owner actions

1. Approve the candidate commit, then it needs a full gate.
2. Free disk on the qualification host: preflight needs 15 GiB and the Go build cache has grown large.
3. Provide a native arm64 host, or authorize pushing the candidate and dispatching `qualify.yml`.
4. Arrange an administrator for `deploy/confinement/`.
5. Arrange independent review, power-loss hardware and the publisher key.

## Next task

Requalify the approved candidate on amd64 and arm64.

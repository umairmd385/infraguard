# Phase 8 qualification record

Status **BLOCKED**. This is a development record, not release acceptance.
The source fingerprint is recorded in the [tracker](TRANSFORMATION-TRACKER.md).
The approved baseline commit is `b176482d2d8f189097d0c0e0db32db4f6f4a2a84`
on `phase-8-qualification`. Phase 8 changes after that commit require a new
owner-approved freeze. No push, release, real infrastructure collection or
hardware test was performed.

## Environment and evidence

The local host was Darwin arm64, Go 1.27.5, Apple M5. Docker provided a native
Linux arm64 environment using `golang:1.27.5-bookworm`. The container had
networking disabled, all capabilities dropped, a read-only root and tmpfs
for temporary files. It lacked the required ext4 test mount and namespace
and packet-capture privileges. No native amd64 host was available.

A full Linux functional diagnostic was attempted before the final edits.
Running as root encountered sandbox root refusal. Running as an unprivileged
user encountered secure-storage and namespace prerequisites. These failures
remain unresolved. A later targeted Linux run passed AWS, infrastructure,
protection and audit tests, but the two Kubernetes real-storage tests failed
on the unqualified filesystem. The shell for that diagnostic returned zero
after subsequent commands, so its output must be read for the actual failure.
The later race diagnostic used fail-fast execution and passed build, vet and
the selected tests listed below. Neither run qualifies the candidate.

Local diagnostic logs were retained under `/private/tmp/infraguard-phase8-*`.
They are temporary and are not independently authenticated release evidence.

## Qualification matrix

| Gate | Result | Evidence or required action |
|---|---|---|
| Owner-approved baseline | LOCALLY_VERIFIED | Baseline commit above. Freeze the resulting source after approval |
| Linux arm64 build and vet | LOCALLY_VERIFIED | Local native container, `go build ./...` and `go vet ./...` passed at diagnostic source |
| Linux arm64 selected race tests | LOCALLY_VERIFIED | AWS collector, infra, protection, audit, selected Kubernetes tests, guard import boundary and documented command parsing passed |
| Linux arm64 full functional and race | BLOCKED | Native ext4, namespace and no-egress harness required |
| Linux amd64 native | BLOCKED | Authorized native x86-64 runner required |
| Gating scripts and release boundary | NOT_STARTED | Run all mandatory workflow steps on the frozen commit |
| Repeated storage and authorization | BLOCKED | Requires qualified filesystem |
| Worker sandbox and pinned transport | BLOCKED | Requires disposable namespace-capable host |
| Repeated guard and cancellation latency | BLOCKED | Requires isolated synthetic fixtures and qualified host |
| Packet capture and no-egress | BLOCKED | Requires administrator-controlled namespace and packet capture |
| Concurrent publication and crash recovery | BLOCKED | Requires qualified ext4 and cross-process tests |
| SARIF schema | NOT_STARTED | Historical Phase 7 evidence does not qualify this source |
| Dependencies, govulncheck and SBOM | NOT_STARTED | Run pinned checks and review the exact release SBOM |
| Mutation suite | NOT_STARTED | 368 targets and 368 unique source matches. No full mutation execution on this source |
| Scheduled fuzz suite | NOT_STARTED | 26 targets counted from the schedule. No full campaign on this source |
| Independent confinement | BLOCKED | No independently verified administrator policy or packet evidence |
| Independent review and hardware durability | BLOCKED | Independent reviewer and approved disposable hardware required |
| Hosted release, publisher key and SARIF ingestion | BLOCKED | Owner-authorized hosted verification and independent key enrollment required |

The mandatory source of release gates is
[`qualify.yml`](../../.github/workflows/qualify.yml). A source change invalidates
any earlier exact-commit qualification. Cross-builds and matching mutation
snippets do not establish runtime or mutation coverage.

## Performance

The portable command `go test ./internal/offline -run '^$' -bench '^BenchmarkTerraformAssessment$' -benchtime=1x -count=3`
ran on Darwin arm64. These synthetic batches measure parsing and literal
evaluation only.

| Resources | Three runs, ms | Allocated bytes per operation, approximately |
|---|---|---|
| 100 | 1.163, 0.831, 0.718 | 861 KB |
| 1,000 | 7.727, 7.099, 7.001 | 8.61 MB |
| 10,000 | 42.852, 33.495, 32.377 | 86.1 MB |
| 100,000 | 324.036, 325.018, 324.612 | 860.8 MB |

These results exclude traversal, full reporting and encryption. Peak RSS,
CPU profiles, end-to-end Linux budgets and performance guarantees remain open.

## Owner action

1. Approve the final local candidate commit, then retain its commit and source
   fingerprint. Do not publish it without separate authorization.
2. Supply disposable native arm64 and amd64 Linux hosts with ext4, unprivileged
   namespaces, packet capture, supported kernel controls, Go 1.27.5 and writable
   build caches. Provision synthetic fixtures and run every mandatory workflow
   step against the same commit. Retain failures, skips and reruns.
3. Arrange administrator-owned egress enforcement and independent packet
   verification, an independent security review, publisher key enrollment and
   separate hardware power-loss testing on approved disposable equipment.
4. Review the SBOM, vulnerability results, signatures, provenance and hosted
   release evidence before any release decision.

## Remaining implementation limits

IAM observations include policy statements, trust, boundaries, password policy
and credential counts. They cannot establish effective access across all
policy layers. The legacy effective-access checks remain incomplete. Collection
can exhaust its request or byte budget in large accounts. Kubernetes resolves
observed RBAC rules and reads declared network resources. Admission webhooks,
Gateway API, network enforcement and live reachability remain unverified.
Network filtering remains application-only. Confidential storage and output
channels still need full native recovery and comprehensive channel testing.
Unified assessment, catalogue integration and end-to-end onboarding remain
open as recorded in the tracker.

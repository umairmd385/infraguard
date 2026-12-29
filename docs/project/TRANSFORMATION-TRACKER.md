# Production transformation tracker

## Phase 2 status

InfraGuard remains **pre-release**. Local verification ran on macOS arm64.
No hosted workflow, real infrastructure assessment, independent review or hardware
power-loss test was performed. Qualification is reserved for recorded evidence
from the required environments. See [production readiness](PRODUCTION-READINESS.md).

| ID | Priority | Status | Work and changed files | Security impact |
|---|---|---|---|---|
| P2-01 | P0 | IMPLEMENTED | Grant-pinned Kubernetes binding and native client in `internal/clusterbind`, `internal/kubecollect`, `internal/authz`, `internal/config`, `internal/cli`, `internal/netguard`; ADR-0017 | Pins endpoint, CA, username, cluster UID and static token digest. Fixed read operations, bounded responses, expiry cancellation and ledger decisions. Explicit application-only acknowledgement required. OS isolation and AWS binding remain open. |
| P2-02 | P0 | BLOCKED | Linux amd64/arm64 qualification in `.github/workflows/qualify.yml`, `scripts/qualification` | Mandatory regression and packet/storage gates prepared. Native Linux execution and independent network enforcement remain unverified. |
| P2-03 | P0 | IN_PROGRESS | [Threat traceability](../design/SECURITY-TRACEABILITY.md), [review checklist](SECURITY-REVIEW.md) | Maps T01–T35 to representative tests. Full independent review and dedicated tests for every threat remain open. |
| P2-04 | P0 | BLOCKED | [Hardware durability protocol](DURABILITY-QUALIFICATION.md) | Power-loss, rollback and storage recovery require approved disposable hardware and independent acceptance. |
| P2-05 | P1 | LOCALLY_VERIFIED | `internal/protection`, `internal/cli/protect_cmd.go`, [protected exports](../guide/protected-exports.md) | Authenticated encrypted exports with separate private keys and exclusive output creation. Redacted copies carry source digests and pointer mappings. Original storage remains plaintext. Automated retention and key escrow remain open. |
| P2-06 | P1 | LOCALLY_VERIFIED | `internal/infra/required.go`, `internal/cli/infra_cmd.go`, `internal/scan/benchmark_test.go` | Reuses parsed evidence and per-module evaluations. Deterministic finding limits remain unchanged. Peak memory at scale remains a concern. |
| P2-07 | P1 | IN_PROGRESS | `internal/infra/workload_rules.go`, `internal/infra/k8s.go`, `internal/infra/testdata/workload-rules.json` | Seven existing Kubernetes workload rules use typed versioned definitions and independent fixtures. Missing root-execution evidence no longer creates a warning. Other providers, conflict handling and reviewed compliance mappings remain open. |
| P2-08 | P1 | LOCALLY_VERIFIED | `internal/report`, `scripts/qualification/sarif.sh`, pinned schema and validator | Offline schema validation passed four synthetic outputs. HTML adds summary and local filtering with a hash-restricted script. GitHub ingestion remains unverified. |
| P2-09 | P1 | IN_PROGRESS | `.github/workflows/release.yml`, `scripts/release`, `tools/release-sign` | Existing publisher signatures supplemented with runner-generated provenance and qualification checks. Hosted signing and independent provenance remain open. |
| P2-10 | P2 | NOT_STARTED | Additional cloud, IaC and offline SBOM assessment | Deferred until critical isolation and qualification gates are closed. |
| P2-11 | P2 | NOT_STARTED | Expanded evidence-backed security graph and user experience | Existing correlation and CLI remain available. Broader relationship coverage and guided offline demonstrations remain open. |

## Verification evidence

The following are local results, with the current working tree including
uncommitted changes. They do not establish a release qualification.

| Command or exercise | Result |
|---|---|
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test -race -count=1 -json ./internal/report ./internal/clusterbind ./internal/kubecollect ./internal/protection ./internal/infra ./internal/scan` | PASS on macOS arm64. 147 top-level tests passed, one skipped. Subtests excluded. |
| Native collection in-memory TLS and pinned dial tests | PASS locally, including rejection and cancellation tests |
| Selected CLI fake-collector tests using temporary macOS overlay | PASS for applicable tests only |
| Linux amd64/arm64 CLI and authz test cross-compilation | PASS, no Linux runtime execution |
| `go test ./internal/config` | Three filesystem-dependent tests failed on macOS because protected file access is unavailable. The new grant parsing regression passed separately. |
| `bash scripts/test.sh` | BLOCKED, exit 3 because `findmnt` is unavailable |
| Python infrastructure and release suites | Infrastructure 45 passed. Release 15 passed and 21 Linux-only tests skipped. |
| Python qualification suite | 67 passed and 3 failed out of 70. Host lacks the Linux CA path and modern Bash, and the mutation fixture could not resolve a package. Linux qualification remains open. |
| `bash scripts/qualification/test-gating.sh` | PASS |
| `go run ./tools/boundarycheck -root .` | PASS for checked targets and build configurations |
| `INFRAGUARD_SCHEMA_PYTHON=/private/tmp/infraguard-schema-venv/bin/python bash scripts/qualification/sarif.sh` | PASS with pinned validator dependencies, four synthetic fixtures |
| Linux-only binding watcher and protected export CLI tests | Cross-compiled, not run |
| GitHub code scanning upload, hosted signing and Linux packet/storage qualification | NOT RUN |

The validator was installed into a temporary environment. The local path used
was `/private/tmp/infraguard-schema-venv/bin/python`. Test fixtures include
empty, incomplete, accepted, hostile-text and 2,000-result reports. The
ordinary Go suite skips the fixture-export test unless its output directory
is supplied. Qualification invokes it explicitly. See [SARIF qualification](SARIF-QUALIFICATION.md).

## Performance

Single-iteration Kubernetes benchmark on Apple M5, before and after the
parsed-evidence change. The before run used the previous implementation with
the current benchmark harness. Numbers are noisy and require repeated Linux
measurements before setting performance targets.

| Resources | Before time | After time | Before allocated bytes | After allocated bytes |
|---:|---:|---:|---:|---:|
| 100 | 8.012 ms | 9.730 ms | 2,637,728 | 2,534,560 |
| 1,000 | 107.466 ms | 96.111 ms | 28,197,840 | 27,261,256 |
| 10,000 | 941.640 ms | 890.867 ms | 274,890,400 | 264,105,656 |

At 10,000 resources allocations fell from 3,459,032 to 3,218,586 per operation.
A separate compiled benchmark process used approximately 122,683,392 bytes
maximum resident memory, 0.551 seconds user CPU and 0.020 seconds system CPU.
It retained 2,000 findings and serialized 2,098,737 report bytes. GC tracing
reported 19 cycles, with rounded cumulative GC CPU at 0%. Process memory and
CPU include setup and serialization. They do not isolate evaluator memory.
The 100,000-resource run was not executed.

The earlier benchmark fixture omitted workload fields. The current fixture
supplies them explicitly, so those measurements cannot be compared directly
with the table above. With the complete fixture, three 10,000-resource runs
before typed rule integration took 1.452–1.511 s and allocated
288.5–288.8 MB/op. After integration they took 0.935–1.441 s and allocated
288.7–288.8 MB/op. Both retained 2,000 findings and produced 2,128,683
result JSON bytes. The before run used a temporary Go source overlay that
restored the original boolean conditions. Timing is noisy. A separate compiled
after run used 135,446,528 bytes maximum resident memory, 1.421 s user CPU,
0.049 s system CPU and 21 GC cycles. The last GC trace rounded cumulative GC
CPU to 0%. Process measurements include setup and serialization.

```bash
go test ./internal/scan -run '^$' -bench '^BenchmarkJudgeKubernetes$' -benchmem
INFRAGUARD_BENCH_LARGE=1 go test ./internal/scan -run '^$' -bench '^BenchmarkJudgeKubernetes$' -benchmem
```

## Findings and remaining risks

The previous live tool path could use ambient credentials and endpoints outside
the guard. Legacy collection now requires an additional explicit unsafe
opt-in. Native Kubernetes collection refuses unpinned bindings and unacknowledged
application-only isolation. It does not provide independent packet filtering.
The native collector reads only pods and namespaces and marks workload coverage
partial. The token's actual server-side permissions require independent review.

Encrypted exports preserve original bytes. Redacted exports are separate,
non-authoritative copies and may retain sensitive data in unrecognized fields
or free text. Neither command encrypts existing run folders or enforces retention.
Signed anchors require
independent storage and key enrollment. Runner-generated provenance is not an
independent build attestation.

## Next actionable task

Implement and qualify a Linux-isolated collector worker with a separately
enforced, narrowly scoped broker. Refuse enforced mode until the isolation
proof succeeds. Run native amd64 and arm64 qualification on ext4 and retain
packet, cancellation, race, storage and release evidence. Independent security
review and hardware power-loss acceptance remain separate release blockers.

## Earlier baseline

Phase 1 established explicit target selection, signed audit anchors, release
signatures, pinned checksums and targeted correctness fixes. Its local test
results are historical and do not qualify the current working tree.

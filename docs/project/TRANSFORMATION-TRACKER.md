# Production transformation tracker

## Phase 5 status

InfraGuard remains **pre-release**. Recorded on native Linux amd64 (Go 1.27.5,
ext4), on `phase-2-production-security`. No hosted workflow, arm64
run, real AWS or cluster, or independent review. **The full qualification gate
has not run on this source; the Phase 4 results below do not apply to it.**

| ID | Priority | Status | Work and acceptance criteria | Security impact and remaining risk |
|---|---|---|---|---|
| P5-01 | P0 | LOCALLY_VERIFIED | Decide the redundant worker: removed from the Kubernetes collector; `isolated_worker` grants refused with a migration message; sandbox support kept and tested ([ADR-0020](../design/ADR/0020-remove-collector-worker.md)) | The token holder parses responses, as it did with the worker. `FuzzCollect` covers it. The kept worker code has no caller. |
| P5-02 | P0 | LOCALLY_VERIFIED | Lifecycle failure tests (closes P4-04): guard that cannot start, ended run, repeated bounded close, failed cleanup. Each failed with its protection removed. Publication failure and interrupted finalization were already covered in `internal/store` and `internal/cli` | A panic in the guard's watcher ends the process rather than being recovered; no report is published then. |
| P5-03 | P1 | IMPLEMENTED | Native AWS: identity, IAM account summary, security groups, EC2 metadata options, CloudTrail ([ADR-0021](../design/ADR/0021-pinned-aws-collection.md), `internal/netguard/aws.go`, `internal/awscollect`) | Synthetic responses only, never AWS. Own SigV4. No S3, IAM policies, KMS, RDS, Lambda, EKS. No retries. |
| P5-04 | P1 | LOCALLY_VERIFIED | Encrypted input snapshot and evidence files; verification without the key; `protect open --kind stored` ([ADR-0022](../design/ADR/0022-encrypted-run-files.md)) | Reports, ledger and `scan` output stay plaintext. No retention or escrow. |
| P5-05 | P1 | LOCALLY_VERIFIED | Catalogue of every AWS, Kubernetes and host rule, held to the evaluators by tests; `rules --provider`, `rules explain` | Metadata only: evaluation stays in code. Domain, email, TLS, HTTP checks are not in it. No compliance mappings. |
| P5-06 | P0 | BLOCKED | Native arm64 and hosted release verification | Needs an authorized commit and push, or an arm64 host. |
| P5-07 | P0 | NOT_STARTED | Full qualification of this source; durable, reviewable evidence outside ignored directories | |
| P5-08 | P1 | NOT_STARTED | Redaction; more Kubernetes collection and coverage; 100 to 100k benchmarks | |
| P5-09 | P2 | NOT_STARTED | IaC, SBOM ingestion, secrets, graph, multi-cloud interface, adoption and demo, reporting, compliance, benchmarking | |
| P5-10 | P2 | IN_PROGRESS | Independent review package: traceability and checklist extended | External gates open. |

### Phase 5 verification (Linux amd64)

Source identity: SHA-256 `e3cb34514b478b0fdf2a65dab906e35164ebf26ceb499d28adca7316be0a8800`
over tracked and new files except this tracker. It was
taken before a documentation-only update to `PRODUCTION-READINESS.md`.

| Command | Result |
|---|---|
| `bash scripts/test.sh` | PASS: 852 outside netguard (8 gated skips), netguard 170 under no egress (4 gated skips) |
| `go vet ./...`, `boundarycheck`, `gofmt`, `git diff --check` | PASS |
| release and qualification Python suites, gating tests | PASS: 40 (1 skipped), 70 |
| `pinned-collector.sh`, `binary-no-traffic.sh` | PASS (run before a final rule-title change) |
| fuzz `kubecollect`, `awscollect` `FuzzCollect` | PASS, 60s and 90s |
| mutation manifest | All 361 targets still present; mutations NOT RUN |
| race suite in full, repeat runs, packet capture, shutdown latency, 3-minute fuzz of 22 targets, SARIF, govulncheck | NOT RUN |

Failures met and fixed during the phase: the AWS test fixture lacked the
no-egress gate (`boundarycheck`); it also consumed the request body; two AWS
assertions did not catch removed protections and were tightened; three `scan`
tests failed when catalogue titles replaced `scan` wording.

### Phase 5 next actionable task

Redaction of collected values, then Kubernetes collection beyond pods and
namespaces. Before any release: the full gate on a frozen candidate, then arm64.

## Phase 4 status (superseded by Phase 5)

InfraGuard remains **pre-release**. Recorded 2026-12-30 on native Linux amd64
(Ubuntu 26.04, kernel 7.0.0-56, Go 1.27.5, ext4). The work is uncommitted on
`phase-2-production-security`. No hosted workflow, arm64 run, real
infrastructure or independent review was involved.

| ID | Priority | Status | Work and acceptance criteria | Security impact and remaining risk |
|---|---|---|---|---|
| P4-01 | P0 | LOCALLY_VERIFIED | Restore centralized enforcement: no package-wide networking exception. Transport in `internal/netguard/cluster.go` with four fixed reads; one `AF_UNIX` socket pair pinned to `sandbox/worker_linux.go`. [ADR-0019](../design/ADR/0019-guard-owned-cluster-transport.md) | Closes the Phase 3 exception. Architecture tests and `boundarycheck` enforce it. |
| P4-02 | P0 | LOCALLY_VERIFIED | A worker result that is altered or unverifiable is refused. `kubecollect/broker.go` compares it byte for byte with the broker's own derivation; 14 hostile alterations tested | The broker now decodes everything the worker does, so for this collector the worker no longer reduces parsing in the credential holder. Raw responses are not retained, only digests. |
| P4-03 | P0 | LOCALLY_VERIFIED | Broker containment evaluated; limitation and required deployment documented (ADR-0019) | The broker is restricted by application code only. The systemd system-unit example was not run; `IPAddressDeny` was observed not to apply in a user unit. |
| P4-04 | P0 | IN_PROGRESS | Failure injection at each lifecycle stage. Done: each containment probe, startup deadline, broker death, interruption, expiry, credential change, unwritten ledger records, protocol violations | Not injected in this phase: authorization watcher startup, evidence publication failure and cleanup failure around the isolated path. |
| P4-05 | P0 | LOCALLY_VERIFIED | Fuzz the broker protocol: `FuzzReadFrame`, `FuzzBrokerStream`, both in `scripts/qualification/fuzz.sh` | 3 minutes each, no failure. |
| P4-06 | P0 | QUALIFIED (amd64, local) | Every `run:` step of `qualify.yml` on one unchanged source state (results below) | Local run, not a hosted one. The namespace step was a probe without `sudo`. |
| P4-07 | P0 | BLOCKED | Native arm64 qualification | No arm64 host here, and a hosted run needs an authorized commit and push. Cross-compiling is not runtime qualification. |
| P4-08 | P0 | IMPLEMENTED | Release gate requires both architecture jobs and 13 named steps successful on the exact commit (`require-qualification.sh`, tested with a fake `gh`) | Never exercised against a real hosted run. No independent attestation. |
| P4-09 | P1 | NOT_STARTED | Native AWS collector, encryption at rest, redaction, 100 to 100k performance, rule catalogue | Original storage is still plaintext; redaction and rules unchanged. |
| P4-10 | P2 | NOT_STARTED | Competitive features, developer experience, competitive evaluation | GitHub SARIF ingestion still unverified. |
| P4-11 | P2 | IN_PROGRESS | Independent review package and durability evidence | Design records and traceability updated; external gates open. |

### Phase 4 qualification (Linux amd64)

Source identity: SHA-256 `13462f82da1a95ee99eda9b5b0f7b4d8683f1d1541f6d38636a5bbd2be6073b8`
over every file in the candidate except this tracker. The candidate was a
temporary commit `a160ab7956b8263b7dba8f3f6a076bf116529740` in a scratch clone,
never pushed, because the mutation runner tests `HEAD`, not the working tree.
Logs: `evidence/phase4-run2-passed/` (ignored by Git).

| Step | Result |
|---|---|
| environment, ext4, namespaces, gating | PASS |
| race suite and netguard under race | PASS: 840 outside netguard (8 gated skips), netguard 160 (4 gated skips) |
| repeat netguard, 20 times | PASS: 3200 executions, 80 gated skips |
| repeat store, collection, isolation, ledger, store opt-in, cancellation | PASS. Store: `TestCrashHelper` and `TestCrossProcessHelper` skip as subprocess helpers |
| SARIF schema, release boundary and Python suites, govulncheck | PASS (one Python test skipped); no vulnerabilities |
| packet capture, no-traffic | PASS; isolated collector capture: 81 frames, fixture and containment canary only |
| shutdown latency, 100 runs each | PASS. Worst: SIGINT 12ms, SIGTERM 9ms, expiry 37ms, revocation 531ms |
| mutations | PASS: 361 of 361 caught |
| fuzz, 3 minutes per target | PASS: 22 targets |

Both test runners fail on a skip outside their allow lists.

Dependency review: `go.mod` and `go.sum` unchanged from `d9c2ded`; `go mod verify`
passed; the SBOM lists five modules under BSD-3-Clause, MIT and Apache-2.0.

### Failed run before the passing one

Kept in `evidence/phase4-run1-failed/`.

- `FuzzParseHTTPHeaders` panicked on a CSP source of a lone `'`, which a scanned
  server controls. Fixed in `internal/checks/http/response.go`; the input is in
  the corpus.
- `TestActiveEgressPermitsNothingAfterALedgerFailure` counted connections before
  the test server had accepted them. Reproduced with a delay and fixed in the test.
- One mutation ended `BASELINE_FAILED`: at `d9c2ded`, the commit the runner used,
  `kubecollect` imports `net/http` and fails the networking boundary test. That
  run's mutation results do not describe the uncommitted source.

### Phase 4 next actionable task

arm64 qualification. It needs your authorization to commit and push, then:
`gh workflow run qualify.yml --ref <branch>` and require both jobs to succeed. On
a local arm64 host instead: Go 1.27.5, unprivileged user namespaces, `TMPDIR` on
ext4, and every `run:` step of `qualify.yml`. After that, close P4-04.

## Phase 3 status (superseded by Phase 4)

InfraGuard remains **pre-release**. Phase 3 work below was run on 2026-12-30 on
native Linux amd64 (Ubuntu 26.04, kernel 7.0.0, Go 1.27.5, ext4), on
`phase-2-production-security` with uncommitted changes. No hosted workflow,
arm64 run, real infrastructure or independent review was involved.

| ID | Priority | Status | Work and acceptance criteria | Security impact and remaining risk |
|---|---|---|---|---|
| P3-01 | P0 | LOCALLY_VERIFIED | Isolated collector worker: no network, host files, credential or new processes. `internal/sandbox/worker*.go`, `syscalls_linux_*.go`, [ADR-0018](../design/ADR/0018-isolated-collector-and-broker.md) | Response processing leaves the credential-holding process. No cgroup limits. arm64 unrun. |
| P3-02 | P0 | LOCALLY_VERIFIED | Broker with a typed, bounded, versioned protocol; worker cannot choose a request. `internal/kubecollect` | The broker is application-restricted only and still decodes API JSON. A compromised worker can misreport settings of real resources. No protocol fuzz target. |
| P3-03 | P0 | IN_PROGRESS | Fail closed, with a test for failure at every lifecycle stage. `isolated_worker` grant mode | Covered: containment refusal, early exit, protocol violations, expiry, context end. Not injected: each `/proc` probe, ledger failure around isolation, broker process death. |
| P3-04 | P0 | IN_PROGRESS | Adversarial and packet qualification. `scripts/qualification/isolated-collector.sh` | Passes locally. Configuration and credential changes are covered by the authorization watcher test, not end to end with a worker. |
| P3-05 | P0 | IN_PROGRESS | Native Linux qualification on amd64 and arm64 | amd64 results below. arm64 and the remaining workflow steps are open. |
| P3-06 | P0 | IN_PROGRESS | Release gating for the exact commit. Added a mandatory isolation step to `qualify.yml` | `release.yml` gating not re-reviewed; no hosted run; no independent attestation. |
| P3-07 | P1 | NOT_STARTED | Native AWS collector | |
| P3-08 | P1 | NOT_STARTED | Encryption at rest and retention | Original storage is still plaintext. |
| P3-09 | P1 | NOT_STARTED | Broader redaction | |
| P3-10 | P1 | NOT_STARTED | Scale measurements on Linux, bounded evaluation | |
| P3-11 | P1 | NOT_STARTED | Versioned rule catalogue beyond seven rules | |
| P3-12 | P2 | NOT_STARTED | IaC, SBOM ingestion, secrets, graph, usability, integrations | GitHub SARIF ingestion still unverified. |
| P3-13 | P2 | IN_PROGRESS | Independent review package | ADR-0018, traceability and checklist updated. |

### Defects found in the Phase 2 commit

Running `d9c2ded` on Linux showed failures that the macOS records did not: the
root package gates `TestShippedBinaryNetworksOnlyThroughNetguard`,
`TestOnlyNetguardImportsNetworking` and `TestEveryGuardMethodIsClassified`
rejected the native collector; two generated-script tests lacked the new unsafe
opt-in; `TestProtectCreatesPrivateNonOverwritingExports` and
`TestReadSecretRequiresPrivatePermissions` failed for an unprivileged user with a
0002 umask; `TestEveryRuleHasATitle` had a fixture without root-execution
evidence; and `scripts/test.sh` treated the SARIF fixture skip as unexpected.
All are fixed. The two network gates now except `internal/kubecollect` by name,
which is a deliberate change to an architectural invariant and needs review.

### Phase 3 verification (Linux amd64)

| Command or exercise | Result |
|---|---|
| `go build ./...`, `go vet ./...` (also `GOARCH=arm64`) | PASS |
| `bash scripts/test.sh`, `TMPDIR` on ext4 | Last complete run FAILED: 832 passed, 2 failed, 8 skipped, both from one unbuildable file, since removed. Not rerun in one piece. |
| After that fix: race tests for `tools/boundarycheck`, `sandbox`, `kubecollect`, `cmd/infraguard` | PASS |
| `run-fixture-tests.sh --race ./internal/netguard` | 151 passed, 1 failed (import gate), 4 skipped (gated). The failed test passed alone after its fix; the package was not rerun. |
| Python suites: qualification 70, fixture 19, infra 45, release 36 | PASS, one release test skipped |
| `scripts/qualification/isolated-collector.sh` | PASS. 81 frames, only the fixture and the containment canary. |
| `infraguard audit` with `isolated_worker` against a loopback TLS fixture | Four fixed requests, `isolation:completed` recorded first, token absent from reports, exit 5 (incomplete coverage, expected) |
| arm64 runtime, hosted workflow, mutations, fuzzing, shutdown latency, store opt-in, netguard packet capture, govulncheck | NOT RUN |

### Next actionable task

Close P3-03 with failure injection for each isolation probe and ledger write, add
a fuzz target for the broker frames, then run the qualification workflow on both
architectures.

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

## Phase 2 next actionable task (superseded by Phase 3)

Implement and qualify a Linux-isolated collector worker with a separately
enforced, narrowly scoped broker. Refuse enforced mode until the isolation
proof succeeds. Run native amd64 and arm64 qualification on ext4 and retain
packet, cancellation, race, storage and release evidence. Independent security
review and hardware power-loss acceptance remain separate release blockers.

## Earlier baseline

Phase 1 established explicit target selection, signed audit anchors, release
signatures, pinned checksums and targeted correctness fixes. Its local test
results are historical and do not qualify the current working tree.

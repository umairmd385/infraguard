# Production transformation tracker

## Phase 9 status

InfraGuard remains **pre-release**. The approved Phase 8 candidate `202cacd` **failed** its amd64
gate. A corrected scratch commit, `e43db14`, passed it but is not approved. See
[Phase 9](PHASE-9-QUALIFICATION.md). Changes from Phase 8:

| Original task | Status | Evidence and remaining acceptance |
|---|---|---|
| P7-03 | IN_PROGRESS | amd64 passed on `e43db14`; approved candidate and arm64 open |
| P7-04 | BLOCKED | Deployment package and unprivileged rule test added; administrator install and independent verification open |
| P7-06 | IN_PROGRESS | [Storage matrix](STORAGE-ACCEPTANCE.md) records the remaining gaps |
| P7-22 | IN_PROGRESS | Local scan, SBOM and release gating pass; key guide added; enrollment and hosted signing open |
| P7-23 | BLOCKED | Review and durability records updated; reviewer and hardware needed |
| P7-24 | LOCALLY_VERIFIED | Full mutation and fuzz on `e43db14`; repeat on the approved candidate |

## Phase 8 status

InfraGuard remains **pre-release**. The owner-approved Phase 7 baseline is
`b176482d2d8f189097d0c0e0db32db4f6f4a2a84` on `phase-8-qualification`.
The baseline source fingerprint was
`a5d0a3b23c64a6fbbd698675c9349e338a3cfef27a09b2fb3defac384f26080d`.
The candidate fingerprint is `0760fd609811173a24bd3131db28f83436b69b25e0566e5cd3400a5e5f13ad96`, calculated
with `python3 scripts/qualification/source-identity.py`. The tracker and ignored
files are excluded. The approved source was committed locally as
`202cacd59bb0eb4e07c6c0ff59417e2e6300cb54`. No push or release was performed.
See [qualification evidence](PHASE-8-QUALIFICATION.md).

The local gating-script tests and `go mod verify` passed. A targeted mutation
run on the committed candidate caught `P7-S3-ACCOUNT-BLOCK` on Darwin arm64.
Its evidence is under `evidence/qualification/mutations/20261230T174852Z`.
Five-second Darwin fuzz diagnostics passed for the AWS and Kubernetes
collector targets. These runs do not satisfy the full Linux mutation and
scheduled fuzz gates.

| Original task | Status | Evidence and remaining acceptance |
|---|---|---|
| P7-01 | LOCALLY_VERIFIED | Baseline reviewed and committed locally with owner approval |
| P7-02 | IN_PROGRESS | Guard key ownership and documentation examples corrected. Independent review and exhaustive channel tests remain |
| P7-03 | BLOCKED | Native arm64 diagnostic build, vet and selected race tests passed. Full ext4, namespace, packet and amd64 gates remain |
| P7-04 | BLOCKED | Application-only restriction remains. Administrator-owned enforcement and independent verification required |
| P7-05 | LOCALLY_VERIFIED | Historical independent signing fixtures retained. Native transport qualification remains open |
| P7-06 | IN_PROGRESS | Protection matrix reconciled. Portable crypto and selected race tests pass. Native rotation, recovery and channel qualification remain |
| P7-07 | IN_PROGRESS | Existing S3 synthetic tests pass. Native transport and qualified execution remain open |
| P7-08 | IN_PROGRESS | Typed IAM identity, policy, trust, boundary, password and credential metadata reads implemented. Synthetic tests pass. Effective access and full native qualification remain open |
| P7-09 | IN_PROGRESS | Typed RBAC, ServiceAccount, NetworkPolicy, Service and Ingress reads implemented. Missing role and denied-read tests pass. Admission configurations, Gateway API and native qualification remain open |
| P7-10 | IN_PROGRESS | Literal Terraform assessment remains partial |
| P7-11 | IN_PROGRESS | Dockerfile and Kubernetes offline syntax coverage remains partial |
| P7-12 | IN_PROGRESS | Secret detection precision and comprehensive output-channel tests remain open |
| P7-13 | IN_PROGRESS | Go advisory matching remains limited |
| P7-14 | IN_PROGRESS | Domain and protocol catalogue integration remains open |
| P7-15 | NOT_STARTED | Unified assessment workflow and per-module coverage remain open |
| P7-16 | IN_PROGRESS | Three portable Terraform benchmark runs at four sizes recorded. Full pipeline and Linux budgets remain |
| P7-17 | NOT_STARTED | Evidence-backed graph deferred until collectors stabilize |
| P7-18 | NOT_STARTED | Technical control mappings and licensing review remain open |
| P7-19 | IN_PROGRESS | Reporting improvements and remediation verification remain open |
| P7-20 | IN_PROGRESS | End-to-end offline onboarding and CI example qualification remain open |
| P7-21 | NOT_STARTED | Reproducible competitor correctness harness remains open |
| P7-22 | IN_PROGRESS | Release authenticity, vulnerability scan and independent publisher enrollment remain open |
| P7-23 | BLOCKED | Independent review and hardware durability require owner-provided resources |
| P7-24 | IN_PROGRESS | 368 source matches and 26 scheduled fuzz targets counted. Full execution requires a frozen candidate |

The next actionable task is to run the mandatory native qualification
matrix on the frozen candidate. No task is marked
QUALIFIED or EXTERNALLY_VERIFIED on the strength of local diagnostics.

## Phase 7 status

InfraGuard remains **pre-release**. The starting commit was
`a201fdb8000ecc558108a9001578039fdef814a4` and the starting working-tree
fingerprint matched the supplied Phase 6 value
`e6432928ccdc3a1364b04ffc238569bff5c6b798774eac219d9002b21f889e5a`.
All Phase 6 changes and historical evidence were retained. No commit, push,
release or real infrastructure access was performed.

Current working-tree identity `a5d0a3b23c64a6fbbd698675c9349e338a3cfef27a09b2fb3defac384f26080d` is computed with
`python3 scripts/qualification/source-identity.py`. The tracker and ignored
files are excluded. This is a working-tree fingerprint, not a release commit.
See the [qualification record](PHASE-7-QUALIFICATION.md) for commands, failures,
measurements and environmental limits.

### Phase 6 baseline assessment

The existing Phase 6 table below is historical. The source review and current
local tests support these dispositions.

| Phase 6 task | Current assessment |
|---|---|
| P6-01 | Signing wrapper and expiry present. Independent fixed-shape Python fixtures added in P7-05 |
| P6-02 | Partial field and pattern redaction. Exhaustive channel coverage remains open |
| P6-03 | Confidential encryption and keyed reads present. Portable crypto tests pass, Linux recovery unqualified |
| P6-04 | Independent confinement remains blocked, application-only guard |
| P6-05 | S3 settings expanded in P7-07. Native AWS execution remains unqualified |
| P6-06 | IAM account summary only in native collection. Policy and identity coverage open |
| P6-07 | Controller collection and partial workload checks present. Native RBAC and networking open |
| P6-08 | Infrastructure and offline rules present. Domain and protocol catalogue unification open |
| P6-09 | Kubernetes and Dockerfile checks present. List handling added, Docker syntax still partial |
| P6-10 | CycloneDX and SPDX parsing and stable Go matching present. Broader ecosystem and schema coverage open |
| P6-11 | Local parsing benchmarks present. No end-to-end Linux budget |
| P6-12 | Synthetic demo and separate AWS snapshot workflow present |
| P6-13 | Graph and compliance mappings remain open |
| P6-14 | Qualification scripts present. 368 mutation snippets match, two new mutants caught locally. Full candidate gate remains open |

### Phase 7 execution

| ID | Priority | Status | Acceptance, files and security impact | Verification, limitation and next action |
|---|---|---|---|---|
| P7-01 | P0 | LOCALLY_VERIFIED | Baseline identity and source review recorded here | Fingerprint matched. Preserve working tree and prior evidence |
| P7-02 | P0 | IN_PROGRESS | Review authorization, output, storage, collectors, parsers and release workflows. Corrections in AWS and offline packages | Local tests and vet passed. Complete independent review and channel tests |
| P7-03 | P0 | BLOCKED | Native Linux amd64 and arm64 functional, race, packet and storage gates | Cross-builds passed only. Run on approved native Linux hosts |
| P7-04 | P0 | BLOCKED | Independent network confinement must cover DNS, IPv4, IPv6 and child processes | Application-only remains. [Deployment design](PHASE-7-CONFINEMENT-DESIGN.md) requires administrator-owned policy and packet tests |
| P7-05 | P0 | LOCALLY_VERIFIED | `internal/netguard` independent SigV4 fixtures and request deadline bound to session expiry | Published and Python reference tests passed. Native transport and clock-change review remain |
| P7-06 | P0 | IN_PROGRESS | Confidential report and ledger paths, schema-aware redaction and output inventory | Portable crypto tests passed. Verify Linux publication, key rotation, concurrency and all channels |
| P7-07 | P1 | IN_PROGRESS | `internal/netguard`, `awscollect`, `infra` add S3 Control account block and bucket policy, encryption, versioning, logging, ownership and ACL posture | Synthetic positive, denied, malformed and absence tests pass. Policy body discarded; no effective access proof. Linux transport qualification open |
| P7-08 | P1 | IN_PROGRESS | Native IAM summary remains available | Implement bounded users, groups, roles and policy reads with explicit inference limits |
| P7-09 | P1 | IN_PROGRESS | Native controller reads and offline Lists supported | Implement typed RBAC, network and admission reads, verify missing evidence and minimal permissions |
| P7-10 | P1 | IN_PROGRESS | `internal/offline/terraform.go` parses HCL and JSON for explicit AWS literals, with budgets and no provider execution | Literal, malformed, depth and unknown tests pass. Modules, defaults and dynamic values remain incomplete |
| P7-11 | P1 | IN_PROGRESS | Kubernetes List and inherited user tests in `internal/offline` | Portable tests pass. Dockerfile stages, variables and heredocs remain incomplete |
| P7-12 | P1 | IN_PROGRESS | Local secret indicators mask values and exclude binary data | Existing tests pass. Versioned confidence, entropy and measured precision remain open |
| P7-13 | P1 | IN_PROGRESS | CycloneDX/SPDX and pinned offline Go advisory matching | Existing tests pass. Full schema, prerelease and additional ecosystem support remain open |
| P7-14 | P1 | IN_PROGRESS | Terraform and S3 rules registered in catalogue | Catalogue drift tests pass. Domain and protocol integration remains open |
| P7-15 | P1 | NOT_STARTED | Unified assessment profiles with per-module coverage | Design and implement after collector stabilization |
| P7-16 | P1 | IN_PROGRESS | `internal/offline/bench_test.go` adds bounded Terraform scale benchmarks | Three local runs at four sizes recorded. Measure full pipeline, RSS, GC and Linux budgets |
| P7-17 | P2 | NOT_STARTED | Evidence-backed relationship graph | Define bounded observed and inferred edges |
| P7-18 | P2 | NOT_STARTED | Versioned technical compliance mappings | Review licensing and evidence requirements before implementation |
| P7-19 | P2 | IN_PROGRESS | Existing HTML, JSON and SARIF reporting | Pinned SARIF validation passed. Remediation verification and richer reporting remain open |
| P7-20 | P2 | IN_PROGRESS | Offline guide updated for Terraform and Lists | Test onboarding and CI examples end to end |
| P7-21 | P2 | NOT_STARTED | Reproducible competitor correctness harness | Pin tools and synthetic fixtures before measuring |
| P7-22 | P0 | IN_PROGRESS | HCL dependency and license policy reviewed, release workflow inspected | Module verification and SBOM policy test pass. govulncheck, hosted signing and enrolled key verification open |
| P7-23 | P0 | BLOCKED | Independent review and durability | Review package updated. Native crash recovery and hardware power-loss acceptance require authorized hosts |
| P7-24 | P0 | IN_PROGRESS | `scripts/qualification` adds Terraform fuzz and two targeted mutations | Gate regressions pass, both overlay mutants caught. Full 368-target execution and scheduled fuzz require a frozen candidate |

### Phase 7 next actionable task

Arrange native Linux amd64 and arm64 qualification with ext4, network
namespaces and packet capture. Obtain owner approval for a committed candidate
before freezing it. Meanwhile, continue P7-08 with bounded typed IAM reads
and P7-09 with Kubernetes RBAC collection. Keep production acceptance blocked
until independent evidence closes every mandatory gate.


## Phase 6 status

InfraGuard remains **pre-release**. This is a partially implemented working tree,
based on Phase 5 commit `a201fdb8000ecc558108a9001578039fdef814a4`. No real
infrastructure, hosted workflows, pushes or releases were used. No independent
acceptance or native Linux qualification has occurred.

Working-tree identity `e6432928ccdc3a1364b04ffc238569bff5c6b798774eac219d9002b21f889e5a` is produced by
`python3 scripts/qualification/source-identity.py`. It covers tracked and
unignored untracked files, including file names and symlink targets, and excludes
this tracker and ignored evidence. It is a working-tree fingerprint and does not
identify a committed release candidate.

| ID | Priority | Status | Acceptance, changed files and security impact | Verification, limitations and next action |
|---|---|---|---|---|
| P6-01 | P0 | LOCALLY_VERIFIED | Signing-only AWS SDK in `internal/netguard/sigv4.go`; pinned session expiry in `internal/clusterbind/aws.go`. No ambient SDK credentials or transport. | Published IAM/S3 vectors and five-second wrapper fuzz passed. The differential oracle shares the production signer. Review against independent implementations and qualify on Linux. |
| P6-02 | P0 | IN_PROGRESS | Versioned presentation field classification and redaction in `internal/output` and `internal/protection`. Expanded token patterns and nested field handling. | Portable redaction and output tests passed. Unknown free text and keys can still contain secrets. Extend source-specific minimization and channel fixtures. |
| P6-03 | P0 | IMPLEMENTED | Opt-in confidential reports and audit event encryption in `internal/store`, `internal/audit`, `internal/cli`. Keyed reads, export and anchors supported. Public structural metadata remains visible. | Portable encryption, ledger and key tests passed. Linux publication, crash and recovery tests were cross-built only. Run them on qualified ext4. |
| P6-04 | P0 | BLOCKED | Independent network enforcement evaluated in [network review](PHASE-6-NETWORK-REVIEW.md). No privileged helper or enforced mode added. | No Linux namespace, cgroup or packet runtime. Establish administrator-owned policy and prove denied traffic independently. |
| P6-05 | P1 | IN_PROGRESS | Scoped S3 list, bucket public block and policy status in `internal/netguard`, `internal/awscollect`, `internal/infra`. Expected owner and approved region enforced. | Synthetic collector tests passed. Guard integration fixture compiled for Linux only. Account block, encryption, versioning, logging and ownership remain open. |
| P6-06 | P1 | IN_PROGRESS | Native IAM still covers account summary. | User, role, group and policy collection and effective-permission analysis remain open. Add bounded reads and explicit coverage. |
| P6-07 | P1 | IN_PROGRESS | Typed controller lists and read-only role in `internal/kubecollect`, `internal/netguard/cluster.go`, `internal/infra/k8s_native_readonly_clusterrole.yaml`. | Synthetic controller and unavailable-read tests passed. Workload coverage remains partial. Native RBAC, services, network policies and admission collection remain open. |
| P6-08 | P1 | IN_PROGRESS | Offline rules appear in `rules` via `internal/cli/rules_cmd.go` and `internal/offline`. | Rule discovery tests passed. Domain, email, TLS and HTTP rules remain outside the catalogue. |
| P6-09 | P1 | LOCALLY_VERIFIED | Bounded Kubernetes and Dockerfile assessment and local secret indicators in `internal/offline`. No execution or network. | Portable and race tests plus five-second manifest fuzz passed. Terraform, Docker heredocs and variable resolution remain unsupported. |
| P6-10 | P1 | IN_PROGRESS | CycloneDX 1.5 and SPDX 2.3 ingestion, dependency edges and pinned offline Go advisory matching in `internal/offline/sbom.go`. | Wrong digest, stale feed, version and parser tests passed. Five-second SBOM fuzz passed. Prereleases and other ecosystems remain incomplete. No maintained feed is bundled. |
| P6-11 | P1 | IN_PROGRESS | Scale benchmarks in `internal/offline/bench_test.go`, bounded batches and allocation profiles. | Three Darwin arm64 iterations at 100 to 100,000 workloads passed. Linux performance budgets and independent phase measurements remain open. |
| P6-12 | P2 | IN_PROGRESS | Synthetic before/after demo in `examples/phase6`, JSON/SARIF output and CLI guides. | Demo returned 9 findings before and 0 after. Pinned SARIF schema validation passed. The AWS snapshot uses the separate existing scan command. |
| P6-13 | P2 | NOT_STARTED | Container metadata, evidence-backed graph, compliance mappings and competitive evaluation. | No qualification. Implement after core collection and offline coverage. |
| P6-14 | P0 | BLOCKED | Qualification and mutation safety in `scripts/qualification`. Mutation runner refuses dirty source; five new targeted mutants added. | Five overlay mutants caught locally. Full mutation suite, Linux runtime, packet, namespace, storage, govulncheck and hosted gates remain open. |

### Phase 6 verification

- `go test -race ./internal/offline ./internal/audit ./internal/protection ./internal/awscollect ./internal/kubecollect -count=1` passed on Darwin arm64.
- Targeted infrastructure, signing, binding, catalogue, configuration and supply-chain tests passed. `go vet ./...`, `go mod verify`, boundary checks and `git diff --check` passed.
- Linux amd64 and arm64 test packages cross-compiled using `go test -exec /usr/bin/true ./...`. This did not execute Linux tests. A Windows amd64 binary also cross-built.
- `bash scripts/qualification/sarif.sh` passed with locally cached Python schema dependencies. `test-gating.sh` and `test-run-mutations.sh` passed. The latter initially failed on macOS Bash 3 because of `mapfile`; the runner was corrected and the regression test rerun.
- Three five-second fuzz runs passed for `FuzzSignAWS`, `FuzzManifest` and `FuzzSBOM`. The signing fuzz seed initially conflicted with the new duplicate-header rejection and was corrected. The full scheduled fuzz duration remains unrun.
- Five targeted P6 mutations were caught using Go source overlays. The first attempt had a noncompiling advisory mutant and a nondetecting S3 mutant. Both were corrected and rerun. All 366 manifest snippets match once. Full committed-candidate mutation execution remains unrun.
- `go test ./... -count=1` on macOS failed. Linux-only secure storage, platform and no-egress fixtures are unavailable. These failures are preserved in `evidence/phase6-local/infraguard-macos-tests.log` from an intermediate working tree.
- Logs, profiles and checksums are in the ignored local `evidence/phase6-local/` directory. Preserve them separately for review. The benchmark measured combined YAML parsing and evaluation on Apple M5. At 100,000 workloads the three runs took 0.586 to 0.609 seconds and allocated about 585.7 MB per operation. The resource probe reported 16,105,472 peak resident bytes and 0.704 user seconds. Allocation profiling attributed about 66% of allocated space to YAML parser nodes. These measurements do not establish Linux budgets.

### Phase 6 next action

Run the full mandatory gate on a clean, committed candidate in approved native
Linux amd64 and arm64 environments. Retain all failed and skipped evidence.
Complete independent confinement and review, then continue S3, IAM and
Kubernetes coverage and the remaining offline modules. Hardware durability,
publisher enrollment, hosted gates and independent acceptance remain open.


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

## Phase 9C status

See [the candidate record](PHASE-9C-QUALIFICATION.md) for evidence and blockers.
The proposed candidate requires owner approval before a canonical commit.
Native Linux qualification, real bounded filesystem exhaustion, deployed
confinement, independent review and hardware durability remain BLOCKED.

Proposed source fingerprint (tracker excluded)

`b5cf11fe53885ad4444cacf07bb90cc42de025e43f195ac06237bac896b49b20`

## Phases 10–17 implementation cycle

Development branch `phase-10-product-completion` preserves the frozen
`phase-9-candidate` commit `394a5ed5d08f55e4086c91c2d4ebaee20ddfb6a3`.
Starting source fingerprint
`b5cf11fe53885ad4444cacf07bb90cc42de025e43f195ac06237bac896b49b20`.
Ending working-tree fingerprint, excluding this tracker
`f86d074a3a7cf094ce96b1d50abdc7134d2706245633ed7dfacef5656a86953c`.

The local assessment engine now combines explicitly selected files and snapshots,
reports coverage and unknowns, evaluates policies and unsigned baselines, and
produces evidence-linked inventory, risk and report exports. Selected normalized
cloud facts, static IaC checks, SBOM relationships and pinned advisory matching
extend existing evaluators. The storage keyring is in memory only. All new
functionality is IMPLEMENTED_UNVERIFIED pending Phase 18.

The [capability matrix](PRODUCT-CAPABILITY-MATRIX.md) records providers, resource
coverage and limitations. The [registered rule catalogue](IMPLEMENTED-RULE-CATALOGUE.json)
and [implementation inventory](PRODUCT-IMPLEMENTATION-INVENTORY.json) contain
static counts, task status, changed files, security implications, prepared tests,
dependencies and next actions. The [assessment guide](../guide/unified-assessment.md),
[integration guide](../guide/ci-exports.md) and [operations guide](../guide/product-operations.md)
describe local use. Synthetic inputs live in `examples/product-offline`.

No tests, builds, vet, fuzz or mutation campaigns, benchmarks, live assessments,
or qualification workflows were run in this cycle. Static source review and
formatting were performed. Historical Phase 9 evidence retains its original
identity. No release, tag, push or production qualification was performed.

Outstanding work includes authorized unified live orchestration, expanded guarded
cloud collection, broader IaC and package ecosystem support, effective identity
and network relationships, authenticated lifecycle storage, persistent key
management and independent acceptance. The [release checklist](PHASE-17-RELEASE-PREPARATION.md)
and [Phase 18 plan](PHASE-18-VERIFICATION-PLAN.md) preserve the release gates.

### Exact continuation

Start with P10-03. Design and implement a scoped adapter around existing
authorization and guarded collection APIs, preserving immutable targets,
credential binding, expiry, cancellation and fail-closed behavior. Prepare
regression fixtures without running them. Continue with P11-02 and the remaining
limitations in the inventory. Freeze a new candidate only after implementation
review and authorization, then execute Phase 18 on its recorded identity.


## Final implementation gap closure and feature freeze

This cycle continues the same branch and preserves the frozen Phase 9
candidate. Starting working-tree fingerprint
`f86d074a3a7cf094ce96b1d50abdc7134d2706245633ed7dfacef5656a86953c`.

Ending working-tree fingerprint, excluding this tracker
`18edb5d73b2b2352cd971e4ad0e1c26682221d861904f2613ff26c5254c1750b`.

P10-03 now routes explicitly authorized, bounded sources through the existing
guarded audit path. Persistent Linux vault management is integrated with
confidential audit storage, historical reads, protection and sealed assessment
exports. Kubernetes effective user handling, Dockerfile stage handling,
canonical package comparisons, protocol discovery and derived finding lifecycle
were extended. All new work remains IMPLEMENTED_UNVERIFIED.

The static catalogue contains 136 registered finding rules and 11 protocol
check descriptors. The inventory lists 30 Go fuzz declarations and 380
mutation definitions. These counts describe source declarations only.

The [final review](FINAL-IMPLEMENTATION-REVIEW.md) records corrected
source-level issues and remaining limits. The
[capability matrix](PRODUCT-CAPABILITY-MATRIX.md) and
[feature-freeze checklist](RELEASE-FEATURE-FREEZE.md) exclude unsupported
provider, parser, ecosystem, identity and compliance capabilities from the
proposed release. The [Phase 18 plan](PHASE-18-VERIFICATION-PLAN.md) retains
all mandatory gates.

No builds, tests, static analysis commands, benchmarks, fuzz or mutation
campaigns, qualification workflows or live infrastructure assessments were
executed. No commit, push, tag or publication was made. Historical Phase 9
results remain bound to their original identity.

### Next authorized milestone

Freeze a canonical candidate and record its identity, then execute Phase 18
only after authorization. Independent acceptance remains outstanding.

## Phase 18A final candidate preparation

Branch `phase-10-product-completion`, historical HEAD
`394a5ed5d08f55e4086c91c2d4ebaee20ddfb6a3` preserved.

Starting fingerprint
`18edb5d73b2b2352cd971e4ad0e1c26682221d861904f2613ff26c5254c1750b`.

Proposed ending fingerprint, excluding this tracker
`bbc9a0c35792f31c2b93b689e870ef1ba996847ed531390c660abdf6d65a3451`.

The [source review](PHASE-18A-SECURITY-REVIEW.md) records the sealed-history
and vault platform corrections and their prepared regression tests. The
[capability matrix](PRODUCT-CAPABILITY-MATRIX.md), [rule catalogue](IMPLEMENTED-RULE-CATALOGUE.json)
and [changed-file inventory](PRODUCT-IMPLEMENTATION-INVENTORY.json) describe
136 registered rules, 11 protocol descriptors, 30 fuzz declarations and
380 mutation definitions. All new implementation remains IMPLEMENTED_UNVERIFIED.

The [acceptance matrix](PHASE-18A-ACCEPTANCE.md) records outstanding gates.
The [runner](PHASE-18-VERIFICATION-RUNNER.md), [package inventory](PHASE-18A-PACKAGE-INVENTORY.md),
[deployment guide](../guide/release-deployment.md), [release notes](PHASE-18A-RELEASE-NOTES.md),
[pilot plan](PHASE-18A-PILOT.md) and [backlog](POST-RELEASE-BACKLOG.md) are
prepared. The [candidate proposal](PHASE-18A-CANDIDATE.md) records owner actions.

No builds, tests, static analyzers, benchmarks, fuzz or mutation campaigns,
qualification workflows or live assessments ran. No commit, push, tag or
publication was made. Historical evidence remains tied to its original identity.

Next action is explicit owner approval for one local candidate commit only.
Phase 18B execution and subsequent release decisions require separate approval.

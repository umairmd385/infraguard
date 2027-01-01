# Phase 18 consolidated verification plan

All activities below are NOT_RUN for the Phase 10 development working tree.
Historical Phase 9 evidence applies only to its recorded source identity.
Freeze and record the new candidate before execution. Preserve failed runs.
The [Phase 18A acceptance matrix](PHASE-18A-ACCEPTANCE.md) is authoritative
for gate status. The [verification runner](PHASE-18-VERIFICATION-RUNNER.md)
is prepared for separate authorization and has not been executed.

| Activity | Evidence to retain |
|---|---|
| Formatting and build | Go version, formatting diff, native build logs and target identities |
| Static analysis | go vet, dependency and static analysis output |
| Unit, integration and end-to-end | Full command lines, exit codes, logs and source identity |
| Race and regression | Race detector output, historical regressions and platform details |
| Golden reports | JSON, HTML escaping, SARIF, CSV formula safety, JUnit and JSONL fixtures |
| Parser fuzzing | Enumerated fuzz targets, seed corpus, duration and failures |
| Mutation campaign | Enumerated mutation targets, killed/survived/invalid results |
| Native Linux amd64 and arm64 | Native host identities and full mandatory qualification evidence |
| Independent packet verification | Captures, independent reviewer, rules and denied traffic evidence |
| Encrypted storage recovery | Wrong-key, tamper, rotation, restore and historical-key evidence |
| Bounded filesystem exhaustion | Real isolated bounded filesystem, error and recovery evidence |
| Dependency vulnerability and SBOM review | Pinned feed identity, dependency scan, license review and SBOM |
| Signature and provenance verification | Independently pinned publisher key, tamper checks and provenance |
| Hosted qualification and controlled SARIF ingestion | Approved hosted runs and accepted/rejected SARIF records |
| Independent security review | Reviewer scope, findings, remediation and sign-off |
| Hardware durability | Approved power-loss protocol and recovery evidence |
| Competitive correctness and performance | Comparable datasets, correctness results, timing, CPU, RSS and allocations |

## Sequence

1. Review the source inventory and remaining implementation gaps. Freeze a
   candidate with a new source identity after explicit authorization.
2. Run formatting, build, static analysis and unit tests on that identity.
3. Run integration, end-to-end, race, regression and golden report tests.
4. Enumerate actual fuzz targets and mutation definitions from the frozen
   source. The current static inventory lists 30 Go fuzz declarations and
   380 registered mutations. Recalculate after changes and run the full campaigns.
   These are static declaration counts, with no execution results.
5. Run the existing mandatory native qualification gates on both architectures.
   Preserve original workflows and acceptance criteria.
6. Collect independent packet, storage, exhaustion, hosted SARIF, signature,
   SBOM and security-review evidence. Hardware durability requires an approved
   separate environment and operator.
7. Fix defects and requalify the changed identity. Do not transfer pass results
   between different source identities without an explicit evidence rule.

## Candidate-specific evidence

- Exercise independently authorized mixed plans, expired and revoked grants,
  binding changes, cancellation during publication, missing or tampered
  publications, scope mismatches, and encrypted output refusal.
- Qualify vault initialization, concurrent access, interrupted rotation,
  recovery, historical report and ledger selection, retirement, wrong keys,
  cross-file binding, rollback exposure and filesystem exhaustion.
- Exercise Kubernetes ephemeral and inherited security contexts against
  synthetic responses. Review declared policy and native collection boundaries.
- Run independent version-ordering vectors, malformed PURLs, missing or stale
  advisory data, duplicate aliases and unsupported ecosystems.
- Exercise Dockerfile stage inheritance, heredocs, unsupported expansions,
  Terraform static expressions, template limits and secret output channels.
- Verify source catalogue agreement, protocol descriptors, policy inheritance,
  coverage gates, lifecycle resolution, evidence graph limits and control mapping.
- Compare CSV, JSONL and Markdown goldens and review JSON, HTML, SARIF and JUnit
  escaping and bounded output. Exercise synthetic CLI and CI scenarios.
- Review the [release exclusions](RELEASE-FEATURE-FREEZE.md) and all
  IMPLEMENTED_UNVERIFIED entries before accepting any candidate.

These are planned checks. Prepared tests and mutation definitions have not
been executed and may require correction during qualification.

## Performance preparation

The new Go benchmark sources cover 100, 1,000, 10,000 and 100,000 synthetic
items in bounded batches. BenchmarkLocalPipeline includes safe reads, evaluation,
aggregation and JSON rendering. Benchmarks report allocations and separate graph and
serialization stages. Existing offline benchmarks cover parsing and encryption.
Use native host tooling for CPU time and peak RSS, and Go runtime profiling for
GC, allocations and stage attribution. Record hardware, Go version, data
identity and configured worker count. Larger workloads must be batched and
reported with per-batch limits. No measurements have been collected here.

Review scripts before running them. Live infrastructure, paid resources,
packet capture, destructive exhaustion and hardware tests require separately
authorized environments. Release publication, tags and pushes require separate
authorization.

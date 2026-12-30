# Phase 7 qualification record

Status remains **BLOCKED** for production. This record describes local
working-tree checks on Darwin arm64, Apple M5, Go 1.27.5. The baseline and
current source fingerprint are recorded in the transformation tracker.
No native Linux, hosted, real infrastructure or hardware qualification ran.

## Local results

| Check | Result |
|---|---|
| `go vet ./...`, `go mod verify`, `git diff --check` | PASS |
| Race tests for offline, audit, protection, AWS and Kubernetes collectors, infra, cluster binding and supply chain | PASS |
| Published and independent Python SigV4 fixtures | PASS, including S3 Control request shape |
| Confidential configuration focused test | PASS |
| Full config race suite | FAIL on Darwin because protected filesystem operations require Linux |
| Netguard full suite | BLOCKED by host socket restrictions and Linux no-egress fixtures |
| Linux amd64 and arm64 `go test -exec /usr/bin/true ./...` | Cross-compilation PASS. Tests did not execute |
| Terraform fuzz, 5 seconds with two workers | PASS, 114,672 executions |
| Qualification gating and mutation-runner regression scripts | PASS with writable Go cache |
| Mutation source matching | 368 of 368 snippets match once |
| Two new mutation overlays | Both caught by their named tests. Full mutation suite NOT RUN |
| Scheduled fuzz, namespace, packet capture, storage and crash recovery | NOT RUN on native Linux |
| govulncheck, hosted gates, publisher enrollment, hardware durability and external review | NOT RUN |

The Terraform example initially expected three findings. Two separate disabled
S3 settings and two database settings produce four. The test and guide were
corrected and rerun.

The first mutation-runner regression attempt failed because the default Go
build cache was outside the writable sandbox. The rerun with a temporary
writable cache passed. The initial fuzz-gate regression expected 25 targets;
the expectation was updated to 26 and rerun.

## Performance

The [benchmark output](evidence/phase7-terraform-benchmark.txt) contains three
single-iteration Darwin arm64 measurements for 100, 1,000, 10,000 and 100,000
synthetic resources. The 100,000-resource runs took 0.380, 0.741 and 1.021
seconds and allocated approximately 860.8 MB each. Each file contains 100
resources. This measures HCL parsing and literal evaluation only, excluding
traversal, reporting, encryption and live collection. Peak RSS, CPU and GC
were not measured for this benchmark. Variability is substantial and no
Linux budget is established.

## Output-channel review

| Channel | Control and remaining exposure |
|---|---|
| stdout and stderr | Output sink bounds and redacts known patterns. CLI and third-party paths still need exhaustive channel tests |
| Structured reports, HTML and SARIF | Schema-aware field protection and contextual HTML escaping. Unknown free text can contain secrets |
| Audit events and evidence | Typed fields and response digests. Confidential mode encrypts authoritative event data |
| Snapshots and temporary files | Private storage and optional authenticated encryption. Linux publication and crash behavior remain unqualified |
| History, diff and exports | Keyed reads and redacted export. Export is non-authoritative and may retain unclassified data |
| Crash diagnostics | Recovered panics use safe codes. Runtime fatal traces and host swap remain outside the output sink |

Synthetic fixtures cover several protected paths. Exhaustive channel coverage,
key rotation and interrupted publication require additional tests. Never use
real secrets in qualification fixtures.

## Release and confinement review

The release workflow requires qualification for the tagged commit and signs
artifacts using a configured publisher key. Runner-generated provenance is
not an independent build attestation. Hosted execution, key enrollment,
artifact verification and independent dependency review remain open.

The application guard remains the only network boundary for native collectors.
The [network review](PHASE-6-NETWORK-REVIEW.md) describes the administrator-owned
Linux deployment and independent packet tests needed before enforced mode.
No privileged helper or enforced mode is enabled.

## Next qualification

Use an authorized native Linux amd64 and arm64 environment with ext4,
network namespaces and packet capture. Freeze the reviewed source in a
committed candidate with owner approval, then run the full mandatory
qualification workflow for that exact commit. Retain failures and skipped
tests. Requalify any changed source. Hardware power-loss testing requires
separate owner approval and disposable hardware.

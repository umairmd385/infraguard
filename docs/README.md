# InfraGuard documentation

| Folder | What is in it | Who needs it |
|---|---|---|
| [guide](guide/getting-started.md) | How to check each kind of target and read results | Everyone |
| [reference](reference) | Commands, configuration, report format, limits | Users looking something up |
| [design](design) | How it works inside and why | Contributors and reviewers |
| [project](project) | Building, testing, planning records | Contributors |

## Using InfraGuard

Start with [Getting started](guide/getting-started.md).

| Page | For |
|---|---|
| [Domains](guide/domains.md), [AWS](guide/aws.md), [Kubernetes](guide/kubernetes.md), [Hosts](guide/hosts.md), [Web scan](guide/web-scan.md) | Checking one kind of target |
| [Results](guide/results.md) | Reading reports, exit codes, fixing and proving it |
| [Troubleshooting](guide/troubleshooting.md) | Error messages |
| [Command reference](reference/CLI-REFERENCE.md) | Every command and flag |
| [Configuration](reference/CONFIG-SPECIFICATION.md) | Writing config, grant and exception files |
| [Limitations](reference/LIMITATIONS.md), [Platform support](reference/PLATFORM-SUPPORT.md), [Scanners](reference/SCANNERS.md) | What it does not do |

## Design and contributing

- [Architecture](design/ARCHITECTURE.md), [Authorization model](design/AUTHORIZATION-MODEL.md), [Threat model](design/THREAT-MODEL.md), [Safety contract](design/SAFETY-CONTRACT.md), [Decision records](design/ADR)
- [Developing](project/DEVELOPING.md), [Changelog](../CHANGELOG.md)
- [Production readiness](project/PRODUCTION-READINESS.md), [Transformation tracker](project/TRANSFORMATION-TRACKER.md)

- [Pinned Kubernetes collection](guide/pinned-kubernetes.md), [Protected exports](guide/protected-exports.md)
- [Security traceability](design/SECURITY-TRACEABILITY.md), [Independent review](project/SECURITY-REVIEW.md), [Durability protocol](project/DURABILITY-QUALIFICATION.md), [SARIF qualification](project/SARIF-QUALIFICATION.md)
- [Kubernetes workload rules](design/WORKLOAD-RULES.md)
- [Unified assessment](guide/unified-assessment.md), [authorized plans and vault](guide/unified-live-and-vault.md), [CI exports](guide/ci-exports.md)
- [Deployment and rollback](guide/release-deployment.md), [candidate acceptance](project/PHASE-18A-ACCEPTANCE.md), [verification runner](project/PHASE-18-VERIFICATION-RUNNER.md)

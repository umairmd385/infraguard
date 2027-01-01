# InfraGuard

**A security-first infrastructure assessment tool for DevOps, Cloud, SRE and security engineers.**

InfraGuard checks public and private domains (DNS, email, TLS, HTTP), AWS accounts, Kubernetes clusters and Linux/Docker hosts that you are authorized to assess. It produces redacted evidence, a tamper-evident audit ledger and JSON/HTML reports, then helps you prioritize fixes and compare runs. It is not a WAF, SIEM, EDR, exploit tool or auto-remediation engine.

<p align="center">
  <a href="https://infraguard.corecloudops.com/media/infraguard-demo.mp4"><img src="docs/assets/demo-preview.jpg" alt="Watch the 70-second demo: a scan of a test app is refused without approval, finds two exposed files, and confirms they are fixed" width="720"></a>
</p>

**Read the [user guide](docs/guide/getting-started.md)** · [Commands](docs/reference/CLI-REFERENCE.md) · [Limitations](docs/reference/LIMITATIONS.md) · [All documentation](docs/README.md) · [Changelog](CHANGELOG.md)

The development branch adds [unified local assessment](docs/guide/unified-assessment.md),
a [synthetic demonstration](examples/product-offline/README.md) and
[CI export contracts](docs/guide/ci-exports.md). These changes remain unverified
pending [Phase 18](docs/project/PHASE-18-VERIFICATION-PLAN.md).
The proposed [candidate](docs/project/PHASE-18A-CANDIDATE.md) remains
IMPLEMENTED_UNVERIFIED. See the [acceptance matrix](docs/project/PHASE-18A-ACCEPTANCE.md),
[deployment guide](docs/guide/release-deployment.md) and
[proposed release notes](docs/project/PHASE-18A-RELEASE-NOTES.md).

> **Release status:** [v0.1.4](https://github.com/umairmd385/infraguard/releases/tag/v0.1.4) is the newest release and includes `infraguard scan`. It is a pre-release. What changed: [CHANGELOG](CHANGELOG.md).

## What a scan looks like

`infraguard scan k8s` on a made-up cluster:

```text
Scanned: k8s demo-shop (collected 2026-12-29T09:00:00Z)

REACHABLE FROM OUTSIDE
  HIGH      ingress monitoring/grafana  admin UI monitoring/grafana, plain HTTP
  Look: kubectl get ingress,gateway,svc -A

CAN CONTROL THE CLUSTER
  CRITICAL  ServiceAccount:ci/deployer  everything, cluster-admin  (clusterrolebinding/deployer)
  CRITICAL  Group:support               can reach control of the cluster, exec into pods  (rolebinding/shop/support)
                                        → can exec into pods in ci, so as ServiceAccount:ci/deployer, which has cluster-admin
  CRITICAL  ServiceAccount:ci/runner    can reach control of the cluster, exec into pods, run workloads  (rolebinding/ci/runner-exec)
                                        → can exec into pods in ci, so as ServiceAccount:ci/deployer, which has cluster-admin
  Look: kubectl get clusterrolebindings,rolebindings -A -o wide

CAN TAKE OVER A NODE
  CRITICAL  ci/runner (x2 pods)  privileged
  Look: kubectl get pods -A -o wide

HARDENING
  3 mount a ServiceAccount token · 1 may run as root
  2 namespaces without NetworkPolicy · 1 without Pod Security enforcement · 1 namespace with open outbound traffic

OTHER
MEDIUM    NetworkPolicy enforcement is not verified              1
          Fix: Use a network plugin that enforces NetworkPolicy, and test it.

Findings, platform included: 4 critical, 6 high, 10 medium · 0 areas not checked
Details and fixes: --all · Full report: --out DIR
Quick scan: no approval recorded, result not tamper-evident.
```

## Why InfraGuard

For when you have to show someone else what was assessed, with whose permission, and what was not seen. The scope, approval and record points below are about `audit`; the [quick scan](docs/reference/LIMITATIONS.md#quick-scan-scan) has none of them.

- **It stays inside the scope you declare.** Nothing outside it is contacted.
- **It asks for permission first.** This applies to `audit`: private, cloud, cluster and web-scan runs need a time-limited approval with its document.
- **You can read what collects your data.** Cloud, cluster and host data comes from short read-only scripts; the program checks the saved file offline. `infraguard scan --show-script k8s` (or `aws`, `host`) prints the one `scan` runs.
- **A gap is not a pass.** Data that could not be read is reported as `UNKNOWN`.
- **It leaves a record.** Each run keeps its reports and a log of what was authorized and done, and you can compare it with the last one. To [show a run was not altered](docs/guide/results.md#show-a-run-was-not-altered), keep an `anchor` receipt somewhere else.

The local record alone cannot detect a full rewrite. Sign and independently store an anchor to verify it against an enrolled key. InfraGuard is also not a broad cloud posture scanner.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash
```

Linux 5.6+ (`amd64` or `arm64`), with `ext4` for reports. No Go needed. On Windows use WSL2; on macOS use Docker. [Other ways to install, and uninstall](docs/guide/getting-started.md#1-install).

For controlled deployments, set `INFRAGUARD_VERSION` to a release tag and
`INFRAGUARD_SHA256` to the independently verified digest of the binary for your
architecture. The installer rejects a mismatched binary. The default checksum
file is downloaded alongside the binary and does not authenticate the publisher.
Review and pin the installer itself before executing it in production.

## Quick start

For a local assessment without credentials or network access, use the
[offline assessment guide](docs/guide/offline-assessment.md) and [Terraform example](examples/phase7/README.md) and
[synthetic before-and-after demonstration](examples/phase6/README.md).

```bash
infraguard assess --path ./manifests --format sarif
```

Check an explicitly authorized cluster, with no configuration (needs `bash`, `python3` and `kubectl`):

```bash
infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context production
# AWS: infraguard scan aws --allow-live-collection --unsafe-legacy-collection --account 123456789012
# Host: infraguard scan host --allow-live-collection --unsafe-legacy-collection --host "$(hostname)"
```

It prints findings, most severe first, then what was not checked. It runs the built-in collector with your `kubectl` credentials, records no approval and keeps no file unless you give `--out DIR` (it works in a temporary directory that it removes). Legacy live scans require explicit targets and an unsafe compatibility acknowledgement. For recorded native Kubernetes collection, see [pinned collection](docs/guide/pinned-kubernetes.md). `diff`, `report` and `correlate` refuse saved files in a directory other users can write to (`chmod go-w` fixes it). `INFRAGUARD_AWS_REGIONS` narrows an AWS scan.

For an audit with an approval and a record, create a workspace. This one checks the machine you are on:

```bash
mkdir -p ~/ig-first && cd ~/ig-first
infraguard init                  # creates ./infraguard-workspace/, offline
./infraguard-workspace/run.sh    # collects, audits, prints the report path
```

`infraguard help` lists the commands by task.

## What you can check

| Target | What is checked | Needs an approval | Guide |
|---|---|---|---|
| Domains | DNS, email (SPF, DKIM, DMARC), TLS, HTTP headers | Private ones only | [Domains](docs/guide/domains.md) |
| AWS account | IAM, S3, security groups, IMDSv1, CloudTrail | Yes | [AWS](docs/guide/aws.md) |
| Kubernetes cluster | Workloads, RBAC and escalation paths, network policies, exposure | Yes | [Kubernetes](docs/guide/kubernetes.md) |
| Linux and Docker host | Docker daemon, sysctl, SSH | No | [Hosts](docs/guide/hosts.md) |
| Web server (experimental, amd64) | Exposed `.git`, `.env`, debug pages and similar | Yes | [Web scan](docs/guide/web-scan.md) |

You also get an HTML, JSON or SARIF report with a fix for each finding, a comparison between runs, and a log that shows what was authorized and done. See [Results](docs/guide/results.md).

Passive discovery with Shodan or Censys is available through a hand-written [configuration](docs/reference/CONFIG-SPECIFICATION.md). Port scanning and repository secret scanning are **not yet usable**.

## How it works

```mermaid
flowchart TD
    A[CLI & Strict YAML Config<br/>validate / plan] --> B[Authorization & Grant Policy]
    B --> C[Immutable Authorization Snapshot<br/>domains, CIDRs, accounts, clusters, hosts, ports, expiry]
    B -->|missing or invalid| R[Refuse Execution]
    C --> D[Execution Supervisor]
    D --> E[Guarded Native Checks<br/>netguard: DNS / Email / TLS / HTTP]
    D --> F[Provider APIs and Sandboxed Adapters<br/>Passive / Active / Repo<br/>only Nuclei is enabled]
    D --> G[Offline Infra & Least-Privilege Evaluators<br/>AWS / Kubernetes / Host Snapshots]
    E --> H[(Hardened Run Store<br/>audit.jsonl + report.json + report.html)]
    F --> H
    G --> H
    H --> I[Correlation, Diff, History & External Anchor<br/>report / correlate / diff / history / anchor]

    classDef core fill:#1b5e20,color:#fff,stroke:#0d3b10
    classDef refuse fill:#7f1d1d,color:#fff,stroke:#450a0a
    class A,B,C,D,E,F,G,H,I core
    class R refuse
```

## Limitations

InfraGuard is an early pre-release. It has had **no independent security review** and has far fewer checks than large cloud posture tools. The release workflow now requires publisher signing keys. Older releases may be unsigned. A clean report covers only what was checked. It is not a WAF, SIEM, EDR, exploit tool or auto-remediation engine. Full list: [docs/reference/LIMITATIONS.md](docs/reference/LIMITATIONS.md).

## Contributing and security

See the [production readiness gates](docs/project/PRODUCTION-READINESS.md) for
qualification, deployment and rollback guidance.

Build and test: [docs/project/DEVELOPING.md](docs/project/DEVELOPING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

[Apache-2.0](LICENSE).

## Release preparation

See the [final implementation review](docs/project/FINAL-IMPLEMENTATION-REVIEW.md),
[release scope](docs/project/PRODUCT-CAPABILITY-MATRIX.md) and
[Phase 18 plan](docs/project/PHASE-18-VERIFICATION-PLAN.md). New functionality
remains unverified. The [vault guide](docs/guide/unified-live-and-vault.md)
describes confidential storage and authorized assessment boundaries.

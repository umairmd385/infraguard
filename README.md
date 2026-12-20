# InfraGuard

**A security-first infrastructure assessment framework for DevOps, Cloud, SRE, and Security Engineers.**

Discover. Assess. Remediate. Verify.

<details>
<summary>Table of contents</summary>

- [Overview](#overview)
- [Capabilities](#capabilities)
- [Architecture and security model](#architecture-and-security-model)
- [Installation and requirements](#installation-and-requirements)
- [Quick start](#quick-start)
- [CLI commands](#cli-commands)
- [Supply chain and external anchoring](#supply-chain-and-external-anchoring)
- [Limitations](#limitations)
- [Security vulnerability reporting](#security-vulnerability-reporting)
- [License](#license)

</details>

## Overview

InfraGuard is an Apache-2.0-licensed modular infrastructure security assessment framework written in Go. Instead of wrapping separate scanners with inconsistent scopes, raw outputs, and best-effort logs, InfraGuard puts explicit authorization, scope enforcement, tamper-evident storage, and normalized evidence ahead of execution.

Core guarantees:

- **Authorization precedes execution:** every run builds an immutable authorization snapshot before any probe or adapter runs; private, active, cloud, and Kubernetes assessments require an explicit grant validated against target scope and approval digests.
- **Hardened execution boundaries:** native baseline checks (`netguard`) enforce DNS pinning, destination IP policies, TLS verification, and strict rate budgets; external tools (`subfinder`, `amass`, `shodan`, `censys`, `nmap`, `httpx`, `nuclei`, `gitleaks`, etc.) run in isolated Linux namespaces, capability-dropped sandboxes, or explicit offline adapters; secret redaction and indirect prompt-injection sanitization protect report consumers (`internal/output`).
- **Tamper-evident storage and external anchoring:** run directories use descriptor-relative kernel-protected I/O (`openat2`, `renameat2`, `ext4`), narrow field-level redacted evidence, a hash-chained `audit.jsonl` ledger, schema-validated `report.json` output, and external cryptographic anchor receipts (`ig-anchor-1`).
- **Actionable reporting and posture history:** correlated per-asset remediation playbooks (`report --format html`), conservative historical diffs (`diff` never marks findings fixed when a current run is incomplete), and chronological run inspection (`history`).

## Capabilities

| Domain | Activity / Network | Modules / Checks | Execution Model |
|---|---|---|---|
| **Baseline external & private posture** | `baseline` (`public`, `private`) | `dns` (`resolution`, `zone`, `caa`, `dnssec`), `email` (`mx`, `spf`, `dmarc`, `dkim`), `tls` (`certificate`, `protocols`), `http` (`response`) | Native Go via `netguard` |
| **Passive asset discovery** | `passive` (`provider`) | `discovery` (`shodan`, `censys`, `subfinder`, `amass`), persistent `inventory` | `netguard.ProviderGet` + sandbox; special-use suffixes blocked |
| **Active network & web exposure** | `active` (`public`, `private`) | `port-scan`, `service-detection`, `vuln-check`, `web-passive` | Constrained active egress proxy, grant port list, DNS TXT control proof on public scopes |
| **Repository secrets** | `repository` (`offline`) | `repo-secrets` | Read-only bind-mounted offline sandbox; no network |
| **AWS posture** | `cloud` (`provider`) | `aws-iam`, `aws-s3`, `aws-vpc`, `aws-cloudtrail` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published least-privilege IAM policy; detects root/wildcard/PassRole escalation, IMDSv1, open admin & AI/vector ports (`11434`, `8000`, `6333`, `8888`, etc.) |
| **Kubernetes posture** | `kubernetes` (`cluster`) | `k8s-workloads`, `k8s-rbac`, `k8s-network` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published `get`/`list` ClusterRole; checks privileged pods, `hostPath`, SA tokens, writable rootfs, RBAC, NetworkPolicies, and exposed AI ports |
| **Docker & host posture** | `host` (`local`) | `docker-daemon`, `host-sysctl`, `host-ssh` | Offline verified snapshot ([collect-snapshots.sh](scripts/infra/collect-snapshots.sh)) + read-only host path allowlist & freshness enforcement |
| **Correlation, reporting & history** | Offline | `report` (HTML playbooks), `correlate` (cross-layer attack chains & chokepoints), `diff`, `history` | Reads verified reports and immutable ledgers only; flags indirect prompt-injection strings |
| **Supply chain & release** | Offline | `sbom` (CycloneDX 1.5 + OSI license policy), `anchor` (`ig-anchor-1`), Ed25519 detached signatures | Go stdlib cryptography only; zero bundled cloud SDKs |

## Architecture and security model

```mermaid
flowchart TD
    A[CLI & Strict YAML Config<br/>validate / plan] --> B[Authorization & Grant Policy]
    B --> C[Immutable Authorization Snapshot<br/>domains, CIDRs, accounts, clusters, hosts, ports, expiry]
    B -->|missing or invalid| R[Refuse Execution]
    C --> D[Execution Supervisor]
    D --> E[Guarded Native Checks<br/>netguard: DNS / Email / TLS / HTTP]
    D --> F[Isolated Sandbox & Active Egress<br/>Passive / Active / Repo Adapters]
    D --> G[Offline Infra & Least-Privilege Evaluators<br/>AWS / Kubernetes / Host Snapshots]
    E --> H[(Hardened Run Store<br/>audit.jsonl + report.json + report.html)]
    F --> H
    G --> H
    H --> I[Correlation, Diff, History & External Anchor<br/>report / diff / history / anchor]

    classDef core fill:#1b5e20,color:#fff,stroke:#0d3b10
    classDef refuse fill:#7f1d1d,color:#fff,stroke:#450a0a
    class A,B,C,D,E,F,G,H,I core
    class R refuse
```

### Authorization rules

- **Declared scope only:** public `baseline` and local `host` runs require explicit scope without a grant.
- **Explicit provider consent:** `passive` runs require explicit `passive.providers` and reject `.local`, `.internal`, and `.home.arpa` domains.
- **Signed time-bounded grants:** private `baseline`, `active` (plus grant-scoped ports and DNS TXT `_infraguard.<domain>` control proof for public ranges), `cloud` (`aws-readonly-audit` over 12-digit AWS account IDs), and `kubernetes` (`k8s-readonly-audit` over declared clusters) require a valid, non-revoked grant matching the SHA-256 of its approval document.
- Full schema and policy specifications live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/AUTHORIZATION-MODEL.md](docs/AUTHORIZATION-MODEL.md), [docs/CONFIG-SPECIFICATION.md](docs/CONFIG-SPECIFICATION.md), and [docs/FINDINGS-SCHEMA.md](docs/FINDINGS-SCHEMA.md).

## Installation and requirements

InfraGuard enforces kernel-level filesystem safeguards (`openat2` and `renameat2`, Linux kernel 5.6+) and requires `ext2`, `ext3`, or `ext4` for `audit` storage (see [docs/PLATFORM-SUPPORT.md](docs/PLATFORM-SUPPORT.md) and [docs/DEVELOPING.md](docs/DEVELOPING.md)).

### Linux (`amd64` / `arm64`, Go 1.27.5)

```bash
go install github.com/umairmd385/infraguard/cmd/infraguard@latest
infraguard doctor
```

Or install from a local clone (`scripts/install.sh` installs into `~/.local/bin` and initializes `~/.config/infraguard/example.yaml` with `0700`/`0600` permissions; `make install` installs into `$(go env GOPATH)/bin`):

```bash
git clone https://github.com/umairmd385/infraguard.git
cd infraguard
bash scripts/install.sh
```

### Docker / WSL2 (macOS & Windows)

- **Windows:** run the Linux installation inside **WSL2** on an `ext4` directory.
- **Containers:** build and run using the repository [Dockerfile](Dockerfile):

  ```bash
  docker build -t infraguard .
  docker run --rm infraguard doctor
  docker run --rm infraguard validate --config /home/infraguard/.config/infraguard/example.yaml
  ```

  Note: `audit` requires a host-verified `ext4` mount (`-v /path/on/ext4:/reports`) and refuses unverified overlay/tmpfs storage.

## Quick start

1. Create a private `0700` configuration directory and copy a starter configuration (`0600`, no symlinks or group/world write bits):

   ```bash
   mkdir -p -m 0700 "$HOME/.config/infraguard"
   install -m 0600 configs/example.yaml "$HOME/.config/infraguard/example.yaml"
   ```

2. Verify host compatibility, configuration, and execution plan:

   ```bash
   infraguard doctor
   infraguard validate --config "$HOME/.config/infraguard/example.yaml"
   infraguard plan --config "$HOME/.config/infraguard/example.yaml"
   ```

3. Run an assessment, render HTML, and inspect posture changes over time:

   ```bash
   infraguard audit --config "$HOME/.config/infraguard/example.yaml"
   infraguard report --input ./reports/<run_id>/report.json --format html > report.html
   infraguard correlate --reports ./reports/<edge_id>/report.json,./reports/<aws_id>/report.json
   infraguard diff --previous ./reports/<old_id>/report.json --current ./reports/<new_id>/report.json --format html > diff.html
   infraguard history --dir ./reports
   ```

## CLI commands

See [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) for the complete generated flag reference.

| Command | Purpose |
|---|---|
| `validate --config FILE` | Validate YAML schema, scope, grants, and approval SHA-256 offline |
| `plan --config FILE` | Print effective settings, target scope, checks, coverage set, and blockers |
| `audit --config FILE` | Execute authorized checks under guardrails and write tamper-evident JSON/HTML reports |
| `report --input FILE --format html` | Render correlated findings and dependency-ordered remediation playbooks offline |
| `correlate --reports FILE[,FILE...]` | Synthesize cross-layer attack chains, remediation chokepoints, and prompt-injection warnings across reports |
| `diff --previous FILE --current FILE` | Compare two verified runs conservatively (`text`, `json`, or `html`) |
| `history --dir DIR` | Inspect and list verified run directories chronologically |
| `sbom` | Emit a verified CycloneDX 1.5 JSON SBOM and enforce the OSI license allowlist |
| `anchor --dir DIR --run ID` | Export or `--verify` an external `ig-anchor-1` audit-ledger/report anchor receipt |
| `doctor` | Check Linux kernel/filesystem readiness and declared binary digests |
| `version` / `help` | Print build/schema metadata or command help |

### Exit codes

- `0`: Complete, sufficient coverage, no finding meeting `policy.fail_on`.
- `1`: Internal error or required output failure.
- `2`: Invalid CLI arguments, configuration, or report file.
- `3`: Authorization or scope refusal before execution.
- `4`: Incomplete or aborted assessment (cancellation, expiry, timeout, or runtime block).
- `5`: Finding(s) met `policy.fail_on` at or above `fail_on_min_confidence`.
- `6`: Unmet Linux kernel, environment, or `ext4` storage prerequisite.
- `7`: Complete execution, but coverage fell below `policy.min_conclusive_ratio`.

## Supply chain and external anchoring

- **Reproducible release artifacts & boundary checks:**
  - `make test` runs race-enabled unit/integration tests plus the isolated `netguard` no-egress harness.
  - [verify-boundary.sh](scripts/release/verify-boundary.sh) verifies package capability boundaries (`tools/boundarycheck`) and zero test-package leakage into production binaries.
  - [package-release.sh](scripts/release/package-release.sh) builds `-trimpath` `CGO_ENABLED=0` `linux/amd64` and `linux/arm64` binaries, runs binary inspection, emits `infraguard.cdx.json`, and writes `SHA256SUMS`.
- **External audit anchoring:** exporting `infraguard anchor --dir ./reports --run <run_id> > run-anchor.json` and storing that receipt outside the target host allows `--verify run-anchor.json` to detect full-directory ledger rewrites, not only partial record edits.

## Limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full technical list:

- **Offline cloud/Kubernetes snapshots:** InfraGuard evaluates exported JSON posture snapshots without bundling live cloud/Kubernetes client SDKs (`connector_unavailable` is reported when no snapshot file is supplied).
- **Host & sandbox requirements:** Durable `audit` storage requires Linux 5.6+ on `ext2`/`ext3`/`ext4`; external scanner adapters require the declared external tools to be installed and digest-verified in `doctor`.
- **Independent review:** Full external security review and signed tag publication remain pending before a formal `v1.0` production release; assessment output reflects configured scope and coverage rather than certifying security.

## Security vulnerability reporting

See [SECURITY.md](SECURITY.md). Do not open public issues for suspected vulnerabilities or include live secrets or third-party data.

## License

[Apache-2.0](LICENSE).

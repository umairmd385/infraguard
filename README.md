# InfraGuard

**A security-first infrastructure assessment framework for DevOps, Cloud, SRE, and Security Engineers.**

Discover. Assess. Remediate. Verify.

<details>
<summary>Table of contents</summary>

- [Why InfraGuard exists](#why-infraguard-exists)
- [Who should use it and when](#who-should-use-it-and-when)
- [How InfraGuard works](#how-infraguard-works)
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

## Why InfraGuard exists

Modern infrastructure spans public domains, TLS/HTTP endpoints, source repositories, cloud IAM accounts, Kubernetes clusters, containers, and Linux hosts. Answering practical questions—*what is exposed publicly, where could credentials leak, which cloud or cluster roles allow privilege escalation, and did last week's fix actually work?*—usually means stitching together half a dozen tools with incompatible scopes, raw output dumps, noisy flat finding lists, and best-effort logs.

Attackers (increasingly assisted by automation and AI) chain minor misconfigurations across those layers in minutes. **InfraGuard fixes the assessment pipeline itself** by putting explicit authorization, scope boundaries, containment, redacted evidence, cross-layer correlation, and tamper-evident audit storage into one framework written in Go:

| Challenge with standalone tools | How InfraGuard handles it |
|---|---|
| Scope enforcement differs per scanner | Centralized scope canonicalisation and immutable per-run authorization snapshot |
| External tools share host network & filesystem | Guarded native `netguard` layer; Linux namespace sandbox and egress proxies for external scanners (none enabled in this build) |
| Silent partial failures look like "0 findings" | Explicit execution & coverage states (`complete`/`incomplete`, exit codes `4` and `7`) |
| Flat lists hide multi-hop escalation risk | Per-asset playbooks (`report`) and cross-layer attack-path chokepoints (`correlate`) |
| Plain log files can be altered after a run | Hash-chained `audit.jsonl` verified with external `ig-anchor-1` receipts (`anchor`) |
| Hard to prove remediation over time | Conservative posture diffing (`diff`) that never marks findings fixed after incomplete runs |

## Who should use it and when

### Target roles

| Role | How InfraGuard helps |
|---|---|
| **DevOps / Platform Engineers** | Validate public edge posture, repo secrets, and host settings before and after deployments |
| **Site Reliability Engineers (SRE)** | Catch unintended port/service exposure, certificate drift, and reliability-impacting misconfigurations |
| **Cloud Engineers** | Audit AWS IAM escalation edges (`PassRole`, wildcards), EC2 IMDSv1, public S3 policies, open AI/admin ports, and CloudTrail gaps offline |
| **Kubernetes Administrators** | Spot privileged pods, `hostPath` mounts, auto-mounted ServiceAccount tokens, writable root filesystems, RBAC `cluster-admin`/`Secrets` exposure, and missing `NetworkPolicy` isolation |
| **DevSecOps & CI/CD Pipelines** | Gate merges and releases on policy thresholds (`fail_on`, `min_conclusive_ratio`) and detect newly introduced exposures via `diff` |
| **Security & Compliance Teams** | Collect redacted, structured evidence, verifiable audit ledgers, off-host anchors, and CycloneDX 1.5 SBOMs |

### When to use it

- **Pre-release & CI/CD checks:** scan edge exposure, repositories, or fresh cloud/K8s/host posture snapshots and fail fast on regressions.
- **After infrastructure or Terraform/kubectl changes:** compare `previous` vs `current` reports with `diff` to verify new exposures were not introduced.
- **Post-remediation verification:** re-run `audit` and use `diff` / `history` to confirm critical issues actually closed.
- **Cross-layer security reviews:** combine edge, repo, AWS, Kubernetes, and host reports with `correlate` to find single **chokepoint** fixes that break entire multi-hop attack chains.
- **Note on boundaries:** InfraGuard complements runtime defenses—**it is not** a WAF, SIEM, EDR, intrusion-prevention system, automatic exploit tool, or auto-remediation engine.

## How InfraGuard works

Every assessment follows a controlled, verifiable workflow from declaration to off-host proof:

1. **Declare scope & policy:** Define target domains, CIDRs, repositories, AWS accounts, Kubernetes clusters, or hosts—plus strict fail-on thresholds—in one YAML file (`infraguard validate`).
2. **Verify authorization before touching anything:** Build an immutable authorization snapshot (`infraguard plan`). Private, active, cloud, and Kubernetes assessments require time-bounded grants matching approval document SHA-256 digests (`active` public scopes also require live DNS TXT control proof).
3. **Run within enforced boundaries (`infraguard audit`):**
   - Native edge checks (`dns`, `email`, `tls`, `http`) pass through `netguard` (pinned DNS, destination IP policy, rate budgets).
   - External tools (`subfinder`, `amass`, `nmap`, `httpx`, `nuclei`, `zap`, `gitleaks`) are designed to run inside digest-verified Linux namespace sandboxes. **None runs in this build:** the scanner manifest is empty, so their checks are not run. `shodan` and `censys` are API calls through `netguard`, not external tools.
   - Cloud, Kubernetes, and host modules evaluate read-only JSON snapshots under published least-privilege IAM/RBAC/host profiles and optional `max_snapshot_age` freshness limits (`SKIPPED snapshot_stale` or `connector_unavailable` when there is no snapshot file). A snapshot that is incomplete or names another target does not pass.
4. **Capture narrow, tamper-evident records:** Persist only allowlisted, secret-redacted evidence fields into `0700` `ext4` storage alongside `audit.jsonl`, schema-verified (schema 1.4) `report.json`, and optional `report.html`.
5. **Triage & prioritize fixes (`report` & `correlate`):**
   - `infraguard report` sequences per-asset remediation steps by dependency order (e.g. TLS before strict HSTS; SPF/DKIM before DMARC `reject`).
   - `infraguard correlate` links multiple reports across external, secrets, cloud, cluster, and host layers to rank multi-hop attack chains and chokepoint fixes while flagging indirect prompt-injection text.
6. **Verify progress & anchor integrity (`diff`, `history`, `anchor`, `sbom`):** Track posture deltas conservatively across runs, export tamper-evident `ig-anchor-1` receipts off-host, and generate CycloneDX 1.5 SBOMs verified against the OSI license policy.

## Capabilities

| Domain | Activity / Network | Modules / Checks | Execution Model |
|---|---|---|---|
| **Baseline external & private posture** | `baseline` (`public`, `private`) | `dns` (`resolution`, `zone`, `caa`, `dnssec`), `email` (`mx`, `spf`, `dmarc`, `dkim`), `tls` (`certificate`, `protocols`), `http` (`response`) | Native Go via `netguard` |
| **Passive asset discovery** | `passive` (`provider`) | `discovery` (`shodan`, `censys`; `subfinder` and `amass` **not yet usable**), persistent `inventory` | `netguard.ProviderGet` with an API key; special-use suffixes blocked |
| **Active network & web exposure** (**not yet usable**) | `active` (`public`, `private`) | `port-scan`, `service-detection`, `vuln-check`, `web-passive` | Designed for a sandbox behind a constrained egress proxy with grant port list and DNS TXT control proof; no scanner is enabled |
| **Repository secrets** (**not yet usable**) | `repository` (`offline`) | `repo-secrets` | Designed for a read-only offline sandbox; no scanner is enabled |
| **AWS posture** | `cloud` (`provider`) | `aws-iam`, `aws-s3`, `aws-vpc`, `aws-cloudtrail` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published least-privilege IAM policy; detects root/wildcard/PassRole escalation, IMDSv1, open admin & AI/vector ports (`11434`, `8000`, `6333`, `8888`, etc.) |
| **Kubernetes posture** | `kubernetes` (`cluster`) | `k8s-workloads`, `k8s-rbac`, `k8s-network` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published `get`/`list` ClusterRole; checks privileged pods, `hostPath`, SA tokens, writable rootfs, RBAC, NetworkPolicies, exposed AI ports, Pod Security Admission labels, IRSA roles, and external exposure (admin UIs, plain HTTP, open LoadBalancers) |
| **Docker & host posture** | `host` (`local`) | `docker-daemon`, `host-sysctl`, `host-ssh` | Offline verified snapshot ([collectors](#snapshot-collectors)) + read-only host path allowlist & freshness enforcement |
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
    D --> F[Provider APIs and Sandboxed Adapters<br/>Passive / Active / Repo; no scanner enabled yet]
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
export PATH="$(go env GOBIN):$(go env GOPATH)/bin:$PATH"   # ensure Go's bin dir is on PATH
infraguard doctor
```

Or install into `~/.local/bin` directly without modifying `GOPATH` (`GOBIN="$HOME/.local/bin" go install github.com/umairmd385/infraguard/cmd/infraguard@latest`).

From a local clone (`scripts/install.sh` installs into `~/.local/bin` and initializes a trusted `0700`/`0600` config; `make install` installs into `$(go env GOPATH)/bin` and links `~/.local/bin/infraguard` if `GOPATH/bin` is not in `PATH`):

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

Check the machine you are on, with no configuration to write:

```bash
infraguard init
~/infraguard-workspace/run.sh
```

To have the other targets suggested, run the read-only discovery script, review the `init` command it prints, and run that yourself:

```bash
infraguard discover-script | bash
```

It reads your current kubectl context, AWS caller identity and host names, and resolves names with your system resolver (`| bash -s -- --no-resolve` skips that).

`init` works offline. It creates a private workspace (default `~/infraguard-workspace`), writes the configuration, copies in the read-only collectors and writes `run.sh`, which collects fresh snapshots and audits them. It never overwrites a file. The report paths are printed at the end of the run.

Add other targets in the same command, using an empty `--dir`. Use `--web-domain` for API and web hosts that send no mail, and `--private-domain` with `--cidr` for internal hosts. Each workspace also gets an empty `exceptions.yaml` for findings you later decide to accept.

```bash
infraguard init --dir ~/ig-web --domain example.com,api.example.com
```

```bash
infraguard init --dir ~/ig-prod --cluster my-cluster --account 123456789012 \
  --approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
```

Cluster and account checks need an approval you already have. InfraGuard records it in `grants.yaml` and does not write one for you. `run.sh` needs `python3`, plus `kubectl` or `aws` for those targets. Put only host names you own or are authorized to assess in `--domain`.

To look at the results:

```bash
infraguard report --input ./reports/<profile>/<run_id>/report.json --format html > report.html
infraguard report --input ./reports/<profile>/<run_id>/report.json --format sarif > report.sarif
infraguard diff --previous <old>/report.json --current <new>/report.json
infraguard history --dir ./reports/<profile>
```

SARIF output has not been validated against the schema or uploaded to GitHub code scanning; see [limits](docs/LIMITATIONS.md#assessment--protocol-coverage).

To write configuration by hand instead, start from [configs/example.yaml](configs/example.yaml) and [CONFIG-SPECIFICATION.md](docs/CONFIG-SPECIFICATION.md), then run `infraguard validate` and `infraguard plan`.

## Snapshot collectors

`cloud`, `kubernetes` and `host` runs read a JSON file named by `infra.snapshot_file`. These scripts write it with your own credentials, using read operations only. The argument is the output file.

| Script | Needs | Environment |
|---|---|---|
| [collect-aws.sh](scripts/infra/collect-aws.sh) | `aws`, `python3` | `AWS_REGION` or `AWS_DEFAULT_REGION` (global calls), `INFRAGUARD_AWS_REGIONS` (comma list; narrows the regions read) |
| [collect-k8s.sh](scripts/infra/collect-k8s.sh) | `kubectl`, `python3` | `INFRAGUARD_CLUSTER`: the name in `scope.clusters` |
| [collect-snapshots.sh](scripts/infra/collect-snapshots.sh) (host) | `python3`; `docker`, `sshd` where present | `INFRAGUARD_HOST`: the name in `scope.hosts`; `INFRAGUARD_HOST_ROOT` (path prefix for a mounted host filesystem) |

```bash
INFRAGUARD_CLUSTER=stage-cluster bash scripts/infra/collect-k8s.sh k8s-snapshot.json
```

A section that cannot be read gives `UNKNOWN snapshot_incomplete`, not `PASS` (see [limits](docs/LIMITATIONS.md#assessment--protocol-coverage)).

## CLI commands

See [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) for the complete generated flag reference.

| Command | Purpose |
|---|---|
| `init [--dir DIR] [targets]` | Create a workspace with configuration, grants for your approval, collectors and `run.sh`, offline |
| `validate --config FILE` | Validate YAML schema, scope, grants, and approval SHA-256 offline |
| `plan --config FILE` | Print effective settings, target scope, checks, coverage set, and blockers |
| `audit --config FILE [--no-exceptions]` | Execute authorized checks under guardrails and write tamper-evident JSON/HTML reports |
| `report --input FILE --format html\|sarif` | Render correlated findings and remediation playbooks (HTML), or SARIF 2.1.0, offline |
| `correlate --reports FILE[,FILE...]` | Synthesize cross-layer attack chains, remediation chokepoints, and prompt-injection warnings across reports |
| `diff --previous FILE --current FILE` | Compare two verified runs conservatively (`text`, `json`, or `html`) |
| `history --dir DIR` | Inspect and list verified run directories chronologically |
| `sbom` | Emit a verified CycloneDX 1.5 JSON SBOM and enforce the OSI license allowlist |
| `anchor --dir DIR --run ID` | Export or `--verify` an external `ig-anchor-1` audit-ledger/report anchor receipt |
| `doctor` | Check Linux kernel and platform readiness and the digests of manifest scanner binaries (none in this build) |
| `discover-script` | Print the read-only discovery script that suggests an `init` command |
| `version` / `help` | Print build/schema metadata or command help |

### Exit codes

- `0`: Complete, sufficient coverage, no unaccepted finding meeting `policy.fail_on`.
- `1`: Internal error or required output failure.
- `2`: Invalid CLI arguments, configuration, or report file.
- `3`: Authorization or scope refusal before execution.
- `4`: Incomplete or aborted assessment (cancellation, expiry, timeout, or runtime block).
- `5`: Unaccepted finding(s) met `policy.fail_on` at or above `fail_on_min_confidence`.
- `6`: Unmet Linux kernel, environment, or `ext4` storage prerequisite.
- `7`: Complete execution, but coverage fell below `policy.min_conclusive_ratio`.

### Finding exceptions

A known finding can be accepted for up to 90 days, with a named approval and its document, in the file named by `policy.exceptions_file`. It stays in the report, marked accepted, and does not count toward `fail_on`. `audit --no-exceptions` applies none. See the [format](docs/CONFIG-SPECIFICATION.md#finding-exceptions) and [limits](docs/LIMITATIONS.md#finding-exceptions).

## Supply chain and external anchoring

- **Reproducible release artifacts & boundary checks:**
  - `make test` runs race-enabled unit/integration tests plus the isolated `netguard` no-egress harness.
  - [verify-boundary.sh](scripts/release/verify-boundary.sh) verifies package capability boundaries (`tools/boundarycheck`) and zero test-package leakage into production binaries.
  - [package-release.sh](scripts/release/package-release.sh) builds `-trimpath` `CGO_ENABLED=0` `linux/amd64` and `linux/arm64` binaries, runs binary inspection, emits `infraguard.cdx.json`, and writes `SHA256SUMS`.
- **External audit anchoring:** exporting `infraguard anchor --dir ./reports --run <run_id> > run-anchor.json` and storing that receipt outside the target host allows `--verify run-anchor.json` to detect full-directory ledger rewrites, not only partial record edits.

## Limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full technical list:

- **Offline cloud/Kubernetes snapshots:** InfraGuard evaluates exported JSON posture snapshots without bundling live cloud/Kubernetes client SDKs (`connector_unavailable` is reported when no snapshot file is supplied).
- **External scanners:** `subfinder`, `amass`, the active modules and `repo-secrets` are not yet usable; no scanner binary is enabled in this build.
- **Host requirements:** Durable `audit` storage requires Linux 5.6+ on `ext2`/`ext3`/`ext4`.
- **Independent review:** Full external security review and signed tag publication remain pending before a formal `v1.0` production release; assessment output reflects configured scope and coverage rather than certifying security.

## Security vulnerability reporting

See [SECURITY.md](SECURITY.md). Do not open public issues for suspected vulnerabilities or include live secrets or third-party data.

## License

[Apache-2.0](LICENSE).

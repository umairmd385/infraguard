# InfraGuard

**A security-first infrastructure assessment tool for DevOps, Cloud, SRE and security engineers.**

InfraGuard checks public and private domains (DNS, email, TLS, HTTP), AWS accounts, Kubernetes clusters and Linux/Docker hosts that you are authorized to assess. It produces redacted evidence, a tamper-evident audit ledger and JSON/HTML reports, then helps you prioritize fixes and compare runs. It is not a WAF, SIEM, EDR, exploit tool or auto-remediation engine.

<p align="center">
  <a href="https://infraguard.corecloudops.com/media/infraguard-demo.mp4"><img src="docs/assets/demo-preview.jpg" alt="Watch the 70-second demo: a scan of a test app is refused without approval, finds two exposed files, and confirms they are fixed" width="720"></a>
</p>

**Contents:** [Install](#install) · [Uninstall](#uninstall) · [Quick start](#quick-start) · [Scan a web app](#scan-a-web-app-for-exposed-files-experimental) · [More targets](#more-targets) · [Results](#results) · [CLI commands](#cli-commands) · [How it works](#how-it-works) · [Capabilities](#capabilities) · [Security model](#architecture-and-security-model) · [Limitations](#limitations)

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash
```

It downloads the newest release, checks it against the release's `SHA256SUMS` and installs `infraguard` into `~/.local/bin`; add that to your `PATH` if it is not there. No Go is needed. You need Linux 5.6+ (`amd64` or `arm64`) and an `ext2`/`ext3`/`ext4` filesystem for reports. `arm64` is not runtime-qualified, and no platform is formally qualified yet ([platform support](docs/PLATFORM-SUPPORT.md)). On Windows, use WSL2 on an `ext4` directory.

- **A specific release:** put `INFRAGUARD_VERSION=v0.1.0` before `bash`. `BINDIR=DIR` changes the install directory.
- **Read it first:** download [the script](scripts/install.sh), or take the binary and `SHA256SUMS` from the [releases page](https://github.com/umairmd385/infraguard/releases). The checksum catches a damaged download, not a compromised release: releases are not signed yet.
- **From source (Go 1.27.5):** `go install github.com/umairmd385/infraguard/cmd/infraguard@latest`, or run `bash scripts/install.sh` in a clone, which builds that clone and writes an example config into `~/.config/infraguard` (or `~/infraguard-config` if `~/.config` is group- or world-writable).

## Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/uninstall.sh | bash
```

This removes the binary and keeps your workspaces and configuration, which hold reports and audit logs. To also delete the workspaces in your home folder and the example config, which cannot be undone:

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/uninstall.sh | bash -s -- --purge
```

Workspaces inside project folders or made with `init --dir` are never deleted; remove them yourself. From v0.1.1, `infraguard uninstall` also removes the binary. If you installed into another directory, put `BINDIR=DIR` before `bash`.

## Quick start

Check the machine you are on. There is no configuration to write, and `python3` is required:

```bash
cd ~/code/my-project
infraguard init                      # creates ./infraguard-workspace/, including run.sh
./infraguard-workspace/run.sh        # runs the script that was just created
```

Each project folder gets its own workspace, with a `.gitignore` so its reports are not committed. A workspace is refused where another user could change it, such as under a world-writable directory; `init` then keeps it in `~/infraguard-workspaces/<folder>-<id>/` instead, says so, and prints the `run.sh` path. From v0.1.1; v0.1.0 always uses `~/infraguard-workspace`.

`init` works offline. It creates a private workspace with `host.yaml`, `exceptions.yaml`, the read-only collector and `run.sh`, and never overwrites a file. `run.sh` collects a fresh snapshot, audits it and prints the report paths. Exit status `5` means findings met the `fail_on` threshold, and `4` means something was not assessed.

## Scan a web app for exposed files (experimental)

Looks for an exposed `.git`, `.env`, `phpinfo`, debug endpoints and the like ([what it checks](#vulnerability-check-experimental)) on a web server. Only scan systems you are authorized to test. It runs on **linux/amd64 only**, speaks **HTTPS only**, has had **no independent security review**, and needs a release **newer than v0.1.0**.

You need the address the name resolves to and your written approval as a file.

```bash
# 1. InfraGuard and the Nuclei it runs (checked against a pinned SHA-256; uses sudo).
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash -s -- --with-nuclei

# 2. A workspace for one host. Offline: nothing is contacted.
infraguard init --scan-domain app.example.com --cidr ADDRESS/32 --provider-terms-acknowledged \
  --approval-document ./approval.pdf --approved-by "Name, role" --reference TICKET --valid-days 7

# 3. Scan.
./infraguard-workspace/run.sh
```

**Before step 3, for a public address:** `init` prints a DNS TXT record to add, `_infraguard.app.example.com` with the value `infraguard-verify=<random token>`. The scan reads it first, as proof that you control the name, and does not run without it.

- `--cidr` must cover every address the name resolves to; repeat it for more.
- `--provider-terms-acknowledged` is your statement that whoever hosts the address (cloud, CDN, hosting provider) allows this testing.
- On a private network, give the private address and leave that flag out; there is no DNS step.
- Port 443 is scanned. `--scan-port` picks others, at most four, never 80 or 8080.
- The approval lasts at most 7 days. After that, run `init` again in a new `--dir`.

## More targets

`init` cannot add a target to an existing workspace. Choose a new `--dir` and list every target you want in it. Only name systems you own or are authorized to assess.

```bash
# Domains. Use --web-domain for web/API hosts that send no mail.
infraguard init --dir ~/ig-web --domain example.com --web-domain api.example.com

# Cluster and AWS account: need an approval you already have.
infraguard init --dir ~/ig-prod --cluster my-cluster --account 123456789012 \
  --approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
```

Then run that workspace's `run.sh`. Private hosts use `--private-domain` with `--cidr` and also need an approval; `--this-host` adds this machine. InfraGuard records your approval in `grants.yaml` but does not create approvals. Cluster and AWS runs also need `kubectl` or `aws`.

For suggestions, run the read-only discovery script, review the `init` command it prints, and run that yourself:

```bash
infraguard discover-script | bash
```

It reads your current kubectl context, AWS caller identity and host names, and resolves names with your system resolver (`| bash -s -- --no-resolve` skips that).

To write configuration by hand, start from [configs/example.yaml](configs/example.yaml) and the [configuration specification](docs/CONFIG-SPECIFICATION.md). Keep the file mode `0600`, and run `infraguard validate --config FILE`, `plan` and then `audit`. A relative `output_directory` (default `./reports`) is resolved against the config file's directory.

## Results

From inside the workspace, where `<name>` is the config name (`host`, `baseline`, `aws`, ...):

```bash
infraguard report --input reports/<name>/<run_id>/report.json --format html > report.html
infraguard report --input reports/<name>/<run_id>/report.json --format sarif > report.sarif
infraguard diff --previous <old>/report.json --current <new>/report.json
infraguard history --dir reports/<name>
```

SARIF output has not been validated against the schema or uploaded to GitHub code scanning; see [limits](docs/LIMITATIONS.md#assessment--protocol-coverage).

### Docker

Not needed on Linux. To try the [Dockerfile](Dockerfile):

```bash
docker build -t infraguard .
docker run --rm infraguard doctor
docker run --rm infraguard validate --config /home/infraguard/.config/infraguard/example.yaml
```

To run `audit` in a container, mount a volume backed by `ext4` and point `reporting.output_directory` at it. Overlay and tmpfs storage are refused.

## CLI commands

Run `infraguard help <command>` for flags, or see [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) for the complete generated flag reference.

| Command | Purpose |
|---|---|
| `init [--dir DIR] [targets]` | Create a workspace with configuration, grants for your approval, collectors and `run.sh`, offline |
| `validate --config FILE` | Validate YAML schema, scope, grants, and approval SHA-256 offline |
| `plan --config FILE` | Print effective settings, target scope, checks, coverage set, and blockers |
| `audit --config FILE [--no-exceptions]` | Execute authorized checks under guardrails and write tamper-evident JSON/HTML reports |
| `report --input FILE --format html\|sarif` | Render correlated findings and remediation playbooks (HTML), or SARIF 2.1.0, offline |
| `correlate --reports FILE[,FILE...]` | Synthesize cross-layer attack chains, remediation chokepoints, and prompt-injection warnings across reports |
| `diff --previous FILE --current FILE` | Compare two verified runs conservatively (`--format text\|json\|html`) |
| `history --dir DIR [--format text\|json]` | Inspect and list verified run directories chronologically |
| `sbom` | Emit a verified CycloneDX 1.5 JSON SBOM and enforce the OSI license allowlist |
| `anchor --dir DIR --run ID` | Export or `--verify` an external `ig-anchor-1` audit-ledger/report anchor receipt |
| `doctor` | Check Linux kernel and platform readiness and the digests of manifest scanner binaries (Nuclei, optional, amd64) |
| `discover-script` | Print the read-only discovery script that suggests an `init` command |
| `uninstall` | Remove the binary; workspaces and configuration are kept |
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

## How it works

Every assessment follows a controlled, verifiable workflow from declaration to off-host proof:

1. **Declare scope & policy:** Define target domains, CIDRs, repositories, AWS accounts, Kubernetes clusters, or hosts—plus strict fail-on thresholds—in one YAML file (`infraguard validate`).
2. **Verify authorization before touching anything:** Build an immutable authorization snapshot (`infraguard plan`). Private, active, cloud, and Kubernetes assessments require time-bounded grants matching approval document SHA-256 digests (`active` public scopes also require live DNS TXT control proof at audit time).
3. **Run within enforced boundaries (`infraguard audit`):**
   - Native edge checks (`dns`, `email`, `tls`, `http`) pass through `netguard` (pinned DNS, destination IP policy, rate budgets).
   - External tools (`subfinder`, `amass`, `nmap`, `httpx`, `nuclei`, `zap`, `gitleaks`) are designed to run inside digest-verified Linux namespace sandboxes. Only `nuclei` can run in this build, as the [experimental vulnerability check](#vulnerability-check-experimental); the manifest holds no other scanner, so their checks are not run. `shodan` and `censys` are API calls through `netguard`, not external tools.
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
| **Known web exposures** (**experimental**, amd64) | `active` (`public`, `private`) | `vuln-check` | 13 reviewed Nuclei templates in a sandbox behind the egress proxy; HTTPS ports only ([setup](#vulnerability-check-experimental)) |
| **Active network & web scanning** (**not yet usable**) | `active` | `port-scan`, `service-detection`, `web-passive` | No scanner is enabled |
| **Repository secrets** (**not yet usable**) | `repository` (`offline`) | `repo-secrets` | Designed for a read-only offline sandbox; no scanner is enabled |
| **AWS posture** | `cloud` (`provider`) | `aws-iam`, `aws-s3`, `aws-vpc`, `aws-cloudtrail` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published least-privilege IAM policy; detects root/wildcard/PassRole escalation, IMDSv1, open admin & AI/vector ports (`11434`, `8000`, `6333`, `8888`, etc.) |
| **Kubernetes posture** | `kubernetes` (`cluster`) | `k8s-workloads`, `k8s-rbac`, `k8s-network` | Offline verified snapshot (`infra.snapshot_file` + `max_snapshot_age`) & published `get`/`list` ClusterRole; checks privileged pods, `hostPath`, SA tokens, writable rootfs, RBAC, NetworkPolicies, exposed AI ports, Pod Security Admission labels, IRSA roles, and external exposure (admin UIs, plain HTTP, open LoadBalancers) |
| **Docker & host posture** | `host` (`local`) | `docker-daemon`, `host-sysctl`, `host-ssh` | Offline verified snapshot ([collectors](#snapshot-collectors)) + read-only host path allowlist & freshness enforcement |
| **Correlation, reporting & history** | Offline | `report` (HTML playbooks), `correlate` (cross-layer attack chains & chokepoints), `diff`, `history` | Reads verified reports and immutable ledgers only; flags indirect prompt-injection strings |
| **Supply chain & release** | Offline | `sbom` (CycloneDX 1.5 + OSI license policy), `anchor` (`ig-anchor-1`), Ed25519 detached signatures | Go stdlib cryptography only; zero bundled cloud SDKs |

## Vulnerability check (experimental)

For what each external scanner is, why it is here and whether it runs, see the [scanner guide](docs/SCANNERS.md).

`active.vuln-check` looks for known exposures on a web server you are authorized to test: an exposed `.git`, `.svn`, `.env`, `.DS_Store` or `.htpasswd`, `phpinfo`, debug and metrics endpoints, server status pages and published Swagger or OpenAPI files. It runs 13 templates from [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) v10.5.4 (MIT), all `GET`, about 127 requests per port. No fuzzing, login attempts or out-of-band tests.

It is **experimental**: it has had no independent security review, and it runs on **linux/amd64 only**. Read [its limits](docs/LIMITATIONS.md#vulnerability-check-experimental) before relying on a result.

The `infraguard` binary downloads nothing. `install.sh --with-nuclei` ([above](#scan-a-web-app-for-exposed-files-experimental)) installs the official v3.11.1 release; it never replaces a different `/usr/local/bin/nuclei`, and uninstalling leaves it in place. By hand, owned by root:

```bash
curl -fsSLO https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip
echo "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6  nuclei_3.11.1_linux_amd64.zip" | sha256sum -c
unzip nuclei_3.11.1_linux_amd64.zip nuclei
sudo install -o root -g root -m 0755 nuclei /usr/local/bin/nuclei
infraguard doctor   # "ok   scanner nuclei 3.11.1: ok"
```

It also needs unprivileged user namespaces and Linux 5.12+, and InfraGuard must not run as root. Any other Nuclei version or a modified file gives `SKIPPED binary_unavailable`.

`init --scan-domain` writes the two files below for one host. To change them, or to write your own (and keep them `chmod go-w`):

```yaml
# active.yaml
version: 1
project: {name: web, environment: production}
scope: {domains: [app.example.com]}
assessment:
  activity: active
  network: public
  modules: [vuln-check]
  http_per_second: 5            # the scan's request rate is the lower of these two
  per_target_http_per_second: 5
  check_timeout: 2m             # all of a target's ports must fit in it
authorization: {grants_file: grants.yaml, grant_id: GR-WEB-1}
```

```yaml
# grants.yaml
version: 1
grants:
  - id: GR-WEB-1
    activity: active
    network: public
    assets: [app.example.com]
    cidrs: [93.184.216.34/32]   # every address the name resolves to must be inside
    ports: [443]
    activities: [vuln-check-reviewed]
    verification_token: replace-with-a-long-random-token
    not_before: 2026-12-23T00:00:00Z
    not_after: 2026-12-29T00:00:00Z   # at most 7 days
    approved_by: "security lead"
    reference: "TICKET-1"
    document: approval.pdf
    document_sha256: <sha256sum of approval.pdf>
    provider_terms_acknowledged: true
```

For a public name, publish the DNS TXT record `_infraguard.app.example.com` with the value `infraguard-verify=<verification_token>`, then run `infraguard validate --config active.yaml` and `infraguard audit --config active.yaml`.

## Snapshot collectors

`cloud`, `kubernetes` and `host` runs read a JSON file named by `infra.snapshot_file`. `run.sh` runs these scripts for you. To run one by hand, pass the output file; they use your own credentials and read operations only.

| Script | Needs | Environment |
|---|---|---|
| [collect-aws.sh](scripts/infra/collect-aws.sh) | `aws`, `python3` | `AWS_REGION` or `AWS_DEFAULT_REGION` (global calls), `INFRAGUARD_AWS_REGIONS` (comma list; narrows the regions read) |
| [collect-k8s.sh](scripts/infra/collect-k8s.sh) | `kubectl`, `python3` | `INFRAGUARD_CLUSTER`: the name in `scope.clusters` |
| [collect-snapshots.sh](scripts/infra/collect-snapshots.sh) (host) | `python3`; `docker`, `sshd` where present | `INFRAGUARD_HOST`: the name in `scope.hosts`; `INFRAGUARD_HOST_ROOT` (path prefix for a mounted host filesystem) |

```bash
INFRAGUARD_CLUSTER=stage-cluster bash scripts/infra/collect-k8s.sh k8s-snapshot.json
```

A section that cannot be read gives `UNKNOWN snapshot_incomplete`, not `PASS` (see [limits](docs/LIMITATIONS.md#assessment--protocol-coverage)).

## Architecture and security model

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

### Authorization rules

- **Declared scope only:** public `baseline` and local `host` runs require explicit scope without a grant.
- **Explicit provider consent:** `passive` runs require explicit `passive.providers` and reject `.local`, `.internal`, and `.home.arpa` domains.
- **Signed time-bounded grants:** private `baseline`, `active` (plus grant-scoped ports and DNS TXT `_infraguard.<domain>` control proof for public ranges), `cloud` (`aws-readonly-audit` over 12-digit AWS account IDs), and `kubernetes` (`k8s-readonly-audit` over declared clusters) require a valid, non-revoked grant matching the SHA-256 of its approval document.
- Full schema and policy specifications live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/AUTHORIZATION-MODEL.md](docs/AUTHORIZATION-MODEL.md), [docs/CONFIG-SPECIFICATION.md](docs/CONFIG-SPECIFICATION.md), and [docs/FINDINGS-SCHEMA.md](docs/FINDINGS-SCHEMA.md).

## Supply chain and external anchoring

- **Release scripts and boundary checks:**
  - `make test` runs race-enabled unit/integration tests plus the isolated `netguard` no-egress harness.
  - [verify-boundary.sh](scripts/release/verify-boundary.sh) verifies package capability boundaries (`tools/boundarycheck`) and zero test-package leakage into production binaries.
  - [package-release.sh](scripts/release/package-release.sh) builds `-trimpath` `CGO_ENABLED=0` `linux/amd64` and `linux/arm64` binaries, runs binary inspection, emits `infraguard.cdx.json`, and writes `SHA256SUMS`. Pushing a `v*` tag runs [release.yml](.github/workflows/release.yml), which publishes them as a pre-release.
- **External audit anchoring:** exporting `infraguard anchor --dir reports/<name> --run <run_id> > run-anchor.json` and storing that receipt outside the target host allows adding `--verify run-anchor.json` later to detect full-directory ledger rewrites, not only partial record edits.

## Limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full technical list:

- **Offline cloud/Kubernetes snapshots:** InfraGuard evaluates exported JSON posture snapshots without bundling live cloud/Kubernetes client SDKs (`connector_unavailable` is reported when no snapshot file is supplied).
- **External scanners:** only `vuln-check` (Nuclei, experimental, amd64) can run. `subfinder`, `amass`, `port-scan`, `service-detection`, `web-passive` and `repo-secrets` are not yet usable.
- **Host requirements:** Durable `audit` storage requires Linux 5.6+ on `ext2`/`ext3`/`ext4`.
- **Independent review:** Full external security review and signed tag publication remain pending before a formal `v1.0` production release; assessment output reflects configured scope and coverage rather than certifying security.

## Security vulnerability reporting

See [SECURITY.md](SECURITY.md). Do not open public issues for suspected vulnerabilities or include live secrets or third-party data.

## License

[Apache-2.0](LICENSE).

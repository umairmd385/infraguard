# InfraGuard CLI Reference

Generated from `internal/cli/docs.go`. Run `go run ./tools/clidoc -out docs/CLI-REFERENCE.md` after changing CLI commands or flags.

## Overview

| Command | Synopsis | Network | Platforms |
|---|---|---|---|
| `init` | `infraguard init [--dir DIR] [--domain NAME] [--cluster NAME] [--account ID] [--host NAME] [--scan-domain NAME --cidr PREFIX]` | None | linux/amd64, linux/arm64 |
| `validate` | `infraguard validate --config FILE` | None | linux/amd64, linux/arm64 |
| `plan` | `infraguard plan --config FILE` | None | linux/amd64, linux/arm64 |
| `audit` | `infraguard audit --config FILE [--no-exceptions]` | Authorized targets/providers/resolvers only (none for offline repository audits) | linux/amd64, linux/arm64 |
| `report` | `infraguard report --input FILE --format html|sarif` | None | linux/amd64, linux/arm64 |
| `correlate` | `infraguard correlate --reports FILE[,FILE...] [--format text|json]` | None | linux/amd64, linux/arm64 |
| `diff` | `infraguard diff --previous FILE --current FILE [--format text|json|html]` | None | linux/amd64, linux/arm64 |
| `history` | `infraguard history --dir DIR [--format text|json]` | None | linux/amd64, linux/arm64 |
| `sbom` | `infraguard sbom` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |
| `anchor` | `infraguard anchor --dir DIR --run ID [--verify FILE]` | None | linux/amd64, linux/arm64 |
| `doctor` | `infraguard doctor` | None | linux/amd64, linux/arm64 |
| `version` | `infraguard version` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |
| `discover-script` | `infraguard discover-script` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |
| `uninstall` | `infraguard uninstall` | None | linux/amd64, linux/arm64 |
| `help` | `infraguard help [COMMAND]` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |

## `init`

Create a private workspace offline: configuration, grants for your approval, read-only collectors and a run.sh that collects and audits. With no target it sets up a check of this machine. It never overwrites a file and contacts nothing.

- **Usage:** `infraguard init [--dir DIR] [--domain NAME] [--cluster NAME] [--account ID] [--host NAME] [--scan-domain NAME --cidr PREFIX]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--dir DIR` | No | Workspace directory. Default ./infraguard-workspace; where the current folder is not safe for one, a folder per project under $HOME/infraguard-workspaces. An existing directory must already be mode 0700. |
| `--domain NAME` | No | Public host name to assess; repeat or separate with commas. No wildcards. |
| `--web-domain NAME` | No | Public web or API host: DNS, TLS and HTTP checks without the email checks. |
| `--private-domain NAME` | No | Host name on a private network. Needs --cidr and an approval. |
| `--cidr PREFIX` | No | Range that --private-domain names resolve to (private), or the addresses of --scan-domain (all private or all public). |
| `--scan-domain NAME` | No | Experimental, linux/amd64 only: scan one web server you may test for exposed files over HTTPS. Needs --cidr and an approval of at most 7 days. For public addresses init prints a DNS TXT record to add. Not with --private-domain. |
| `--scan-port N` | No | HTTPS port for --scan-domain; repeat or separate with commas, at most 4. Default 443. Ports 80 and 8080 are refused. |
| `--provider-terms-acknowledged` | No | Needed for a public scan: you state that the terms of whoever hosts the addresses allow this testing. |
| `--cluster NAME` | No | Kubernetes cluster name, or an EKS cluster ARN. Needs an approval. |
| `--account ID` | No | 12-digit AWS account ID. Needs an approval. |
| `--host NAME` | No | Name for a check of this machine. |
| `--this-host` | No | Check this machine, using its host name, along with the other targets. |
| `--approval-document FILE` | No | Your existing approval. It is copied into the workspace unchanged and hashed. |
| `--approved-by TEXT` | No | Who approved, for the grant. |
| `--reference TEXT` | No | Ticket or change reference, for the grant. |
| `--valid-days N` | No | How long the grant lasts, 1 to 90. |
| `--dns-resolver ADDR` | No | Resolver for domain checks, IP or IP:port. |
| `--project NAME` | No | Project name in the configuration. Default derived from the workspace directory name. |
| `--environment NAME` | No | Environment name in the configuration. Default staging. |

```sh
infraguard init
infraguard init --domain example.com,api.example.com
infraguard init --cluster prod --approval-document ticket.pdf --approved-by 'A. Lead' --reference CHG-1 --valid-days 30
infraguard init --scan-domain app.example.com --cidr 10.20.0.7/32 --approval-document ticket.pdf --approved-by 'A. Lead' --reference CHG-1 --valid-days 7
```

## `validate`

Parse and validate configuration, target scope, grants, and document digests offline without verification queries or target contact.

- **Usage:** `infraguard validate --config FILE`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file (read safely without following symlinks). |

```sh
infraguard validate --config docs/examples/public-baseline.yaml
```

## `plan`

Compute effective settings, canonical targets, planned checks, mandatory coverage set, limits, and unresolved runtime blockers.

- **Usage:** `infraguard plan --config FILE`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file. |

```sh
infraguard plan --config docs/examples/public-baseline.yaml
```

## `audit`

Execute authorized checks under runtime guardrails, write an immutable audit ledger and report.json (plus report.html if configured), and exit according to policy.

- **Usage:** `infraguard audit --config FILE [--no-exceptions]`
- **Network:** Authorized targets/providers/resolvers only (none for offline repository audits)
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file. |
| `--no-exceptions` | No | Apply no finding exceptions, so that every finding counts toward fail_on. The exceptions file is still validated. |

```sh
infraguard audit --config docs/examples/public-baseline.yaml
infraguard audit --config docs/examples/public-baseline.yaml --no-exceptions
```

## `report`

Read a verified JSON report offline, correlate findings per asset with dependency-ordered remediation steps, and render context-escaped HTML, or SARIF 2.1.0, to stdout. SARIF results are about assets, not files: each names its asset as a logical location and carries the placeholder file URI infraguard/<asset kind>/<asset> (escaped), because GitHub code scanning requires one. Accepted findings are marked suppressed; for an incomplete or aborted run the SARIF is still written and reports the run as unsuccessful, but a warning goes to stderr and the exit status is 4, because GitHub code scanning may treat results missing from it as fixed.

- **Usage:** `infraguard report --input FILE --format html|sarif`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--input FILE` | Yes | Path to a published InfraGuard report.json file (schema v1.0, v1.1, v1.2, v1.3, or v1.4). |
| `--format FORMAT` | Yes | Output format. html or sarif. |

```sh
infraguard report --input reports/<run_id>/report.json --format html > report.html
infraguard report --input reports/<run_id>/report.json --format sarif > report.sarif
```

## `correlate`

Synthesize cross-layer attack chains, remediation chokepoints, and untrusted prompt-injection warnings across one or more verified JSON reports offline.

- **Usage:** `infraguard correlate --reports FILE[,FILE...] [--format text|json]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--reports LIST` | Yes | Comma-separated paths to verified report.json files. |
| `--format FORMAT` | No | Output format: text (default) or json. |

```sh
infraguard correlate --reports aws/report.json,k8s/report.json,host/report.json
infraguard correlate --reports report1.json,report2.json --format json
```

## `diff`

Compare two verified JSON reports offline. Refuses schema downgrades and never reports findings as fixed when the current run is incomplete, aborted, or omitted checks/findings.

- **Usage:** `infraguard diff --previous FILE --current FILE [--format text|json|html]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--previous FILE` | Yes | Path to baseline/previous report.json file. |
| `--current FILE` | Yes | Path to current report.json file (must not downgrade schema version). |
| `--format FORMAT` | No | Output format: text (default), json, or html. |

```sh
infraguard diff --previous reports/<old>/report.json --current reports/<new>/report.json
infraguard diff --previous old.json --current new.json --format html > diff.html
```

## `history`

Verify and list run directories chronologically from a reports root using immutable ledger inspection.

- **Usage:** `infraguard history --dir DIR [--format text|json]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--dir DIR` | Yes | Path to the reports output directory holding run subdirectories. |
| `--format FORMAT` | No | Output format: text (default) or json. |

```sh
infraguard history --dir ./reports
infraguard history --dir ./reports --format json
```

## `sbom`

Emit a verified CycloneDX 1.5 JSON software bill of materials and enforce the approved OSI license policy offline.

- **Usage:** `infraguard sbom`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard sbom > infraguard.cdx.json
```

## `anchor`

Create or verify an external cryptographic audit-ledger anchor receipt (ig-anchor-1) over a verified run directory.

- **Usage:** `infraguard anchor --dir DIR --run ID [--verify FILE]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--dir DIR` | Yes | Path to the reports output directory containing the run subdirectory. |
| `--run ID` | Yes | 32-character hexadecimal run identifier. |
| `--verify FILE` | No | Verify the run directory against an externally stored ig-anchor-1 JSON receipt. |

```sh
infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef > run-anchor.json
infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef --verify run-anchor.json
```

## `doctor`

Check host kernel/filesystem/sandbox readiness and verify digests of declared scanner binaries without executing any of them; exit status 6 if an enabled scanner is missing or does not match; an optional one, such as nuclei, may be absent.

- **Usage:** `infraguard doctor`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

```sh
infraguard doctor
```

## `version`

Print InfraGuard version, commit/build info, target OS/architecture, and report schema version.

- **Usage:** `infraguard version`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard version
```

## `discover-script`

Print the read-only discovery script, which suggests an init command. InfraGuard runs nothing and writes no file; piped to bash, the script reads your kubectl context, AWS caller identity and host names, and resolves names.

- **Usage:** `infraguard discover-script`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard discover-script > discover.sh
infraguard discover-script | bash
infraguard discover-script | bash -s -- --no-resolve
```

## `uninstall`

Remove the infraguard binary that is running. Workspaces, reports, audit logs and configuration are kept and listed.

- **Usage:** `infraguard uninstall`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

```sh
infraguard uninstall
```

## `help`

Show command overview or detailed help for one command.

- **Usage:** `infraguard help [COMMAND]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard help
infraguard help report
infraguard report --help
```

## Exit Codes

- `0`: Complete, coverage sufficient, no unaccepted finding at or above `fail_on`.
- `1`: Internal error or required report output could not be written.
- `2`: Invalid CLI usage, configuration, or report input.
- `3`: Authorization or scope refusal before execution.
- `4`: Incomplete or aborted execution (cancellation, expiry, timeout, or runtime block).
- `5`: One or more findings not covered by an exception met `fail_on` policy.
- `6`: Host platform, environment, or storage prerequisite unmet before execution.
- `7`: Complete execution, but coverage fell below `min_conclusive_ratio`.

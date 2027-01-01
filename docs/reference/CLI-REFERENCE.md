# InfraGuard CLI Reference

Generated from `internal/cli/docs.go`. Run `go run ./tools/clidoc -out docs/reference/CLI-REFERENCE.md` after changing CLI commands or flags.

For a task-by-task introduction, start with the [user guide](../guide/getting-started.md).

## Overview

| Command | What it does | Group |
|---|---|---|
| [`vault`](#vault) | Manage a private persistent encryption vault. | Maintain |
| [`policy`](#policy) | Validate a local assessment policy. | Run a check |
| [`compliance`](#compliance) | List technical control mappings. | Read the results |
| [`assess`](#assess) | Assess local files and explicitly selected infrastructure snapshots. | Start here |
| [`rules`](#rules) | List and explain the versioned infrastructure rules. | Read the results |
| [`init`](#init) | Create a ready-to-run workspace for what you want to check. | Start here |
| [`scan`](#scan) | Check a cluster, AWS account or host, with no configuration. | Start here |
| [`discover-script`](#discover-script) | Print a script that suggests your init command. | Start here |
| [`doctor`](#doctor) | Check that this machine can run InfraGuard. | Start here |
| [`validate`](#validate) | Check that a configuration and its approval are accepted. | Run a check |
| [`plan`](#plan) | Show exactly what an audit would check, without running it. | Run a check |
| [`audit`](#audit) | Run the checks and write the report. | Run a check |
| [`protect`](#protect) | Encrypt, decrypt or redact a bounded export. | Read the results |
| [`report`](#report) | Turn a report.json into HTML or SARIF. | Read the results |
| [`diff`](#diff) | Compare two runs: what is new, fixed or unknown. | Read the results |
| [`history`](#history) | List past runs in a reports folder. | Read the results |
| [`correlate`](#correlate) | Connect findings across several reports. | Read the results |
| [`anchor`](#anchor) | Save a receipt that shows later whether a run was altered. | Prove and audit |
| [`sbom`](#sbom) | List the software inside this binary. | Prove and audit |
| [`completion`](#completion) | Set up tab completion. | Maintain |
| [`uninstall`](#uninstall) | Remove InfraGuard, keeping your reports. | Maintain |
| [`version`](#version) | Show the version. | Maintain |
| [`help`](#help) | Show this overview, or help for one command. | Maintain |

## `vault`

**Manage a private persistent encryption vault.**

Manages keys in an existing private directory. Rotation affects future writes. Retirement disables reads without deleting keys. Open-export writes a private plaintext copy.

- **Usage:** `infraguard vault init|rotate|status|retire|recover|open-export --dir DIR [--id ID] [--in FILE --out FILE]`
- **Network:** None
- **Platforms:** Linux

| Flag | Required | Description |
|---|---|---|
| `--dir DIR` | Yes | Existing private vault directory, mode 0700, outside report directories. |
| `--id ID` | No | Required for retire and recover. |
| `--in FILE` | No | Encrypted assessment export for open-export. |
| `--out FILE` | No | New private plaintext output for open-export. |

```sh
infraguard vault status --dir ./keys/vault
infraguard vault rotate --dir ./keys/vault
```

## `policy`

**Validate a local assessment policy.**

Validates policy inheritance and exception metadata without assessing resources. Outputs a JSON summary.

- **Usage:** `infraguard policy validate --file FILE`
- **Network:** None
- **Platforms:** Linux

| Flag | Required | Description |
|---|---|---|
| `--file FILE` | Yes | Versioned policy file in a trusted directory. |

```sh
infraguard policy validate --file ./policy.json
```

## `compliance`

**List technical control mappings.**

Lists the implemented partial technical mappings. Unlisted controls are unassessed. Mappings do not establish certification.

- **Usage:** `infraguard compliance [--format text|json]`
- **Network:** None
- **Platforms:** All

| Flag | Required | Description |
|---|---|---|
| `--format text|json` | No | Output format. Defaults to text. |

```sh
infraguard compliance --format json
```

## `assess`

**Assess local files and explicitly selected infrastructure snapshots.**

Reads selected local files without executing them. A manifest combines local file and bound snapshot assessments on Linux. Live plans require explicit opt-in, independently authorized targets and encrypted output. Coverage is bounded and skipped unsafe inputs can make the result incomplete. Exit 4 means incomplete and exit 5 means findings or policy violations were detected.

- **Usage:** `infraguard assess --path FILE_OR_DIR [--format json|sarif] [--advisories FILE --advisories-sha256 HEX] | --manifest FILE [--format json|html|sarif|markdown|csv|junit|jsonl] [--baseline FILE] | --live-plan FILE --allow-live --seal-vault DIR --out FILE`
- **Network:** None unless an authorized live plan is explicitly requested
- **Platforms:** Linux and macOS for file paths; Linux for manifests and live plans

| Flag | Required | Description |
|---|---|---|
| `--path FILE_OR_DIR` | No | Local file or directory to assess. Choose either --path or --manifest. |
| `--manifest FILE` | No | Linux-only local assessment manifest. |
| `--live-plan FILE` | No | Versioned plan of separately authorized configurations. |
| `--allow-live` | No | Explicitly permit collection for the selected live plan. |
| `--seal-vault DIR` | No | Encrypt JSON output using this private vault. |
| `--out FILE` | No | New encrypted output file outside the vault. |
| `--format json|html|sarif|markdown|csv|junit|jsonl` | No | Output format. Defaults to json. Path assessments support json and sarif. |
| `--baseline FILE` | No | Compare a manifest assessment with a previous unsigned JSON result. Comparison does not change policy decisions. |
| `--workers N` | No | Manifest source workers from 1 to 4. Defaults to 2. |
| `--advisories FILE` | No | Offline Go advisory database. Requires its independently verified SHA-256. |
| `--advisories-sha256 HEX` | No | Expected SHA-256 of the advisory database. |

```sh
infraguard assess --path ./manifests --format sarif
infraguard assess --manifest ./assessment.json --format html
```

## `rules`

**List and explain the versioned infrastructure rules.**

Lists infrastructure and offline rules plus check-level descriptors for DNS, email, TLS and HTTP. Protocol check descriptors can emit multiple finding keys and severities. Explain shows evidence, applicability, remediation and limitations.

- **Usage:** `infraguard rules [explain ID | --provider NAME] [--format text|json]`
- **Network:** None
- **Platforms:** All

| Flag | Required | Description |
|---|---|---|
| `--provider NAME` | No | Filter by aws, azure, gcp, kubernetes, host, dockerfile, terraform, compose, cloudformation, arm, oci, kustomize, secrets, dependencies, dns, email, tls or http. |
| `--format text|json` | No | Output format. Defaults to text. |

```sh
infraguard rules --provider aws
infraguard rules explain vpc-open-admin-port
```

## `init`

**Create a ready-to-run workspace for what you want to check.**

Writes a private folder with the configuration, a draft approval (grants.yaml) where one is needed, read-only collector scripts and run.sh. Then run that run.sh. With no target it checks this machine. It contacts nothing and never overwrites a file. Targets cannot be added later: run init again with a new --dir.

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

## `scan`

**Check a cluster, AWS account or host, with no configuration.**

Judges infrastructure snapshots and prints findings and coverage. Live collection requires --allow-live-collection, --unsafe-legacy-collection and an explicit target for each kind. Kubernetes uses the named context, AWS checks the caller account before reading posture, and host checks the local machine. The collectors use your credentials outside the network guard. This command records no approval and its reports are unverified; use audit for recorded authorization. With --snapshot it reads a local file and starts no collector. --out saves JSON, HTML and SARIF. --format json prints reports to standard output. --all shows all findings. Ctrl-C cancels collection.

- **Usage:** `infraguard scan k8s|aws|host... [--allow-live-collection --unsafe-legacy-collection --context NAME --account ID --host NAME | --snapshot FILE] [--fail-on SEVERITY] [--all] [--out DIR] [--format text|json] [--show-script KIND]`
- **Network:** Live compatibility mode runs kubectl and aws outside the network guard
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

| Flag | Required | Description |
|---|---|---|
| `--allow-live-collection` | No | Confirm you are authorized to collect from every named live target. Required for live collection. |
| `--unsafe-legacy-collection` | No | Acknowledge that local tools run outside the network guard without a recorded grant. Required for live collection. |
| `--context NAME` | No | Explicit kubectl context to read. Required for live k8s. |
| `--account ID` | No | Authorized 12-digit AWS account. Required for live aws. |
| `--host NAME` | No | Local machine name. Required for live host. |
| `--snapshot FILE` | No | Judge this collected snapshot, at most 16 MiB, instead of collecting. One kind only. |
| `--fail-on SEVERITY` | No | critical, high, medium, low, info or never. Default high. |
| `--all` | No | Show every finding by problem, with its objects and fix, instead of the short view. |
| `--out DIR` | No | Save each report as <kind>-<target>-<UTC time>.json, .html and .sarif. The directory is created with mode 0700 and the files with 0600; an existing file is never overwritten. The scan also says what is new, fixed or could not be checked since the last report of the same target saved there; that file is not verified, and the comparison does not change the exit status. diff, report and correlate refuse files in a directory other users can write to (chmod go-w fixes it). |
| `--format FORMAT` | No | text or json. json prints an array of reports to standard output and everything else to standard error. Default text. |
| `--show-script KIND` | No | Print the collector script for k8s, aws or host, and do nothing else. |

```sh
infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context production
infraguard scan k8s aws --allow-live-collection --unsafe-legacy-collection --context production --account 123456789012
infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context production --out reports
infraguard scan host --snapshot host.json --fail-on medium --all
infraguard scan --show-script k8s
```

## `discover-script`

**Print a script that suggests your init command.**

Prints a read-only script; InfraGuard itself runs nothing. Piped to bash, it reads your current kubectl context, AWS identity and host names, resolves names, and prints an init command for you to review.

- **Usage:** `infraguard discover-script`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard discover-script > discover.sh
infraguard discover-script | bash
infraguard discover-script | bash -s -- --no-resolve
```

## `doctor`

**Check that this machine can run InfraGuard.**

Run it after installing, or when a command says a prerequisite is unmet. It checks the Linux kernel and filesystem features and any external scanner, without running one. Exit status 6 means something needed is missing. An optional scanner, such as nuclei, may be absent.

- **Usage:** `infraguard doctor`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

```sh
infraguard doctor
```

## `validate`

**Check that a configuration and its approval are accepted.**

Use it after editing a file. Reads the configuration, targets, grant and approval document and reports the first problem. Contacts nothing.

- **Usage:** `infraguard validate --config FILE`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file (read safely without following symlinks). |

```sh
infraguard validate --config baseline.yaml      # inside a workspace made with --domain
```

## `plan`

**Show exactly what an audit would check, without running it.**

Use it before an audit. Lists the targets, the checks, which of them must be conclusive, and the rate and time limits. Contacts nothing.

- **Usage:** `infraguard plan --config FILE`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file. |

```sh
infraguard plan --config host.yaml              # inside a workspace made by plain 'init'
```

## `audit`

**Run the checks and write the report.**

Contacts only the targets you declared (or their provider). Writes report.json, report.html if configured, and an audit log, then exits with a status you can use in CI. Cloud, Kubernetes and host audits read a snapshot file, so run the collector first; run.sh does both.

- **Usage:** `infraguard audit --config FILE [--no-exceptions]`
- **Network:** Authorized targets/providers/resolvers only (none for offline repository audits)
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file. |
| `--no-exceptions` | No | Apply no finding exceptions, so that every finding counts toward fail_on. The exceptions file is still validated. |

```sh
infraguard audit --config baseline.yaml
infraguard audit --config baseline.yaml --no-exceptions
```

## `protect`

**Encrypt, decrypt or redact a bounded export.**

Seal and open require a private hex key file in a separate directory. Open can also use a vault for stored files and ledgers. Open with --kind stored decrypts a file a run encrypted, read from its run folder. Redact creates a non-authoritative JSON copy with classified fields and selected pointers masked. Review the output for remaining sensitive data. Outputs are private and never overwritten.

- **Usage:** `infraguard protect seal|open|redact --kind snapshot|evidence|stored|ledger --in FILE --out FILE [--key FILE | --vault DIR] [--field POINTER]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--kind KIND` | Yes | snapshot or evidence, authenticated with the export. For open only, stored decrypts a run file and ledger exports confidential audit events. |
| `--in FILE` | Yes | Input file, up to 64 MiB. |
| `--out FILE` | Yes | New output file in an existing private directory. |
| `--key FILE` | No | Private file containing a 64-character hex key for seal or open. |
| `--vault DIR` | No | Private vault for opening stored files or ledgers. Choose this or --key. |
| `--field POINTER` | No | For redact only. Repeat for additional JSON pointers to mask. |

```sh
infraguard protect seal --kind snapshot --in snapshot.json --out exports/snapshot.igp --key keys/export.hex
infraguard protect open --kind snapshot --in exports/snapshot.igp --out recovered/snapshot.json --key keys/export.hex
infraguard protect redact --kind snapshot --in snapshot.json --out exports/redacted.json --field /metadata/target
```

## `report`

**Turn a report.json into HTML or SARIF.**

Prints to standard output, so redirect it to a file. HTML adds related findings and the order to fix them. SARIF 2.1.0 is for code-scanning tools: results name assets, not files, under a placeholder path infraguard/&lt;asset kind&gt;/&lt;asset&gt;. Accepted findings are marked suppressed. For an incomplete run the output is still written, but a warning is printed and the exit status is 4, because a missing result may look fixed. A report in its run folder must match the run's audit log, or it is refused; any other copy is accepted and labelled as unverified input.

- **Usage:** `infraguard report --input FILE --format html|sarif`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--decrypt-key FILE` | No | Private key file for confidential runs. One key is used for all inputs. |
| `--decrypt-vault DIR` | No | Private vault for active and historical keys. Choose this or --decrypt-key. |
| `--input FILE` | Yes | Path to an InfraGuard report.json file (schema v1.0, v1.1, v1.2, v1.3, v1.4, v1.5, v1.6, v1.7, v1.8, or v1.9). |
| `--format FORMAT` | Yes | Output format. html or sarif. |

```sh
infraguard report --input reports/<run_id>/report.json --format html > report.html
infraguard report --input reports/<run_id>/report.json --format sarif > report.sarif
```

## `diff`

**Compare two runs: what is new, fixed or unknown.**

Use it after fixing something. A finding is called fixed only when the newer run really checked it again. If the run was incomplete, or read fewer AWS regions, it is shown as indeterminate. Exit status 5 means new or returned problems, 4 means the comparison is incomplete. A report in its run folder must match the run's audit log, or it is refused; any other copy is labelled as unverified input.

- **Usage:** `infraguard diff --previous FILE --current FILE [--format text|json|html]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--decrypt-key FILE` | No | Private key file for confidential runs. One key is used for all inputs. |
| `--decrypt-vault DIR` | No | Private vault for active and historical keys. Choose this or --decrypt-key. |
| `--previous FILE` | Yes | Path to baseline/previous report.json file. |
| `--current FILE` | Yes | Path to current report.json file (must not downgrade schema version). |
| `--format FORMAT` | No | Output format: text (default), json, or html. |

```sh
infraguard diff --previous reports/<old>/report.json --current reports/<new>/report.json
infraguard diff --previous old.json --current new.json --format html > diff.html
```

## `history`

**List past runs in a reports folder.**

Verifies each run's audit log and lists the runs oldest first. Exit status 4 means at least one run is UNVERIFIED.

- **Usage:** `infraguard history --dir DIR [--format text|json]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--decrypt-key FILE` | No | Private key file for confidential runs. One key is used for all inputs. |
| `--decrypt-vault DIR` | No | Private vault for active and historical keys. Choose this or --decrypt-key. |
| `--dir DIR` | Yes | Path to the reports output directory holding run subdirectories. |
| `--format FORMAT` | No | Output format: text (default) or json. |

```sh
infraguard history --dir ./reports
infraguard history --dir ./reports --format json
```

## `correlate`

**Connect findings across several reports.**

Give it the reports of different layers (cloud, cluster, host). It lists chains of findings that may combine into one attack, the fix that breaks the most chains, and text in findings that looks like instructions aimed at an AI assistant. A chain marked Possible has not been verified. If an input report is incomplete or has insufficient coverage, it is named in the output and the exit status is 4.

- **Usage:** `infraguard correlate --reports FILE[,FILE...] [--format text|json]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--decrypt-key FILE` | No | Private key file for confidential runs. One key is used for all inputs. |
| `--decrypt-vault DIR` | No | Private vault for active and historical keys. Choose this or --decrypt-key. |
| `--reports LIST` | Yes | Comma-separated paths to report.json files. One in its run folder must match the audit log; any other is labelled as unverified input. |
| `--format FORMAT` | No | Output format: text (default) or json. |

```sh
infraguard correlate --reports aws/report.json,k8s/report.json,host/report.json
infraguard correlate --reports report1.json,report2.json --format json
```

## `anchor`

**Save a receipt that shows later whether a run was altered.**

Prints a receipt of a run's audit log. Keep it somewhere else. Sign it with a private key and verify it against an independently trusted public key to authenticate the signer.

- **Usage:** `infraguard anchor --dir DIR --run ID [--sign-key FILE | --verify FILE [--trusted-key FILE]]`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--decrypt-key FILE` | No | Private key file for confidential runs. One key is used for all inputs. |
| `--decrypt-vault DIR` | No | Private vault for active and historical keys. Choose this or --decrypt-key. |
| `--dir DIR` | Yes | Path to the reports output directory containing the run subdirectory. |
| `--run ID` | Yes | 32-character hexadecimal run identifier. |
| `--verify FILE` | No | Verify the run directory against an externally stored ig-anchor-1 JSON receipt. |
| `--sign-key FILE` | No | Sign a new receipt using a private Ed25519 key in hex. The file must be owned by you and accessible only to you. |
| `--trusted-key FILE` | No | With --verify, require a signature from this independently trusted hex-encoded Ed25519 public key. |

```sh
infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef > run-anchor.json
infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef --verify run-anchor.json
```

## `sbom`

**List the software inside this binary.**

Prints a CycloneDX 1.5 software bill of materials, after checking every licence against the allowed list.

- **Usage:** `infraguard sbom`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard sbom > infraguard.cdx.json
```

## `completion`

**Set up tab completion.**

Prints a completion script for your shell and writes no file: redirect it where your shell loads completions, or source it.

- **Usage:** `infraguard completion bash|zsh|fish`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
mkdir -p ~/.local/share/bash-completion/completions && infraguard completion bash > ~/.local/share/bash-completion/completions/infraguard
source <(infraguard completion zsh)      # add to ~/.zshrc after compinit
mkdir -p ~/.config/fish/completions && infraguard completion fish > ~/.config/fish/completions/infraguard.fish
```

## `uninstall`

**Remove InfraGuard, keeping your reports.**

Removes the infraguard binary that is running. Workspaces, reports, audit logs and configuration are kept and listed.

- **Usage:** `infraguard uninstall`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

```sh
infraguard uninstall
```

## `version`

**Show the version.**

Prints the version, build revision and platform.

- **Usage:** `infraguard version`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64, darwin/arm64, windows/amd64

```sh
infraguard version
```

## `help`

**Show this overview, or help for one command.**

Run infraguard help COMMAND, or add --help to a command.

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

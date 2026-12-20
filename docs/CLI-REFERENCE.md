# InfraGuard CLI Reference

Generated from `internal/cli/docs.go`. Run `go run ./tools/clidoc -out docs/CLI-REFERENCE.md` after changing CLI commands or flags.

## Overview

| Command | Synopsis | Network | Platforms |
|---|---|---|---|
| `validate` | `infraguard validate --config FILE` | None | linux/amd64, linux/arm64 |
| `plan` | `infraguard plan --config FILE` | None | linux/amd64, linux/arm64 |
| `audit` | `infraguard audit --config FILE` | Authorized targets/providers/resolvers only (none for offline repository audits) | linux/amd64, linux/arm64 |
| `report` | `infraguard report --input FILE --format html` | None | linux/amd64, linux/arm64 |
| `doctor` | `infraguard doctor` | None | linux/amd64, linux/arm64 |
| `version` | `infraguard version` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |
| `help` | `infraguard help [COMMAND]` | None | linux/amd64, linux/arm64, darwin/arm64, windows/amd64 |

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

- **Usage:** `infraguard audit --config FILE`
- **Network:** Authorized targets/providers/resolvers only (none for offline repository audits)
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--config FILE` | Yes | Path to the YAML assessment configuration file. |

```sh
infraguard audit --config docs/examples/public-baseline.yaml
```

## `report`

Read a verified JSON report offline, correlate findings per asset with dependency-ordered remediation steps, and render context-escaped HTML to stdout.

- **Usage:** `infraguard report --input FILE --format html`
- **Network:** None
- **Platforms:** linux/amd64, linux/arm64

| Flag | Required | Description |
|---|---|---|
| `--input FILE` | Yes | Path to a published InfraGuard report.json file (schema v1.0, v1.1, or v1.2). |
| `--format FORMAT` | Yes | Output format. Must be html. |

```sh
infraguard report --input reports/<run_id>/report.json --format html > report.html
```

## `doctor`

Check host kernel/filesystem/sandbox readiness and verify digests of declared scanner binaries without executing unverified programs.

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

- `0`: Complete, coverage sufficient, no finding at or above `fail_on`.
- `1`: Internal error or required report output could not be written.
- `2`: Invalid CLI usage, configuration, or report input.
- `3`: Authorization or scope refusal before execution.
- `4`: Incomplete or aborted execution (cancellation, expiry, timeout, or runtime block).
- `5`: One or more findings met `fail_on` policy.
- `6`: Host platform, environment, or storage prerequisite unmet before execution.
- `7`: Complete execution, but coverage fell below `min_conclusive_ratio`.

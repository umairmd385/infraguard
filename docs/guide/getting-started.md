# Getting started

InfraGuard checks systems you are authorized to assess and tells you what to fix. It does not change them.

**Guide:** Getting started · [Domains](domains.md) · [AWS](aws.md) · [Kubernetes](kubernetes.md) · [Hosts](hosts.md) · [Web scan](web-scan.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

This guide describes the `main` branch. An installed release may not have the newest commands; `infraguard help` shows what yours has.

## 1. Install

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash
```

This installs `infraguard` into `~/.local/bin`, after checking the download against the release's `SHA256SUMS`. Add that folder to your `PATH` if it is not there, then check the machine:

```bash
infraguard doctor
```

You need Linux 5.6+ on `amd64` or `arm64` (`arm64` is not runtime-qualified), and an `ext2`, `ext3` or `ext4` filesystem for reports. On Windows use WSL2; on macOS use Docker.

Other ways to install:

- **A chosen release:** put `INFRAGUARD_VERSION=v0.1.0` before `bash`. `BINDIR=DIR` changes where it goes.
- **Read first:** download [the script](../../scripts/install.sh), or take the binary and `SHA256SUMS` from the [releases page](https://github.com/umairmd385/infraguard/releases). A checksum downloaded with the binary only detects corruption. For releases with signatures, follow the [verification instructions](../project/PRODUCTION-READINESS.md) using an independently enrolled key. Older releases may be unsigned.
- **From source (Go 1.27.5):** `go install github.com/umairmd385/infraguard/cmd/infraguard@latest`, or `bash scripts/install.sh` in a clone.
- **Docker:** `docker build -t infraguard .` then `docker run --rm infraguard doctor`. To audit in a container, mount an `ext4` volume for reports.

## 2. Your first check

### Quick scan

Live collection requires an explicit target and confirmation that you are authorized to assess it.

```bash
infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context NAME
infraguard scan aws --allow-live-collection --unsafe-legacy-collection --account 123456789012
infraguard scan host --allow-live-collection --unsafe-legacy-collection --host "$(hostname)"  # Linux
infraguard scan k8s aws --allow-live-collection --unsafe-legacy-collection --context NAME --account 123456789012
```

For an offline assessment, use `infraguard scan host --snapshot host.json`. No live collector runs.

It needs `bash` and `python3`, plus `kubectl` or `aws`. It says what it is about to read, prints findings, then what was not checked. For `k8s` the short view groups by what could happen: reachable from outside, can control the cluster, can take over a node, with one line for each route, subject or workload. Hardening advice and findings in Kubernetes' own namespaces (`kube-system`, `kube-public`, `kube-node-lease`) are counted; they still count toward `--fail-on`. `--all` shows every finding by problem, with its objects and fix. For `aws` and `host`, findings are grouped by problem. `--out DIR` saves JSON, HTML and SARIF reports; `diff`, `report` and `correlate` refuse files in a directory other users can write to (`chmod go-w` fixes it). Without `--out` it keeps no file (it works in a temporary directory that it removes).

The named Kubernetes context is passed to every read. AWS checks the caller account before reading posture. The host name must match the local machine. `INFRAGUARD_AWS_REGIONS=us-east-1,eu-west-1` narrows an AWS scan; the regions left out are listed as not checked. An installed release may not have `scan` yet.

Legacy live scans run outside the network guard. For recorded native Kubernetes collection, see [pinned collection](pinned-kubernetes.md). A quick scan records no approval and its result is not tamper-evident; see [what else it does not do](../reference/LIMITATIONS.md#quick-scan-scan). Scan only systems you are authorized to assess.

### Audit

This checks the machine you are on. It needs `python3`.

```bash
mkdir -p ~/ig-first && cd ~/ig-first
infraguard init
./infraguard-workspace/run.sh
```

- `init` creates a **workspace**: a folder with the configuration and a `run.sh`. It contacts nothing.
- `run.sh` can collect a fresh snapshot, audit it and print the report location. Legacy collection is disabled by default. Review the generated scripts and explicitly set `INFRAGUARD_UNSAFE_LEGACY_COLLECTION=1` only if you accept their credential and network boundaries. Offline snapshot audits remain available.

If `init` says the folder is not safe for a workspace, it uses one under `~/infraguard-workspaces/` and prints the path.

## 3. Check something else

One workspace holds the targets you name when you create it. To add a target, create a new one with `--dir`.

| You want to check | Create the workspace with | Guide |
|---|---|---|
| This machine and Docker | `infraguard init` | [Hosts](hosts.md) |
| A domain: DNS, email, TLS, HTTP | `--domain example.com` | [Domains](domains.md) |
| An AWS account | `--account 123456789012` plus an approval | [AWS](aws.md) |
| A Kubernetes cluster | `--cluster my-cluster` plus an approval | [Kubernetes](kubernetes.md) |
| A web server for exposed files (experimental) | `--scan-domain app.example.com --cidr ADDRESS/32` plus an approval | [Web scan](web-scan.md) |

Not sure what to name? `infraguard discover-script | bash` reads your kubectl context, AWS identity and host names and prints an `init` command for you to review.

## Approvals

Some targets need written permission, such as a ticket or an email saved as a file. You pass it to `init`:

```bash
--approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
```

InfraGuard records it in `grants.yaml` and refuses to run once it expires or the file changes. It cannot tell whether the approval is genuine, and it does not create one for you.

## Tab completion

The installer sets it up for bash, and for fish if you have it; open a new shell. To do it by hand:

```bash
mkdir -p ~/.local/share/bash-completion/completions && infraguard completion bash > ~/.local/share/bash-completion/completions/infraguard
```

Bash needs the `bash-completion` package. Zsh: add `source <(infraguard completion zsh)` to `~/.zshrc`, after `compinit`. Fish: `infraguard completion fish > ~/.config/fish/completions/infraguard.fish`. Open a new shell afterwards.

## Uninstall

```bash
infraguard uninstall
```

This also removes the completion files. Your workspaces and reports are kept. To also delete those in your home folder, which cannot be undone:

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/uninstall.sh | bash -s -- --purge
```

Workspaces inside project folders are never deleted; remove them yourself. If you installed into another directory, put `BINDIR=DIR` before `bash`.

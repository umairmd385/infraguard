# Scan a web app for exposed files (experimental)

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

Looks for an exposed `.git`, `.env`, `phpinfo`, debug endpoints and the like ([what it checks](#what-it-checks-and-how)) on a web server. Only scan systems you are authorized to test. It runs on **linux/amd64 only**, speaks **HTTPS only**, has had **no independent security review**, and needs a release **newer than v0.1.0**.

You need the address the name resolves to and your written approval as a file.

```bash
# 1. InfraGuard and the Nuclei it runs (checked against a pinned SHA-256; uses sudo).
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash -s -- --with-nuclei

# 2. A workspace for one host. Offline: nothing is contacted.
infraguard init --dir ~/ig-scan --scan-domain app.example.com --cidr ADDRESS/32 --provider-terms-acknowledged \
  --approval-document ./approval.pdf --approved-by "Name, role" --reference TICKET --valid-days 7

# 3. Scan.
~/ig-scan/run.sh
```

**Before step 3, for a public address:** `init` prints a DNS TXT record to add, `_infraguard.app.example.com` with the value `infraguard-verify=<random token>`. The scan reads it first, as proof that you control the name, and does not run without it.

- `--cidr` must cover every address the name resolves to; repeat it for more.
- `--provider-terms-acknowledged` is your statement that whoever hosts the address (cloud, CDN, hosting provider) allows this testing.
- On a private network, give the private address and leave that flag out; there is no DNS step.
- Port 443 is scanned. `--scan-port` picks others, at most four, never 80 or 8080.
- The approval lasts at most 7 days. After that, run `init` again in a new `--dir`.

## What it checks and how

For what each external scanner is, why it is here and whether it runs, see the [scanner guide](../reference/SCANNERS.md).

`active.vuln-check` looks for known exposures on a web server you are authorized to test: an exposed `.git`, `.svn`, `.env`, `.DS_Store` or `.htpasswd`, `phpinfo`, debug and metrics endpoints, server status pages and published Swagger or OpenAPI files. It runs 13 templates from [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) v10.5.4 (MIT), all `GET`, about 127 requests per port. No fuzzing, login attempts or out-of-band tests.

It is **experimental**: it has had no independent security review, and it runs on **linux/amd64 only**. Read [its limits](../reference/LIMITATIONS.md#vulnerability-check-experimental) before relying on a result.

The `infraguard` binary downloads nothing. `install.sh --with-nuclei` (above) installs the official v3.11.1 release; it never replaces a different `/usr/local/bin/nuclei`, and uninstalling leaves it in place. By hand, owned by root:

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

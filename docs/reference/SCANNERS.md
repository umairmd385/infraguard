# External scanners

InfraGuard's own checks (DNS, email, TLS, HTTP, AWS, Kubernetes, Docker and
host) need no other tool. This page is about the third-party scanners it can
drive: what each one is, why it is here, whether it runs, and how to use it.

## Status

| Tool | What it does | Check | Status |
|---|---|---|---|
| [Nuclei](#nuclei) | Finds exposed files and endpoints on a web server | `active.vuln-check` | **Runs** (experimental, `linux/amd64`) |
| [Gitleaks](#gitleaks) | Finds secrets committed to a repository | `repo.secrets` | Does not run |
| [Nmap](#nmap) | Finds open ports and services | `active.port-scan`, `active.service-detection` | Does not run |
| [ZAP](#zap) | Passive web application checks | `active.web-passive` | Does not run |
| [Subfinder and Amass](#subfinder-and-amass) | Find subdomains from public sources | passive discovery | Do not run |

Shodan and Censys are [API services](#shodan-and-censys), not programs, and are
described separately.

"Does not run" means the check is `SKIPPED` or ends in error. It is never `PASS`,
and no configuration or installed binary switches it on.

## Why InfraGuard runs other tools at all

Each of these does a job well that InfraGuard should not rewrite. Running one
through InfraGuard rather than by hand adds:

- **Permission first.** The scan needs a time-limited grant naming the targets,
  ports and activity, and for a public name a DNS record proving control.
- **Containment.** The tool runs in a Linux sandbox. It cannot reach the network
  except through InfraGuard's proxy, which connects only to the granted target.
- **A known program.** Only one reviewed version runs, matched by SHA-256.
- **Honest results.** A failed or partial scan is not reported as clean.
- **One report.** Findings sit beside the native checks, in the same audit log.

If you only want the widest possible scan and none of the above, run the tool
directly.

The design cost is that each tool and version has to be reviewed and built into
InfraGuard. Operators cannot add their own.

## Nuclei

**What it is.** A template-driven scanner from ProjectDiscovery (MIT). A template
describes one request and what in the answer means a problem.

**Why it is here.** It answers "is something exposed on this web server that
should not be?", which the native HTTP check (one `GET /`) cannot.

**What InfraGuard runs.** Nuclei v3.11.1 with 13 templates from
nuclei-templates v10.5.4, built into InfraGuard: exposed `.git`, `.svn`, `.env`,
`.DS_Store` and `.htpasswd`, `phpinfo`, debug and metrics endpoints, server
status pages and published Swagger or OpenAPI files. All are `GET`, about 127
requests per port. No fuzzing, login attempts or out-of-band tests. Your own
Nuclei templates and configuration are not used.

**Requirements.** `linux/amd64`, Linux 5.12+, unprivileged user namespaces,
HTTPS targets, not run as root.

**How to use it.** Only scan systems you are authorized to test. You need the
address the name resolves to and your written approval as a file.

```bash
curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash -s -- --with-nuclei
```

```bash
infraguard init --scan-domain app.example.com --cidr ADDRESS/32 --provider-terms-acknowledged \
  --approval-document ./approval.pdf --approved-by "Name, role" --reference TICKET --valid-days 7
```

For a public address, add the DNS TXT record that `init` prints, then:

```bash
./infraguard-workspace/run.sh
```

`--provider-terms-acknowledged` is your statement that whoever hosts the address
allows this testing; on a private network leave it out. See the
[web scan guide](../guide/web-scan.md#what-it-checks-and-how) for installing by hand
and writing the configuration yourself.

**Reading the result.**

| Result | Meaning |
|---|---|
| `PASS` | Every template ran against every granted port and none matched |
| `WARNING` with findings | A template matched; check the URL in the finding |
| `UNKNOWN scan_incomplete` | Part of the scan failed; this is not a clean result |
| `SKIPPED binary_unavailable` | Nuclei is missing, or not the reviewed version |
| `SKIPPED rate_or_timeout_too_low` | The request rate and `check_timeout` cannot fit the scan |
| `SKIPPED http_ports_not_scanned` | Ports 80 and 8080 are not scanned |
| `SKIPPED range_not_supported` | A CIDR target must be a single address |

**Limits.** Experimental: no independent security review. A pass says only that
these 13 templates found nothing on these ports at that moment. See
[limitations](LIMITATIONS.md#vulnerability-check-experimental).

## Gitleaks

**What it is.** A secret scanner for source code (MIT).

**Why it is planned.** A key committed to a repository often opens the cloud
account that the other checks assess; `correlate` can link the two.

**State.** The adapter exists and runs offline: no network, the tree read-only,
its own built-in rules only, the repository's ignore settings disregarded, and
secret values never stored. It scans the files as they are, not git history. It
has been tested with stand-in binaries only, so no Gitleaks version has been
approved yet.

**Meanwhile,** run `gitleaks` yourself.

## Nmap

**What it is.** The standard port and service scanner.

**Why it is planned.** To find ports open that should not be.

**State.** Off. Nmap's port scan does not go through a proxy, so inside the
sandbox every port would look closed and an exposed one would pass. It stays off
until there is a way to contain it that gives true results. Nmap's own licence
is also not on InfraGuard's allowed list, which must be settled first.

**Meanwhile,** run `nmap` yourself against systems you are authorized to scan.

## ZAP

**What it is.** OWASP's web application scanner (Apache-2.0).

**Why it is planned.** Passive checks on a running web application.

**State.** Off. Its quick scan attacks the target, which InfraGuard does not do,
and a passive-only invocation has not been built. It is a Java application,
which also does not fit the one-checksummed-binary model yet.

## Subfinder and Amass

**What they are.** Subdomain discovery tools that query public sources.

**Why they are planned.** To find names you own that are missing from your scope.

**State.** The adapters exist; no version has been approved, so they are
`SKIPPED binary_unavailable`.

## Shodan and Censys

These are internet-wide databases queried over their APIs, so there is nothing
to install and no sandbox. A `passive` run **sends your declared domain names to
the provider**, and needs your own account and key.

```yaml
version: 1
project: {name: discovery, environment: production}
scope: {domains: [example.com]}
assessment:
  activity: passive
  network: provider
  modules: [discovery]
passive:
  providers: [shodan]                        # or censys
secrets: {shodan_api_key_env: SHODAN_API_KEY}  # Censys reads INFRAGUARD_CENSYS_TOKEN
```

```bash
export SHODAN_API_KEY=...
infraguard validate --config discovery.yaml
infraguard audit --config discovery.yaml
```

What they report are leads, not confirmed assets or vulnerabilities.

## Not planned

Tools that change data, guess credentials or attack (for example RESTler,
Kiterunner or jwt_tool) are ruled out by the
[safety contract](../design/SAFETY-CONTRACT.md). Only tools under Apache-2.0, MIT, BSD or
ISC licences can be added.

## Adding a scanner

A tool is not supported until all of these are done. Then add its row and section
to this page.

1. **Fit:** read-only, no exploitation or guessing, an allowed licence.
2. **Spike:** run the real binary in the sandbox. Check that it uses the proxy,
   and that a failed connection cannot look like a clean result. Nuclei failed
   both at first.
3. **Fixed command line:** nothing free-form from configuration.
4. **Parser:** unknown, partial or empty output is never `PASS`.
5. **Manifest entry** in `internal/sandbox/manifest.json`: version, platform,
   SHA-256, source, how it was verified, licence, reviewer.
6. **Real end-to-end test** in CI, on every platform it claims.
7. **Docs:** this page, [limitations](LIMITATIONS.md) and the
   [adapter specification](../project/SCANNER-ADAPTER-SPEC.md).

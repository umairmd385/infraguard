# Configuration specification (version 1)
Status: Accepted at M0 (2026-12-04); not yet verified by implementation. Parsing: ADR-0005. Limits: RESOURCE-LIMITS. Fixtures below
become test files at M1-A.

```yaml
version: 1
project: {name: example-audit, environment: production}
scope:
  domains: [example.com]
  cidrs: []
  exclude_domains: []
  exclude_cidrs: []
  repositories: []
  accounts: []
  clusters: []
  hosts: []
  dkim_selectors: {}
assessment:
  activity: baseline            # passive|baseline|active|repository|cloud|kubernetes|host
  network: public               # public|private|provider|offline|cluster|local
  modules: [dns, email, tls, http]
  concurrency: 2
  tcp_per_second: 2
  per_target_tcp_per_second: 1
  http_per_second: 2
  per_target_http_per_second: 1
  dns_per_second: 5
  operation_timeout: 10s
  run_timeout: 15m
  check_timeout: 30s
  dns_timeout: 3s
  retries: 0
  dns_retries: 1
  max_targets: 100
  follow_redirects: false
dns: {resolver: ""}             # "ip" or "ip:port" (default 53); empty = resolv.conf; ADR-0010
passive:
  providers: []                 # explicit consent: subfinder, amass, shodan, censys
infra:
  snapshot_file: ""             # relative path to verified offline JSON snapshot (cloud/kubernetes/host)
  max_snapshot_age: ""          # optional max age (e.g. 6h, up to 720h) against metadata.exported_at
                                # snapshot completeness and metadata.target rules: LIMITATIONS.md
authorization: {grants_file: "", grant_id: ""}
policy:
  fail_on: high                 # info|low|medium|high|critical|never
  fail_on_min_confidence: medium
  min_conclusive_ratio: 0.8     # 0..1
  additional_mandatory_checks: []
reporting: {output_directory: ./reports, formats: [json]}
secrets: {shodan_api_key_env: ""}
```

## Presence and defaults
| Field | Rule |
|---|---|
| `version`, `project.name`, `project.environment`, `scope`, `assessment.activity`, `assessment.network`, `assessment.modules` | Required; no default |
| `grants_file`, `grant_id` | Required together when CAPABILITY-MATRIX needs a grant; otherwise must be empty |
| `passive.providers` | Non-empty for passive; must be empty otherwise |
| Everything else | Optional; the value shown above is the default |

- Explicit `null` is rejected everywhere.
- The YAML timestamp type is accepted only for grant `not_before` and `not_after`.
- An empty list means "none", never "all". `modules: []` is an error.
- At least one in-scope item suited to the activity.
- Unknown keys, modules, activities, providers, formats and enum values are errors.
- Modules must belong to the activity and be implemented in this build.
- `project.name`: `[a-z0-9-]{1,64}`.
- Duplicates after canonicalisation are errors, as is the same item included and excluded.
- CIDRs: no host bits; public ranges no larger than /24 or /120. That is **structural validation of scope** only. The destination policy applies in three further, separate places: the **planner** blocks a public-run range holding any prohibited address; **grant validation** rejects such a range in a public grant; **runtime authorization** judges each address. A public IPv6 range is prohibited if any address in it has an ISATAP interface identifier (bits 64-95 equal to 0000:5efe or 0200:5efe): every range of /64 or shorter, and any longer range whose fixed bits agree with an identifier. A narrow scope CIDR within the /120 limit can therefore still be blocked by the planner (P1-R1, IG-M2-P1R1-L02).
- Durations: Go syntax, positive, within limits.
- Secret references: `[A-Z_][A-Z0-9_]*`; the variable must be non-empty when needed. Errors
  name the variable, never the value. Values are not interpolated into config.
- No keys exist for destructive tests, credential testing or remediation.

## Paths
Relative to the config file's directory. A `..` component is refused; nothing is removed
from a path before inspection; symlinked components are rejected; every parent directory
must satisfy ADR-0012. The same applies to `--config`. `grants_file` and `document` must be regular files
inside the config directory tree. Output directory must not be inside a scanned
repository. Repository containment is enforced at M4 relative to an opened directory.

## Precedence and effective configuration
There are no environment or flag overrides. `--activity` may only assert equality with
the file. `plan` prints the effective configuration: canonical, defaults filled, secret
variable names only. Its digest is recorded in the report.

## Safety of the files
Regular file, link count 1, owned by the user or root, not group/world writable.

## Versions
A missing or unknown `version` is an error. A breaking change increments it and ships a
documented manual migration; files are never rewritten automatically.

## Fixtures (expected results)
| Fixture | Expected |
|---|---|
| Minimal: required fields, one domain, baseline/public | valid |
| `networks: public` (typo) | exit 2, unknown key |
| `concurrency: 0` or `null` | exit 2 |
| Duplicate `scope` key; any anchor or alias; two documents | exit 2 |
| `domains: [Example.com, example.com.]` | exit 2, duplicate |
| `domains: ["2130706433"]` | exit 2 |
| `activity: baseline, network: offline` | exit 2 |
| `baseline/private` without grant | exit 3 |
| Valid grant reference whose window is closed | exit 3 |
| `destructive_tests: false` | exit 2, unknown key |
| `dns.resolver: "169.254.169.254"` or `"168.63.129.16:53"` | exit 2 |
| `dns.resolver: "127.0.0.1:5353"` | valid |
| `dns.resolver: "192.0.2.1:853"` or a hostname | exit 2 |

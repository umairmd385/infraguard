# Configuration specification (version 1)
Status: Accepted at M0 (2026-12-04); implemented. Parsing: ADR-0005. Limits: RESOURCE-LIMITS.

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
  dkim_selectors: {}   # at most 16 per domain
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
  kubernetes_connection_file: "" # optional grant-pinned native connection, exclusive with snapshot_file
  aws_connection_file: ""       # optional grant-pinned native AWS connection, exclusive with snapshot_file
  max_snapshot_age: ""          # optional max age (e.g. 6h, up to 720h) against metadata.exported_at
                                # snapshot completeness and metadata.target rules: LIMITATIONS.md
authorization: {grants_file: "", grant_id: ""}
policy:
  fail_on: high                 # info|low|medium|high|critical|never
  fail_on_min_confidence: medium
  min_conclusive_ratio: 0.8     # 0..1
  additional_mandatory_checks: []
  exceptions_file: ""         # optional; relative path to finding exceptions (below)
reporting: {output_directory: ./reports, formats: [json]}
# reporting.encryption_key_file: optional private key file, outside the report
# directory; encrypts each run's input and evidence files (ADR-0022).
# reporting.key_vault: optional relative private Linux vault directory,
# mutually exclusive with encryption_key_file.
# reporting.confidential: false; requires a key source when true.
secrets: {shodan_api_key_env: ""}
```

`secrets.shodan_api_key_env` names the variable holding the Shodan key. The Censys token is
read from `INFRAGUARD_CENSYS_TOKEN`.

For confidential reporting, choose exactly one of `encryption_key_file` and
`key_vault`. The vault path must be relative to the configuration directory
and separate from the report directory. Confidential reporting refuses
plaintext HTML and passive discovery. See the [vault and recovery guide](../guide/unified-live-and-vault.md).

## Native Kubernetes collection

Set `infra.kubernetes_connection_file` to a relative binding file for one cluster.
The selected Kubernetes grant must include `connection_sha256` matching its
exact bytes and `connection_isolation: application_only`. The private token
file and its digest are part of the binding. Runs without this explicit
acknowledgement are refused.
See [pinned collection](../guide/pinned-kubernetes.md) for the format and limits.

## Native AWS collection

Set `infra.aws_connection_file` to a relative binding file for one account. The
cloud grant must include `connection_sha256` and
`connection_isolation: application_only`. It covers part of the AWS checks; see
[the guide](../guide/pinned-aws.md).

## Infrastructure snapshots

The collectors in `scripts/infra/` write the file named by `infra.snapshot_file` (at most
16 MiB).

| Script | Activity | Sets `metadata.target` from |
|---|---|---|
| `collect-aws.sh` | `cloud` | the AWS caller identity (`INFRAGUARD_AWS_REGIONS` narrows the regions read) |
| `collect-k8s.sh` | `kubernetes` | `INFRAGUARD_CLUSTER` |
| `collect-snapshots.sh` | `host` | `INFRAGUARD_HOST` (`INFRAGUARD_HOST_ROOT` prefixes host paths) |

The `k8s-workloads` module also runs `k8s.admission` and `k8s.identity`, and `k8s-network` also
runs `k8s.exposure`. The `k8s-rbac` module also runs `k8s.escalation`. These need the current collector and
[ClusterRole](../../internal/infra/k8s_readonly_clusterrole.yaml); older snapshots give `UNKNOWN`.

Reason codes: `connector_unavailable` (no file configured), `snapshot_unreadable`,
`snapshot_invalid`, `snapshot_stale`, `snapshot_incomplete`, `snapshot_target_unknown`,
`snapshot_target_mismatch`, `snapshot_copy_failed` (the run folder could not keep its copy).

`collect-k8s.sh` reads pods and the pod templates of Deployments, StatefulSets, DaemonSets,
CronJobs and Jobs, so apply the current ClusterRole. `collect-aws.sh` also needs
`s3:GetAccountPublicAccessBlock` (the published IAM policy); without it each bucket is judged
on its own settings. `collect-snapshots.sh` reads stopped containers too, at most 1000 in all.

## Presence and defaults
| Field | Rule |
|---|---|
| `version`, `project.name`, `project.environment`, `scope`, `assessment.activity`, `assessment.network`, `assessment.modules` | Required; no default |
| `grants_file`, `grant_id` | Required together when CAPABILITY-MATRIX needs a grant; otherwise must be empty |
| `passive.providers` | Non-empty for passive; must be empty otherwise |
| Everything else | Optional; the value shown above is the default |

- Explicit `null` is rejected everywhere.
- The YAML timestamp type is accepted only for the `not_before` and `not_after`
  of grants and finding exceptions.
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
must satisfy ADR-0012. The same applies to `--config`. `grants_file`, `exceptions_file` and every
`document` must be regular files
inside the config directory tree. Output directory must not be inside a scanned
repository. Repository containment is enforced at M4 relative to an opened directory.

## Precedence and effective configuration
There are no environment or flag overrides of the file (`--activity` is not accepted). The one run-time switch, `audit --no-exceptions`, applies no finding exceptions. `plan` prints the effective configuration: canonical, defaults filled, secret
variable names only. Its digest is recorded in the report.

## Safety of the files
Regular file, link count 1, owned by the user or root, not group/world writable.

## Finding exceptions

An exception accepts one exact finding until a date. The finding stays in the report,
marked accepted, and does not count toward `policy.fail_on`.

`policy.exceptions_file` names the file, relative to the config file's directory.

```yaml
version: 1
exceptions:
  - id: EX-2026-001
    fingerprint: "<64 hex, the finding's fingerprint in report.json>"
    activity: kubernetes
    check_id: k8s.workloads
    asset_kind: k8s_cluster
    asset: stage-cluster
    stable_key: "k8s-privileged-pod:kube-system/daemonset/aws-node"
    max_severity: critical
    not_before: 2026-12-22T00:00:00Z
    not_after: 2027-03-22T00:00:00Z
    reason: "EKS VPC CNI requires privileged mode"
    approved_by: "Name, role"
    reference: "TICKET-123"
    document: ./approvals/TICKET-123.pdf
    document_sha256: "<64 lowercase hex>"
    revoked: false
```

`version` (which must be 1) and `exceptions` are required. Every entry field is required
except `revoked` (default `false`).

| Field | Rule |
|---|---|
| `id` | 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit; unique |
| `fingerprint` | Must equal the fingerprint recomputed from the next four fields; unique |
| `activity` | The entry applies only to runs of this activity. A value that matches no run is not an error; the entry is never applied |
| `check_id`, `asset_kind`, `asset`, `stable_key` | Copied from the finding (`check_id`, `asset.kind`, `asset.name`, `stable_key`). Only `aws.`, `k8s.`, `host.`, `dns.`, `email.`, `tls.` and `http.` checks; some keys are refused (LIMITATIONS) |
| `max_severity` | `info`, `low`, `medium`, `high` or `critical`. A finding more severe than this is not accepted |
| `not_before`, `not_after` | UTC whole seconds. `not_after` is later than `not_before` by at most 90 days |
| `reason` | Not empty |
| `approved_by`, `reference` | 1-256 bytes, not blank. Copied, redacted, into the report |
| `document` | Relative to the config file's directory; no `..` |
| `document_sha256` | SHA-256 of that document |

At most 200 entries. One invalid entry rejects the whole file.

A finding is accepted when its fingerprint equals the entry's, its severity is not above
`max_severity`, the run started within `[not_before, not_after)`, the entry is not revoked
and its `activity` is the run's.

The file and documents are read once, at run start, by `validate`, `plan` and `audit`, for
every activity, and are not watched during the run. A named file or document that is
missing, unreadable, unsafe, too large or does not match its digest refuses the run (exit
3); invalid content is exit 2. `validate` and `plan` list revoked, expired and
soon-expiring (14 days) entries as warnings; `audit` does too, and lists each entry that
was not applied to any finding.

`audit --no-exceptions` applies none of them, so every finding counts toward `fail_on`. It
**still validates the file** and the documents, and refuses the run as above if they are
bad.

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

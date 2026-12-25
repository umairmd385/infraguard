# Capability matrix
Status: Accepted at M0 (2026-12-04). Implemented; not qualified (M1-Q). Closed lists: anything not listed is rejected.
**One external scanner runs:** Nuclei on linux/amd64, for `vuln-check` (experimental, not independently reviewed). Every other check that needs a scanner is SKIPPED.

## Activity x network
| Activity | network | Grant | Control proof | Sandbox | Since |
|---|---|---|---|---|---|
| `passive` | `provider` | No; explicit provider consent | No | Yes for binaries; Shodan and Censys are native | M3 |
| `baseline` | `public` | No | No | No | M2 |
| `baseline` | `private` | **Yes**, with CIDRs | No | No | M2 |
| `active` | `public` | Yes | Yes (TXT, names); CIDRs by grant | Yes | M4 |
| `active` | `private` | Yes, with CIDRs | Grant | Yes | M4 |
| `repository` | `offline` | No; declared path | No | Yes, no network | M4 |
| `cloud` | `provider` | Yes (12-digit AWS account IDs) | No | Offline verified snapshot | M7 |
| `kubernetes` | `cluster` | Yes (cluster names) | No | Offline verified snapshot | M8 |
| `host` | `local` | No; declared host names | No | Offline verified snapshot | M9 |

Other combinations are a configuration error. `private` runs accept only addresses inside
the grant's CIDRs; a public answer blocks the target. `public` runs reject private
answers. Passive runs refuse names with special-use suffixes (`.local`, `.internal`,
`.home.arpa`), because querying providers discloses them. Other internal-only names
cannot be recognised and would be disclosed.

## Modules and native operations
| Module | Activity | Operations (netguard) | Ports |
|---|---|---|---|
| `dns` | baseline | DNS types A, AAAA, CNAME, NS, SOA, CAA, DS, DNSKEY, to resolver | resolver only |
| `email` | baseline | DNS types MX, TXT at declared and derived names, to resolver. No SMTP | resolver only |
| `tls` | baseline | resolve; TCP; TLS handshake; no application data | 443 |
| `http` | baseline | resolve; TCP; TLS; one `GET /` per request, body unread | 443 |
| (control proof) | active | DNS TXT at `_infraguard.<name>`; A, AAAA | resolver only |
| `discovery` | passive | HTTPS GET to the Shodan or Censys API; subfinder, amass in the sandbox | 443 |
| `port-scan`, `service-detection`, `vuln-check`, `web-passive` | active | Sandboxed scanner through the egress proxy | the grant's |
| `repo-secrets` | repository | Sandboxed scanner, no network | none |
| `aws-*`, `k8s-*`, `docker-daemon`, `host-*` | cloud, kubernetes, host | Reads an exported snapshot file | none |

The `k8s-rbac` module runs `k8s.rbac` (wildcard rules, cluster-admin, reading Secrets) and
`k8s.escalation` (powers that lead to more permissions, and paths to control of the cluster;
[limits](../reference/LIMITATIONS.md#kubernetes-escalation-k8sescalation)).

Baseline checks are planned for domains only; address ranges have none yet.

Adding a port or method requires a document change and review.

## Grant activity vocabulary
| Value | Allows | Since |
|---|---|---|
| `private-baseline` | The four baseline modules against granted CIDRs | M2 |
| `port-scan-tcp-connect` | TCP connect to the grant's `ports` | M4 |
| `service-detection` | Non-intrusive service identification on those ports | M4 |
| `vuln-check-reviewed` | Hash-pinned Nuclei templates on the granted HTTPS ports (experimental, amd64) | M4 |
| `web-passive-scan` | ZAP passive baseline (no passive-only invocation yet: the check is switched off) | M4 |
| `aws-readonly-audit` | Read-only AWS snapshot evaluation (`aws-iam`, `aws-s3`, `aws-vpc`, `aws-cloudtrail`) | M7 |
| `k8s-readonly-audit` | Read-only Kubernetes snapshot evaluation (`k8s-workloads`, `k8s-rbac`, `k8s-network`) | M8 |

No value permits exploitation, brute force, intrusive or denial-of-service testing.
Values do not imply each other. Active values require a `ports` list of 1 to 1 024 single
ports; ranges are not accepted.

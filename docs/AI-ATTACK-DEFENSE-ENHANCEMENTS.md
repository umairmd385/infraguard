# InfraGuard AI-Era Attack Defense & Correlation Enhancements

**Status:** the four items below are implemented (`internal/report/attackpath.go`,
`infraguard correlate`, `internal/infra`, `internal/output`, `scripts/infra/`), with gaps:
prompt-injection sanitising covers chokepoint titles and asset names and flags keys, but
leaves keys and remediation text as they are. Platform commands are omitted when a
snapshot name is not a plain argument. "Verified" reports for `correlate` means schema-validated, not digest-checked.
No qualification run or independent review is recorded.

## Purpose
Modern attackers combine LLM-assisted reconnaissance, automated exploit chaining, and indirect prompt injection to find and chain weaknesses in minutes rather than days. This document specifies four concrete enhancements to close those gaps across InfraGuard without adding external Go module dependencies (`ADR-0001`) or weakening authorization/sandbox boundaries.

---

## 1. Cross-Layer Attack-Path Correlation (`internal/report/attackpath.go`, `infraguard correlate`)
Previously, `report.Correlate` grouped findings strictly per single asset. Real attackers chain low/medium findings across layers:

1. **Ingress & Edge (`baseline`, `active`, `passive`):** exposed endpoints, missing TLS/HSTS, open service/AI ports.
2. **Credential Exposure (`repository`):** leaked cloud, AI API, or cluster tokens.
3. **Cloud Control Plane (`cloud`):** IMDSv1 SSRF targets, `iam:PassRole` / `AssumeRole` escalation edges, wildcard admins, public S3 policies.
4. **Cluster & Container Runtime (`kubernetes`):** `privileged` pods, `hostPath` mounts, auto-mounted ServiceAccount tokens, writable root filesystems, RBAC `cluster-admin` / `Secrets` access, default-allow namespaces.
5. **Host & Daemon (`host`):** mounted `docker.sock`, unencrypted Docker TCP `:2375`, root/password SSH, weak `sysctl`.

**Design:**
- Add `report.AnalyzeAttackPaths(reports []findings.Report) AttackPathAnalysis` to correlate multiple verified `report.json` files (or a single report) into ranked **Attack Chains** and **Chokepoint Remediations** (the specific findings whose resolution breaks the highest number of multi-hop escalation paths).
- Expose `infraguard correlate --reports FILE[,FILE...] [--format text|json]` (read-only offline command, schema-validated reports only).

---

## 2. Shadow AI Exposure & Cloud/K8s Escalation Posture (`internal/infra/`)
AI workloads frequently expose unauthenticated inference, notebook, vector DB, and orchestration endpoints alongside non-wildcard privilege-escalation edges:

- **AWS (`aws.go`):**
  - Flag public (`0.0.0.0/0`) **AI/ML & vector ports** (`11434` Ollama, `8000` vLLM/Chroma, `8265` Ray Dashboard, `8888` Jupyter, `5000` MLflow, `6333` Qdrant, `19530` Milvus, `7860` Gradio) via `vpc-open-ai-port:<sg>:<port>`.
  - Flag EC2 instances permitting **IMDSv1** (`imdsv1_enabled`) via `aws-ec2-imdsv1-enabled:<instance_id>` (turns SSRF into IAM credential theft).
  - Flag explicit **IAM escalation paths** (`iam_escalation_paths`: e.g., `iam:PassRole`, `iam:CreatePolicyVersion`, `sts:AssumeRole` without `ExternalId`) via `iam-escalation-path:<principal>:<action>`.
- **Kubernetes (`k8s.go`):**
  - Flag `host_path_mounts` (`k8s-hostpath-mount:<ns>/<name>`), `automount_sa_token` (`k8s-sa-token-mounted:<ns>/<name>`), `writable_rootfs` (`k8s-writable-rootfs:<ns>/<name>`), and `exposed_ai_port` (`k8s-exposed-ai-service:<ns>/<name>`).
- **Platform-Specific Fix Hints:** Populate `Finding.Remediation.PlatformSpecific` with concrete Terraform, AWS CLI, `kubectl`, or config snippets alongside prose guidance.

---

## 3. Indirect Prompt-Injection Defense & AI Token Redaction (`internal/output/`)
Attackers can embed instruction-override text inside HTTP headers, DNS TXT records, Kubernetes workload names, or repo comments to manipulate downstream LLM/SOAR triage tools reading security reports.

- **Expanded Token Redaction (`internal/output/output.go`):** Redact modern AI provider tokens (`sk-proj-...`, `sk-ant-...`, `hf_...`) consistently across CLI logs, reports, and evidence.
- **Prompt-Injection Detection & Framing (`internal/output/prompt.go`):**
  - `HasPromptInjection(s string) bool` detects common instruction-override/role-hijack phrases and delimiter markers.
  - `SanitizeUntrusted(s string) (sanitized string, flagged bool)` tags flagged target-sourced strings and neutralizes control-tag boundaries before machine consumption in correlation/attack-path output.

---

## 4. Snapshot Freshness Enforcement & Read-Only Collection (`config`, `infra`, `cli`, `scripts/infra/`)
Static posture snapshots can go stale while temporary misconfigurations go live:

- **Snapshot Metadata & Age Limit:** Optional `metadata.exported_at` (RFC3339) in AWS/K8s/Host snapshot JSON paired with optional `infra.max_snapshot_age` duration in YAML config (`internal/config/config.go`).
- **Fail-Closed Stale Detection (`internal/cli/infra_cmd.go`):** When `infra.max_snapshot_age` is set and `metadata.exported_at` is missing, malformed, in the future beyond clock skew, or older than `max_snapshot_age`, InfraGuard marks checks `SKIPPED snapshot_stale` instead of emitting a false `PASS`.
- **Read-Only Host Collector Helper (`scripts/infra/collect-snapshots.sh`):** Minimal read-only host snapshot exporter matching the published host read-only profile so operators can refresh snapshots cleanly in CI or cron jobs.

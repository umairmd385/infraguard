# Changelog

What changed for someone using InfraGuard. All releases so far are pre-releases.

## Unreleased

### Phase 18A preparation

- Require sealed reports when selecting verified confidential history.
- Refuse vault management on unsupported platforms.
- Prepare the candidate acceptance matrix, deployment and pilot guidance,
  release notes and an explicitly invoked native verification runner.
  Qualification remains pending.

### Final implementation cycle, unverified

- Added explicitly authorized unified audit plans and encrypted assessment exports.
- Integrated a persistent Linux key vault with rotation, recovery and historical reads.
- Extended static Dockerfile handling, Kubernetes effective user checks and
  canonical Python and NuGet advisory comparisons.
- Added protocol check discovery, lifecycle derivation and release scope records.
  Phase 18 and independent acceptance remain pending.

### Development branch, unverified

- Added a bounded local assessment manifest, selected normalized cloud checks,
  static IaC and OCI checks, and expanded stable-release advisory matching.
- Added policy validation, partial control mappings, evidence-linked risk
  inventory, baseline comparison and local report exports.
- Added in-memory storage key rotation and prepared regression and fuzz targets.
- Consolidated verification and release acceptance remain NOT_RUN.

### Security and reliability

- `infraguard rules` now lists every AWS, Kubernetes and host rule, filters by `--provider`, and `rules explain ID` describes one. Its JSON adds `check_id`, `severities` and `states`.
- `reporting.encryption_key_file` makes `audit` encrypt each run's input snapshot and evidence files; `protect open --kind stored` decrypts them. Reports and the ledger stay plaintext.
- `audit` can collect part of an AWS account itself from a grant-pinned connection (`infra.aws_connection_file`): root MFA and keys, internet-facing security groups, EC2 metadata options and CloudTrail. S3 and IAM policies are not read and stay incomplete. Tested against synthetic responses only.
- Native collection sends at most ten requests a second, through the network guard, and refuses a pinned link-local or cloud metadata address.
- Releases require each architecture job and mandatory step of qualification to have succeeded, not only the run.
- The scanner sandbox now marks every inherited descriptor close-on-exec, including those numbered 1024 and above.
- Live scans require explicit collection acknowledgement and target selection. Saved snapshots remain available offline.
- A `Content-Security-Policy` header whose script source is a lone `'` no longer crashes the HTTP header check.
- An unreadable AWS account public-access block no longer produces an unsupported S3 finding.
- Audit anchors can be signed and verified with pinned keys. Release artifacts require publisher signatures and exact-commit qualification in the release workflow.

## 0.1.4 - 2026-12-29

### Added

- `infraguard scan k8s|aws|host`: run the built-in collector and judge the result, with no configuration, approval or record. It can also read a saved snapshot, and `--out` saves reports.
- Scan output grouped by problem, with a shorter cluster view grouped by what could happen.
- Kubernetes escalation check (`k8s.escalation`): exec, impersonation, token minting, role binding and similar powers, and chains through ServiceAccounts to control of the cluster.
- AWS reports name the enabled regions a narrowed collection did not read.
- A ServiceAccount that turns off its token mount is honoured.
- Evidence on every AWS, Kubernetes and host finding: the snapshot item and values it rests on, except when a run passes the evidence limit.
- `audit` keeps a verified copy of the snapshot, `input-snapshot.json`, in the run folder. It is your full inventory, unredacted and unencrypted.
- `scan --out` says what is new, fixed or could not be checked since the last report of the same target saved there.
- Each namespace with a NetworkPolicy is judged for default deny of inbound and outbound traffic, and a cluster with any policy gets a warning that enforcement is not verified.
- Redis, pgAdmin, RedisInsight and Kong admin Services are flagged even with no external route.

### Changed

- Report schema 1.9. Older builds refuse these reports.
- A check keeps up to 2000 findings.
- Collect Kubernetes snapshots again: an older one leaves checks that need the new data `UNKNOWN`, and older builds refuse the new snapshots.
- A cluster can report new findings: a namespace with any NetworkPolicy no longer reads as protected.
- A snapshot with anything after its JSON value is refused.
- Past 32 MiB of evidence in a run, findings are kept without it, counted as omitted, and the run is incomplete.

### Fixed

- A sandboxed tool could fail to start because its memory limit was applied too early.

## 0.1.3 - 2026-12-24

Fixes several results that reported a pass without grounds. Upgrade, then collect your snapshots again.

- Every port open to the internet is recorded; database ports such as 6379, 9200 and 27017 passed before.
- A missing field or unread section is never a pass, and incomplete input exits 4.
- Old snapshots show as incomplete, and runs that passed may now report findings.
- AWS: add `ec2:DescribeNetworkInterfaces` and `s3:GetAccountPublicAccessBlock` to the read-only policy.
- Kubernetes: apply the read-only ClusterRole again.
- `report`, `correlate` and `diff` refuse a changed report and label a copied one.
- Added tab completion, help grouped by task and a user guide.
- Report schema 1.5.

## 0.1.2 - 2026-12-23

- Attack chains claim only what was checked.
- Added a guide to the external scanners.

## 0.1.1 - 2026-12-23

The first release listed here. It includes setting up a first Nuclei web scan in three commands.

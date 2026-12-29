# Changelog

What changed for someone using InfraGuard. All releases so far are pre-releases.

## Unreleased

On `main`, in no release, so installed copies do not have these.

### Added

- `infraguard scan k8s|aws|host`: run the built-in collector and judge the result, with no configuration, approval or record. It can also read a saved snapshot, and `--out` saves reports.
- Scan output grouped by problem, with a shorter cluster view grouped by what could happen.
- Kubernetes escalation check (`k8s.escalation`): exec, impersonation, token minting, role binding and similar powers, and chains through ServiceAccounts to control of the cluster.
- AWS reports name the enabled regions a narrowed collection did not read.
- A ServiceAccount that turns off its token mount is honoured.

### Changed

- Report schema 1.9. Older builds refuse these reports.
- A check keeps up to 2000 findings.
- Collect Kubernetes snapshots again: an older one shows the escalation check as `UNKNOWN`, and older builds refuse the new snapshots.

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

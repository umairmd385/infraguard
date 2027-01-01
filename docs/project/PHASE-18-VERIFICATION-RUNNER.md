# Phase 18B verification runner

Phase 18A prepares this entry point without executing it. Run only after
separate authorization for native qualification. The canonical commit and
fingerprint must match a clean checkout. Use one native Linux host per
architecture. A cross-build cannot replace native results.

## Host preparation

- Linux amd64 or arm64 on native hardware or a same-architecture hardware VM,
  unprivileged user, 4 or more CPUs and at least 8 GiB RAM recommended.
- At least 15 GiB free on the ext4 filesystem used by TMPDIR. Plan 25–30 GiB
  for caches, evidence and mutation worktrees. Check free space and inodes
  separately. The packet script also uses HOME/.cache on ext4.
- Go version exactly as pinned in go.mod, native GOARCH, writable build and
  module caches, verified pinned modules, and a preprovisioned pinned
  govulncheck v1.10.0 tool cache and trusted local vulnerability database.
- Git, Bash, Python 3, jq, findmnt, unshare, ip, tcpdump, timeout and standard
  Linux tools. Provision an isolated Python interpreter with the pinned
  SARIF requirements before running.
- Unprivileged user, mount, PID and network namespaces, packet capture inside
  private namespaces, openat2 and renameat2 support, and ext4 ownership and
  mode semantics. Administrators must review kernel policy and confinement.
  Changes to host controls require separate authorization.

The existing preflight requires 15 GiB. Standard hosted runners may have less
usable free space. Provision a suitably sized native host or an approved
larger hosted runner with an ext4 volume. Check actual available space on the
selected mount. Do not lower the threshold or substitute a cross-compiled
runner. Hosted dispatch and infrastructure provisioning require approval.

## Invocation after authorization

Use a private operator-owned parent outside the checkout. The destination
must not already exist. Paths below are placeholders.

```sh
python3 scripts/qualification/phase18-verify.py \
  --execute --native --candidate FULL_COMMIT_SHA --fingerprint SOURCE_SHA256 \
  --evidence-dir /private/qualification/run-001 \
  --vuln-db /private/vulnerability-db \
  --schema-python /private/sarif-venv/bin/python
```

The runner checks identity and cleanliness, runs preflight and formatting,
then invokes build, vet, the existing full test harness, repeated race tests,
native collection, storage, packet, no-traffic, release-boundary, SARIF,
dependency, vulnerability, mutation and fuzz gates. It uses the existing
qualification scripts and does not dispatch workflows. Some scripts retain
ignored evidence under the checkout. Preserve it with the external evidence
directory. The runner disables Go network module fetching and uses the local
vulnerability database. Provision and independently verify all tool and
database inputs beforehand. Missing tools or caches prevent completion.

The output includes command lines, exit codes, durations, host identity, logs,
and SHA-256 inventory. Treat the output as confidential. Review logs and all
mandatory results. Exit 1 indicates a failed activity and exit 2 indicates
incomplete acceptance, including outstanding independent gates. The runner
never grants production acceptance. An interrupted run may have a partial
summary. Preserve it and investigate before retrying with a new directory.

The existing [hosted workflow](../../.github/workflows/qualify.yml) and
[release gate](../../scripts/release/require-qualification.sh) remain mandatory
for the release process. This runner does not replace their signed or
independently reviewed evidence. Record external decisions in the
[acceptance matrix](PHASE-18A-ACCEPTANCE.md).

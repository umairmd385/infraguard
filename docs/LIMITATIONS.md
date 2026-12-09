# Known limitations and unresolved risks
Status: design stage; nothing is verified by execution.

## By design
- Authorization is attested, not proven. A false declaration or forged document passes.
- DNS results rely on one resolver; no local DNSSEC validation. Pinning is not ownership.
- Handles and the import rule do not stop malicious code in the same process.
- Audit chain does not prevent a full rewrite until external anchoring (M10).
- Reports are not encrypted at rest; deletion is not secure erasure.
- Redaction can miss secrets. Go runtime fatal traces bypass it and may exit 2.
- Revocation takes seconds; sent packets cannot be recalled; a clock wrong at start is
  not detected.
- Rate limits are per process. **Parallel runs against the same target add up.**
- HTTP coverage is `GET /` on 443 only. No SMTP, UDP or other ports natively.
- SSLv2/SSLv3 and full cipher enumeration are not tested.
- DKIM selectors cannot be enumerated; unlisted ones are not checked.
- Passive runs disclose declared names to providers; internal-only names under ordinary
  suffixes are not detected.
- DNS to the resolver is unencrypted and unauthenticated. Hosts whose `resolv.conf`
  names a blocked cloud endpoint (possible on Azure and Compute Engine) are refused.
- No HTTP proxy support. Linux only for audit.
- Native baseline checks send real traffic, which may appear in target logs and alerts.

## M1-A-R1
- Strict directory trust refuses common `0775` and shared-volume layouts (ADR-0012).
- Operator-chosen NAT64 prefixes cannot be recognised in resolver values.
- Redaction is pattern based. URL passwords containing spaces or `/`, and unlabelled
  secrets, are not recognised. An unquoted value is redacted only up to `, ; &` or a quote.
- `doctor` probes a temporary directory, not the report output filesystem (M1-E).
- A failure to write diagnostics alone is not reported separately.
- arm64 runtime and CI results are unqualified until evidence exists.

## M1-B
- Only baseline authorization exists. No live domain-control verification.
- Offline `validate` and `plan` results are point in time and authorize nothing later.
- Change detection latency has no upper bound (ADR-0013); expiry does not depend on it.
- A check blocked in a filesystem read does not return until the read does.
- Coverage covers only selected modules, and mandatory checks of deselected modules do not
  apply. Reports must say so (M1-D, M2).
- Authorization is checked when `Check` or the watcher runs; a file changed and restored
  between two checks is not detected.
- Each check re-reads the files (document up to 10 MiB); cost under load is unmeasured.
- No component yet performs operations: cancellation is tested with stand-in work only.
- The public destination refusals are coarse until M1-C.
- A suspended host is treated as a clock anomaly.
- A clock already wrong when the run starts is not detected.

## Before any public release
Repository files **and history, including pushed commits,** contain machine-specific
security information about a development host, and commit author addresses. Known current
files: `docs/ADR/0012-trusted-input-directories.md`, `docs/M1-A-R1-REPORT.md` (introduced
in pushed history). Keep the repository private until a sanitization plan, covering files
and history, is approved and carried out. Editing the latest version alone is not enough.
No history has been rewritten.

## Not yet decided or proven
- Sandbox mechanism and whether it can be made reliable unprivileged. **Largest risk**:
  M3 and M4 may not be achievable as designed.
- DNS and YAML library choices.
- Numeric limits are estimates until tested.
- Destination lists must be checked against current registries and provider documents.
- Scanner behaviour and licences stated from background knowledge.
- Local toolchain (Go 1.25.6) is likely out of upstream support; confirm before M1-A.
- Name conflicts for "InfraGuard" unchecked.

## Open owner decisions
None open. Approved by the owner 2026-12-04:
| ID | Decision |
|---|---|
| O-1 | Apache-2.0 |
| O-2 | GitHub private vulnerability reporting, before publication |
| O-3 | Temporary module path `example.invalid/infraguard` |
| O-4 | Independent review and owner approval at every milestone; independent human security review before a production-grade public release |
| O-5 | Linux-only external scanner support initially |
| O-6 | Default `fail_on`: `high` |
| O-7 | Linux-only native audit, amd64 and arm64 |
| O-8 | Coverage ratio 0.8 plus mandatory checks |
| O-9 | Keep the unconditional cloud endpoint denylist, including resolvers; revisit at M1-C. Never change system DNS or pick a fallback resolver |

## M1-E
- No command creates a run yet; storage is a library until M1-D.
- The audit chain and evidence digests do not stop a rewrite by someone who can write the
  directory. External anchoring is deferred (M10).
- Process crashes were tested by killing a process; **power loss and device caching were not
  tested**. Disk-full and fsync errors are injected, apart from a file-size-limit write error.
- Reports are not encrypted; removal is not secure erasure.
- The filesystem check accepts the magic value shared by ext2, ext3 and ext4; only ext4 has
  actually been crash-qualified (process-kill tests). Running on ext2 or ext3 is accepted but
  **not** independently qualified.
- The reserved space is a best-effort mechanism, not a guarantee: once released for the final
  writes, another process on the same filesystem can consume it before those writes land.
- A renamed report root keeps receiving the run's files; nothing is redirected.
- Leftover incomplete run directories are never removed automatically.
- Writing evidence costs several fsyncs per item (about 5 ms each here).
- Redaction remains pattern and field-name based.

## M1-C
- `audit` links `netguard` from M1-D step 5; no check is implemented, so it sends nothing.
- Rate and run budgets are per process. Concurrent InfraGuard processes add up. Do not run
  concurrent assessments of one target until a shared control or single-run rule exists.
- Authorization can change between the last check and the system call. Packets already sent
  cannot be recalled.
- Audit records show intent for every action, and an outcome only for each DNS exchange and
  TCP connection. A TLS handshake or HTTP request has no outcome record of its own. A DNS
  answer served from the run's cache still writes a "query" record, without a transport.
- A failed lookup is not pinned: a later check may ask again. A successful answer never changes.
- A CNAME query checks the asked name for conflicting records, not later aliases in the reply.
- The trust store is recorded as "system"; the certificate bundle is not identified.
- Response header names with space before the colon are accepted as written. Header checks
  (M2) must not treat them as the named header.
- Each `Check()` re-reads the authorization files, and an open guard does so every 500 ms.
- The import rule and the unexported test settings are development safeguards, not a sandbox.
- IG-M1C-F01 (low): a handle expiring between checks is refused, but the "expired" refusal
  record and the failed-handle state are not guaranteed. To be fixed before M2.

- IG-M1D-F05 (before M2; corrected on `pre-m2/hardening`, not yet reviewed): `netguard.OpenIn` trusted its caller to pass a context derived from the
  run's. The shipped command does. A future caller passing an unrelated context could cut storage
  cancellation off from expiry or revocation.

# Results, findings, evidence and storage
Status: Accepted at M0 (2026-12-04); implemented. The current report schema is 1.9.

## Check states
| State | Meaning |
|---|---|
| PASS | Ran fully; control satisfied |
| FAIL | Ran fully; control violated |
| WARNING | Ran fully; needs human judgement |
| UNKNOWN | Ran, but evidence cannot decide |
| ERROR | Attempted and broke |
| SKIPPED | Planned, not attempted; reason required |
| NOT_APPLICABLE | Does not apply; reason code required (`no_mx`, `no_https_listener_declared`, `asset_kind`) |

A refused connection is not NOT_APPLICABLE. Run results are the three dimensions of
ADR-0008: execution, outcome, coverage.

## Severity and confidence
Severity `critical, high, medium, low, info` is impact if true. Confidence `high`
(directly observed), `medium` (strong inference), `low` (heuristic). Independent.
FAIL and WARNING create findings.

## TLS protocol results (per version 1.0 to 1.3)
| Result | Meaning | State mapping |
|---|---|---|
| `accepted` | Handshake negotiated that version | by policy: 1.0/1.1 FAIL |
| `rejected_by_server` | Server answered with a protocol-version alert | PASS for 1.0/1.1 |
| `inconclusive` | Other failure, possibly no shared cipher | UNKNOWN |
| `client_cannot_test` | This build cannot offer it (SSLv2/3, some ciphers) | UNKNOWN |

A failed handshake alone never proves the server disabled a version.
Certificates are inspected with verification done explicitly, reporting expiry, name and
trust errors separately; no application data is sent on an unverified connection.

## HTTP observations
One `GET /`, headers only, body unread. Findings state the method, path and status.
Other paths, methods and authenticated behaviour are not covered.

## Finding
```
finding_id, fingerprint, fingerprint_version, check_id, check_version,
asset {kind, name, resolved_ips}, state, severity, confidence, title, impact,
evidence[] {type, data, observed_at, truncated, sha256},
remediation {general, platform_specific[]}, verification, references[],
stable_key, acceptance {exception_id, not_after, approved_by, reference} (optional)
```

## `k8s.escalation` findings
No report field is new. Stable keys:

| Key | Finding |
|---|---|
| `k8s-power-<power>:<binding>:<subject>` | One power a binding gives: `grant`, `impersonate`, `kubelet`, `exec`, `run-workloads`, `mint-tokens`, `approve-certs` or `admission`. In a binding name, the colons around `User`, `Group` or `ServiceAccount` are written `%3A`. |
| `k8s-escalation-path:<subject>` | A path to control of the cluster. `impact` holds its steps, one per line, so it is not part of the fingerprint. |

Severity of a power: `critical` cluster-wide for `grant`, `impersonate` and `kubelet`, `high`
cluster-wide for the others, `medium` in one namespace, one step lower when limited by
`resourceNames`. Paths are `critical` with confidence `medium`.

The snapshot gains `metadata.powers_recorded` and `rbac_bindings[].powers[]` (`power`,
`limited`). Its `power` values are the permissions themselves, so `bind`, `escalate`,
`write-bindings`, `write-roles`, `approve` and `sign` appear there instead of `grant` and
`approve-certs`. Older builds refuse such a snapshot. See
[LIMITATIONS](LIMITATIONS.md#kubernetes-escalation-k8sescalation).

## Fingerprint v1
SHA-256 over the concatenation, each field prefixed by its 4-byte big-endian length, of
UTF-8: `ig-fp-1`, check ID, asset kind, canonical ASCII asset name, check-defined stable
key. Excludes time, IPs, evidence, severity and check version. A check that changes the
meaning of its key takes a new check ID. `diff` refuses to compare different fingerprint
versions. Published test vectors accompany M1-E.

## Report envelope
`schema_version` (major.minor), tool version, run ID, activity, network, config, grant and
document digests, effective policy, resolver, trust store (`trust_store`,
`trust_store_sha256`), platform, start, end,
execution, outcome, coverage with counts and ratio, modules not assessed
(`modules_not_assessed`), omitted counts, every planned check
with state and reason, findings.
Readers reject an unknown major version and never reinterpret an older report as a newer
one. Unknown fields within a major version are ignored only by readers, never by config.

**Schema 1.1** (M2-0 P5) requires `trust_store`, one of `debian-ca-certificates`,
`rhel-ca-trust` or `suse-ca-bundle`, and `trust_store_sha256`, 64 lowercase hex digits:
the SHA-256 of the bundle bytes the run verified against (SAFETY-CONTRACT). A newer minor
version must carry both. A 1.0 report stays readable; it has `trust_store` `system` or
none, may not carry a digest, and identifies no anchors, so a certificate-trust result in
it is not reproducible.

**Schema 1.5** adds `regions` to the `aws.vpc` and `aws.cloudtrail`
checks: the cloud regions the snapshot was collected from (`metadata.regions`). 1.0-1.4
reports are still read; they do not say which regions were read.

1.5 also adds `checks[].role_trust` (`role`, `subjects`, `unevaluated`) for IAM role trust policies and `findings[].service_accounts` for the ServiceAccounts a Kubernetes identity finding concerns.

**Schema 1.9**, the version written now, raises the per-check and asset limit from 200 to
2 000, the per-run limit. It adds no field. 1.0-1.8 reports are still read; older builds
refuse a report with more than 200 findings for one check.

**Schema 1.8** adds `quick_scan`, set on the reports of
`scan`. Nobody approved such a run and no audit ledger records it: it has no `trust_store`,
grant, `config` digest or `audit_head`, `digests` holds `snapshot` alone, and activity and
network are `kubernetes`/`cluster`, `cloud`/`provider` or `host`/`local`. A report with
`quick_scan` and a schema below 1.8 is refused. Every other report still needs what it did.

**Schema 1.7** adds the `snapshot_item` evidence type: what a snapshot says at `pointer`, which
it must carry. See [Snapshot evidence](#snapshot-evidence). It does not show that the provider
said it.

**Schema 1.6** adds `checks[].regions_excluded`: the enabled regions a narrowed AWS collection did not read (`unlisted` when they could not be named).

1.5 reports of `cloud`, `kubernetes` and `host` runs also carry `digests.snapshot`: the
SHA-256 of the snapshot file's bytes exactly as the run read them, including a snapshot it
then rejected as invalid or stale. It is absent when no snapshot was read. Reports without
it stay valid. It identifies the input; it does not show who produced it.

**Schema 1.4** adds finding exceptions (CONFIG-SPECIFICATION).
An accepted finding stays in `findings[]` with its check's `FAIL` or `WARNING` state, and
gains `acceptance`: `exception_id`, `not_after` (RFC 3339), `approved_by` and `reference`.
It carries no `evidence`. `digests.exceptions` is the SHA-256 of the exceptions file; it is
present whenever a file is configured, even if nothing was accepted or
`--no-exceptions` was used. `outcome` is still `findings` when every finding is accepted.
The limits per check and asset (200 until 1.9, now 2 000) and of 2 000 per run count unaccepted findings only; a
report holds at most 200 accepted ones besides. Validation refuses an `acceptance` with a
malformed `exception_id` or `not_after`, or without `digests.exceptions`. Each exception
that accepted a finding is written to the audit ledger before the report is published, as
an `exception` record: `exception_id`, `fingerprint`, `document_sha256`, `not_after`
(see LIMITATIONS for aborted runs). 1.0-1.3 reports are still read. A reader that ignores
`acceptance` sees a live finding; a build that writes 1.3 also refuses a report with more
than 200 findings for one check.

**`diff`.** An accepted finding is compared by fingerprint like any other, so accepting it
does not make it fixed. A new finding that is accepted is not a regression. A finding that
was accepted before and is not now (`acceptance_lapsed`) is one, and `diff` exits 5. The
summary adds `accepted` (current findings) and `lapsed`; text and HTML mark both. So
comparing a normal run with a later `--no-exceptions` run reports every acceptance as
lapsed.

**`diff` and regions.** A finding of `aws.vpc` or `aws.cloudtrail` that is missing from the
current report is `indeterminate`, not fixed, when the current run did not read every region
the previous one did (`region_coverage_reduced`), or when either report does not list its
regions (`region_coverage_unknown`: a report before 1.5, or a snapshot without them).

**`report`, `correlate`.** HTML lists accepted findings in a separate "Accepted" section,
outside the remediation order; they still count as open prerequisites of live findings on
the same asset. `correlate` keeps them in attack chains, marked (`accepted_finding_ids`,
and `accepted` on a chokepoint). When input reports disagree about one finding, the
unaccepted copy wins.

**Schema 1.3** raises the per-check limit from 20 to 200 and adds `omitted.by_check`
(`check_id`, `severity`, `count`), so what was left out is stated. 1.3 is no longer written. Older builds may refuse a 1.3 report holding more than 20 findings
for one check.

**Schema 1.2** (M2-0 P9) adds to each check `completeness` (`complete` or `partial`),
`sampling`, `endpoint_coverage` (`sampled`, `unverified`, or `all`) and
`observations[] {id, status, reason}`, status `observed`, `reported`, `incomplete` or
`untested` (`docs/design/RESULT-CONTRACT.md`).
Validation requires them for PASS, FAIL, WARNING and UNKNOWN and forbids them otherwise;
refuses duplicates, unlisted values, a `complete` result with a `reported` member, an
execution `complete` beside a partial check, a partial PASS and a FAIL or WARNING without a
finding (unless findings were omitted); counts only complete results as conclusive; and
accepts a NOT_APPLICABLE reason only for the checks it applies to. 1.0 and 1.1 reports
stay readable under their own rules, may not carry these fields and are given none.
`all` (P11) is valid only for a complete, unsampled result with nothing untested; a 1.2
reader built before P11 refuses it. P9-R1 tightened 1.2 before any check existed; a 1.2 report holding verdicts from the
unaccepted P9 candidate would be refused. A 1.1 reader recounts coverage by state, so it **refuses** a 1.2
report holding a partial FAIL or WARNING (it would count it), and one using a
new non-applicability reason.

## What a report establishes (IG-M2-F0-H02)
Four different things, not to be confused:
1. **Structural validity**: `Validate` and `Decode` accept it. The fields are consistent
   with each other and within the limits. This is all that ordinary validation shows. It is
   not proof that any observation occurred, and `endpoint_coverage: all` is structurally
   compatible with, not evidence of, a complete survey.
2. **Runtime verification**: when the report was made, the supervisor held the guard's
   evidence for each `observed` member and, for `all`, the guard's own list of endpoints.
   The report records the conclusion, not the evidence.
3. **Provenance**: which attempt produced an answer is not in the report; the ledger names
   questions, not attempts (IG-M2-P10-L02).
4. **Independent verification** of a published report would need the evidence itself
   (ledger and, later, per-member evidence), re-checked by someone else. It does not exist
   yet; the audit ledger's hash chain shows only that records were not edited in part.
Language about a report says "the supervisor concluded", never "verified" or "proved".
No schema change is made for this.

**Reading a published report.** `report`, `correlate` and `diff` check a report that sits
in a run folder (a directory named by a run ID) against that folder's audit ledger, as
`history` does, and refuse it on any mismatch. A report anywhere else, such as a copy, gets
the structural validation of point 1 only and is labelled unverified input. The ledger is
an unkeyed hash chain: whoever can rewrite the run folder can rewrite both.
`report.html` is bound to nothing; regenerate it from `report.json`.

## Evidence and redaction
Capture named fields only: selected headers, cookie names and attributes (never values),
public certificate fields, DNS records. No bodies; URL queries and userinfo removed.
Pattern redaction is a second layer and cannot catch every secret. No switch.
Temporaries live only inside the run directory with the same permissions.

## Snapshot evidence
The findings of `cloud`, `kubernetes` and `host` audits and of `scan` carry `snapshot_item`
evidence. Accepted findings carry none. It is embedded in `report.json`; no
`evidence-NNNNNN.json` file is written for it. It is not part of the fingerprint.

An item holds `input` (the SHA-256 of the snapshot, as in `digests.snapshot`), `pointer` (a
JSON Pointer, RFC 6901, into the snapshot) and the fields the rule read there, under their
snapshot names, as strings. A field the snapshot does not have there is left out.
`observed_at` is `metadata.exported_at`, or the zero time when that is absent or unreadable
(or in UTC outside the years 0 to 9999).
A finding has at most 8 items. A record over 8 KiB has its longest values cut and
`truncated` set, so a long port or range list can lack the entry the finding is about. A
finding whose evidence cannot be captured is kept without it, and the audit or `scan` then
ends with an internal error.

Snapshot evidence never costs a finding: one whose items would pass the 32 MiB of evidence per
run is kept without any of them, and they are counted in `omitted.evidence`. The run is then
`incomplete`. A finding with evidence of another type is omitted whole, as before, and counted
in `omitted.findings`.

| Value | Format |
|---|---|
| lists | comma-joined |
| `port_ranges` | `protocol:from-to` |
| `powers` | `name`, or `name:limited` |
| `listeners` | `protocol:port:name` |
| `parents`, `backends` | `[namespace/]name[#section][@port]` |
| `annotation.<name>` | that annotation's value |
| `annotation.alb`, `annotation.nginx` | `true` when some ALB or NGINX annotation is present; not a copied value |
| `count` | `cloudtrail-not-multiregion`: trails in the list. Gateway (routes without a redirect) and IRSA (ServiceAccounts): the other items, set only when not all fit. Escalation path: all its items, set only when not all fit |

An escalation path's evidence does not show that the account it reaches exists when that
account is a namespace's default or is known only from another binding.

## Storage
ADR-0007. `<output>/<run-id>/report.json` exists only when fully published. No encryption
at rest. A directory without it is an incomplete run; tools must not treat it as success.

**One run per report directory** (M2-0 P6). Before a run creates anything, it takes an
exclusive, non-blocking `flock` on the verified report directory itself and holds it until
its storage is closed, publication included. A second run on that directory is refused
before any assessment traffic. There is no lock file; the kernel releases the lock when
the process ends, however it ends. Any locking failure refuses the run. Reading a
published run (`Inspect`) takes no lock. This is not a global limit: runs with different
report directories proceed in parallel, and per-target rate and connection budgets are
not shared between processes (a production gate, D-M2-6).

## Audit log
One per run, JSON lines: start and end, operator account, digests, authorization
decisions, handles issued, blocked destinations, each query and connection, cancellations,
subprocess argv (redacted) and binary digest. Each line hashes the previous one. The
final hash and report digest are printed to stderr so CI logs hold an external copy.
This detects partial edits; it does not prevent a rewrite (external anchoring:
`infraguard anchor`).

A `subprocess` record is written before each scanner starts; if it cannot be written, the
scanner does not start. It holds the check ID, tool, manifest SHA-256, argument count, the
arguments as a JSON list (cut at the ledger's value limit) and the SHA-256 of the whole list,
but no environment names or values. The shipped manifest is empty, so this build writes none.

## Implementation at M1-E
Packages `findings`, `audit`, `store`. Examples (illustrative, not results):
[report](../examples/report.json), [audit ledger](../examples/audit.jsonl),
[evidence](../examples/evidence-000001.json).

**Run directory:** `<root>/<run-id>/` holding `audit.jsonl`, `evidence-NNNNNN.json` and, once
published, `report.json`. Each evidence file is written when collected, recorded in the
ledger by digest, and also embedded in its finding.

A `cloud`, `kubernetes` or `host` audit also keeps `input-snapshot.json`: the bytes of the
snapshot exactly as read, mode 0600, not redacted, recorded in the ledger as an `input`
record (`file`, `sha256`). It is kept only when it parses as a snapshot of that kind, and is
kept when the snapshot is then found stale or for another target. A run that cannot keep it
ends its checks in `ERROR snapshot_copy_failed`, or `ERROR cancelled` if the run was already
stopped. `scan` keeps no copy.

**Complete** means all of: readable `report.json`; ledger chain valid; ledger holds the
report digest and a later `run-end` with the same digest; report and ledger carry the same
run ID and the report's audit head is in the chain; every recorded evidence file matches, and
so does a recorded `input-snapshot.json`, whose digest must also equal `digests.snapshot`.
A file the ledger did not record is ignored.
Anything else is incomplete. Complete does not mean successful: success also needs
`execution: complete`.

**Report validation** refuses summaries that claim more than the checks show (complete with
errors, skips or omissions; `no_findings` without sufficient coverage; coverage figures that
do not match the checks).

**Limits** enforced: observation 8 KiB (longest values shortened and marked), evidence
32 MiB per run, in files and embedded; 2 000 unaccepted findings per check and asset, 2 000
per run, plus 200 accepted per run;
report 64 MiB (otherwise a summary marked incomplete); audit 64 MiB with space kept for
final records; record 16 KiB; 600 MiB free at start. The 512 MiB disk budget cannot be
reached by the parts above, whose ceilings sum to less.

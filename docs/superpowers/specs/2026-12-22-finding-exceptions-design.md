# Expiring finding exceptions: design

Status: approved 2026-12-22; implemented (report schema 1.4). Plan: ../plans/2026-12-22-finding-exceptions.md

## Intent

Some findings are known and accepted. On EKS, `aws-node`, `ebs-csi-node` and `kube-proxy`
run privileged or with host networking by design, so a `kubernetes` audit exits 5 on every
run. A gate that always fails gets ignored. An exception lets an operator accept one
finding, for a limited time, with a named approval, so that the gate fails only on what is
new.

An accepted finding is **never hidden**. It stays in the report, marked accepted.

## Goals

- Accept one exact finding until a date, with who approved it and why.
- Fail again when the exception expires or is revoked, or the finding gets more severe.
- Accepted findings never push unaccepted ones out of a report.
- The report shows which exceptions were applied and which file they came from.

## Non-goals

- No wildcards, patterns, or "accept this whole check, namespace or asset".
- No exceptions for checks whose keys are too coarse in the first version (below).
- No permanent exceptions.
- No command that writes approvals. InfraGuard reads them; people write them.
- No change to what a check concludes. A check with accepted failures is still `FAIL`.

## File and configuration

```yaml
# policy section of the run configuration
policy:
  exceptions_file: exceptions.yaml   # optional; relative to the config file
```

```yaml
version: 1
exceptions:
  - id: EX-2026-001
    fingerprint: "<64 hex, copied from report.json>"
    activity: kubernetes               # the run activity this entry applies to
    check_id: k8s.workloads            # these four are copied from the finding
    asset_kind: k8s_cluster
    asset: stage-cluster
    stable_key: "k8s-privileged-pod:kube-system/daemonset/aws-node"
    max_severity: critical
    not_before: 2026-12-22T00:00:00Z
    not_after:  2027-03-22T00:00:00Z
    reason: "EKS VPC CNI requires privileged mode"
    approved_by: "Name, role"
    reference: "TICKET-123"
    document: ./approvals/TICKET-123.pdf
    document_sha256: "<hex>"
    revoked: false
```

Rules, all checked by `validate`; one bad entry rejects the file (as for grants):

- The same safe-read rules as `grants.yaml`: strict keys, UTC whole-second times, and the
  document digest must match.
- `check_id`, `asset_kind`, `asset` and `stable_key` are recomputed into the fingerprint and
  must equal `fingerprint`. A hand-edited entry cannot accept something other than what it
  shows.
- `not_after` is after `not_before` and at most **90 days** later.
- At most **200** entries; no duplicate `id` or `fingerprint`.

## What can be excepted

Allowed: the cloud, cluster, host, DNS, email, TLS and HTTP checks.

Refused by `validate`, because one key would cover more than one problem:

- `active.*`: a template or plugin ID with no port or URL, so a new endpoint would be
  accepted silently.
- `repo.secrets`: rule, file and line, so a new secret on the same line would be accepted.
- Any "scan was partial or limited" warning, which is keyed by its reason only.
- `passive.*`. Only `aws.`, `k8s.`, `host.`, `dns.`, `email.`, `tls.` and `http.` checks are
  eligible.
- Findings that list several items under one stable key, so that accepting one would accept
  items added later: `cookie-no-secure`, `cookie-no-httponly`, `cookie-no-samesite`,
  `csp-unsafe`, `disclosure-server-version`, `disclosure-debug`, `spf-broad-range`,
  `mx-target-is-ip`, `caa-unknown-critical`, `soa-timers` (with or without a `#` or `:`
  suffix).

## Matching

A finding is accepted when all of these hold:

1. its fingerprint equals the entry's;
2. its severity is not above `max_severity`;
3. run start is within `[not_before, not_after)`;
4. the entry is not revoked and its `activity` is the run's.

The file and documents are read once, at run start, for every activity (grants are only read
for runs that need one, so this is a separate loader). They are **not** re-read during the
run: an edit or revocation made mid-run, or an expiry crossed mid-run, applies from the next
run. Watching them would re-hash up to 200 documents about every second.

`audit --no-exceptions` applies none of them, for a periodic run that fails on everything. The
file is still loaded and validated.

## Where it applies

Matching happens in `findings.Collector`. Every place that builds one needs the exception
set: the supervisor's run collector **and** its per-check trial collector, and the active,
repository, passive and cloud/cluster/host paths.

Limits are separate for accepted and unaccepted findings, so one can never crowd out the
other:

| Limit | Unaccepted | Accepted |
|---|---|---|
| Per check and asset | 200 | bounded by the file |
| Per run | 2,000 | 200 (the file limit) |
| Evidence bytes | 32 MiB, as now | none kept |

The repository and active parsers currently stop at 200 before the collector sees anything.
They are excluded from exceptions, so they stay as they are. Any check that gains
eligibility later must drop such an early stop first.

## Report (schema 1.4)

The finding stays in `findings[]` and gains an optional object:

```json
"acceptance": {"exception_id": "EX-2026-001", "not_after": "2027-03-22T00:00:00Z",
               "approved_by": "Name, role", "reference": "TICKET-123"}
```

`digests.exceptions` records the file's SHA-256. Each applied exception is written to the
audit ledger with its document digest, as a new ledger record type. `Validate` changes too:
it counts only unaccepted findings against 200, and refuses a malformed `acceptance` object
or one without `digests.exceptions`.

Keeping accepted findings in the same list is deliberate. A consumer that does not know
about `acceptance` treats the finding as live, so it errs on the side of failing. (A 1.3
build refuses a report with more than 200 findings for one check, which also fails.) A separate
list would instead make `diff` report an accepted finding as **fixed** and drop it from
attack chains.

## Effect on each command

| Where | Behaviour |
|---|---|
| Exit code | Accepted findings do not count toward `fail_on`. Everything else is unchanged: incomplete is still 4, low coverage still 7. Acceptance is set on the in-memory findings the exit code reads, not only the published copy. |
| `audit` output | `accepted: N`, and a warning line for each exception expiring within 14 days. |
| `validate`, `plan` | List expired, revoked and soon-expiring entries. Expired entries are a warning, not an error. |
| `report` HTML | A separate "Accepted" section with approver and expiry; excluded from the remediation order. |
| `diff` | A new finding that is accepted is not a regression. A finding whose acceptance lapsed **is** one (exit 5). Text and HTML show both. |
| `correlate` | Accepted findings still take part in attack chains and are labelled. When input reports disagree about one finding, the unaccepted copy wins. |

`outcome` stays `findings` when the only findings are accepted ones: the report must not say
`no_findings`.

## Errors

- File named but missing, unreadable, unsafe or invalid: refuse to run (exit 2 or 3, matching
  how a bad grants file behaves). Never continue without it silently.
- An entry that matches nothing: listed in the output as unused. Not an error.

## Limits of this design

- An exception covers the finding, not the object's contents. A second privileged container
  added to an accepted DaemonSet stays accepted. So does a bound role that gains wider secret
  access, while it stays in the same category.
- The document digest is not tied to the fingerprint: one approval file can back every entry.
- Like grants, an exception proves that a matching document exists, not who wrote it. Anyone
  who can edit the configuration directory can accept a finding. In CI, protect both files
  with code review.
- `tls.certificate` keys are one per host and problem across addresses, so an accepted
  certificate problem also covers a new one of that kind on another address.
- An acceptance in an aborted run's report may have no ledger record.
- `--no-exceptions` is not recorded in the report or the ledger.
- Fingerprints depend on stable keys. The CronJob name rule is a naming heuristic.
- If a key changes in a later release, the exception stops matching and the finding fails
  again. That is the safe direction.

## Testing

Each rule above gets a failing test first. In particular: expired, not-yet-valid, revoked,
severity raised, tampered `stable_key`, excluded check, wrong activity, and over-long window are all refused or not applied;
accepted findings cannot crowd out a new critical one; an older-schema consumer sees the
finding as live; `diff` never reports an accepted finding as fixed.

## Calls made in this draft (change any of them)

1. 90-day maximum lifetime (private-baseline grants use the same).
2. An approval document and digest are required, as for grants. This is the heaviest part
   to operate; the lighter option is `approved_by` plus `reference` only.
3. `critical` findings may be accepted, because the motivating EKS cases are critical.
4. No `exceptions` subcommand. Entries are copied by hand from `report.json`.
5. A lapsed acceptance fails `diff`; a new accepted finding does not.
6. Each entry is bound to an activity, not to a grant.
7. `audit --no-exceptions` is included.
8. Active and repository-secret findings cannot be excepted yet.

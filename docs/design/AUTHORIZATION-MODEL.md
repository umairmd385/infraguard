# Authorization and asset lifecycle
Status: Accepted at M0 (2026-12-04). Implemented (see the end of this page); not qualified (M1-Q) and not externally reviewed. Activities, modules and grant values: CAPABILITY-MATRIX.

## Scope rules
- Exact hostnames and CIDRs. Exclusions always win, including excluded CIDRs that an
  in-scope name resolves into.
- Declaring a name permits public baseline checks against what it resolves to, subject
  to the destination policy. It grants nothing for other names on those addresses.
- Resolution never establishes ownership.

## Control verification (active, public)
TXT at `_infraguard.<name>` containing `infraguard-verify=<token>`; the random token is in
the grant. Checked live at run start for each exact name. Absence or failure blocks.
It shows someone could edit DNS. It does **not** authorize the addresses, shared hosting,
CDN, load balancer or SaaS provider behind the name. It relies on the resolver (ADR-0010).
CIDRs cannot be verified this way and rely on the grant.

## Grant record
```yaml
version: 1
grants:
  - id: GR-2026-001
    activity: active              # active | baseline (private) | cloud | kubernetes
    network: public               # public | private | provider (cloud) | cluster (kubernetes)
    assets: [api.example.com]
    cidrs: [192.0.2.10/32]        # documentation address
    ports: [443]
    activities: [port-scan-tcp-connect]
    verification_token: "<random>"
    not_before: 2026-12-10T18:00:00Z
    not_after:  2026-12-10T22:00:00Z
    approved_by: "Name, role"
    reference: "TICKET-123"
    document: ./approvals/TICKET-123.pdf
    document_sha256: "<hex>"
    # Optional for Kubernetes native collection only
    # connection_sha256: "<binding file SHA-256>"
    # connection_isolation: application_only
    provider_terms_acknowledged: true
    revoked: false
```
- Times: RFC 3339 UTC with `Z`, whole seconds; `not_after` later than `not_before`;
  window at most 7 days for active, 90 days for the others.
- Active network activity needs addresses in `cidrs`; every resolved address must fall
  inside them. A grant with names only permits no active traffic.
- Run activity, network, assets and requested activities must all be subsets of the one
  selected grant (`authorization.grant_id`). Duplicate IDs are rejected; no merging.
- Digest mismatch of `document` is exit 3. The tool cannot judge whether the document or
  approver is genuine, and CDN-range warnings prove nothing by their absence.

## Execution binding (ADR-0006)
Every run builds an immutable Snapshot (baseline runs too, without a grant). Every
operation and subprocess is bound to it. Change, removal, revocation, expiry or clock
anomaly cancels operations **already running**, not only new ones. A new run is required.

## Asset lifecycle
```
discovered -> pending_review -> authorized
authorized -> expired | revoked
any state  -> excluded
expired | revoked | excluded -> pending_review   (human action)
```
Only a human edit of config or grants gives authority. Assessment is history (run ID, time, activity,
coverage), not a state. Discovery appends `discovered` entries with source and first-seen
with atomic replacement, under the lock an audit holds on its report directory. A DNS change does not change state but is
recorded; active grants still require addresses inside granted ranges.

**The inventory is entirely advisory.** These states are labels for human review; the tool
itself only ever writes `discovered`, and tracks no transitions. No
authorization decision reads the inventory: an entry marked `authorized` permits nothing,
and one marked `excluded`, `expired` or `revoked` blocks nothing. To exclude an asset, use
`scope.exclude_domains` or `exclude_cidrs` or remove it from scope; to revoke or expire
permission, change the grant. Both are watched during a run (ADR-0006).

## Implementation
All seven activities can be authorized. A grant is required for private baseline, active,
cloud and Kubernetes; passive, repository and host rest on the declared scope. Control
verification (TXT) runs once per target at the start of an active public audit, before any
scanner; `validate` and `plan` do not perform it.
Of the active activities only `vuln-check-reviewed` has a scanner (experimental, amd64; see the
[web scan guide](../guide/web-scan.md)).

**Lifecycle** (ADR-0013; replaces the earlier Snapshot and Guard pair).
```
authz.Open(ctx, path, clock)
  read config once -> public: scope only | private: grants file, one grant, document
  final re-check: clock, expiry, every digest, clock        (refusal: exit 3)
  -> Run  (private content, one clock, one context, new run ID)
       Check() before each operation and before using its result
       Watch(): starts a check every second and at expiry
       (an audit uses the guard's watcher instead: a check every 500 ms)
       ends: expired | changed | clock | cancelled | internal | parent
       ended: permits nothing, never restarts; Open again
```
Permission methods consult whether the run has ended but do not re-read files: call
`Check`. `ScopePermitsDestination` applies exclusions, the destination policy and the grant.
Offline `validate` and `plan` describe one point in time. In-process code is not a
security boundary (ADR-0011).

**Failures.** Invalid grants file content: exit 2. Authorization not established (file
missing or unsafe, unknown id, not yet valid, expired, revoked, not covering scope,
document missing or altered): exit 3. One grant is considered, never merged; each run CIDR
must lie inside one grant CIDR; every scope domain must be listed.

**Grant fields.** `not_before` and `not_after`: `YYYY-MM-DDTHH:MM:SSZ`, quoted or not.
`cidrs` required and `assets` may be empty for baseline and active; cloud and Kubernetes
need `assets` and no `cidrs`. `ports` only for active, a list of 1 to 1024 integers. `verification_token` only for active public. Example:
[configs/private-baseline](../../configs/private-baseline).

# ADR-0006: Immutable run snapshot, cancel on any change
Status: Accepted at M0 (2026-12-04). Resolves M0-B01.
Note (2026-12-22): pinned addresses are held by netguard for the run, not in the snapshot. Finding exceptions are read once and not watched.

**Decision.**
- Config, grants file and approval document are each read **once** into memory, hashed,
  and the parsed bytes are the hashed bytes. They form an immutable `Snapshot`: run ID,
  digests, activity, network, one grant ID, activities, hostnames, CIDRs, ports,
  `not_before`, `not_after`. Resolved addresses are added once per target and then
  frozen; a later DNS answer never adds a destination.
- The inventory is not an input: it is neither in the Snapshot nor watched, because no
  authorization decision reads it (AUTHORIZATION-MODEL).
- One grant per run, named by `authorization.grant_id`. Grants are never merged.
  Duplicate IDs are rejected.
- A watcher re-reads the three files every second. Any digest change, removal,
  unreadable file or `revoked: true` cancels the whole run. A grant added or widened
  mid-run therefore also cancels.
- Expiry is a monotonic deadline computed at start from `not_after`, combined with a
  wall-clock check before each operation. If wall time moves back, or drifts from
  monotonic time, by more than 5 s, the run is cancelled.
- The expiry deadline is the parent of every operation's context. It does not wait for
  the operation or check timeout.
- On cancel, whether from expiry, revocation, change, clock anomaly or signal: no new
  operations; in-flight DNS queries, connects, TLS handshakes and reads are interrupted
  and native sockets closed within 1 s; results arriving afterwards are discarded; sandbox process tree
  killed within 5 s of detection. Run is `aborted`; unfinished checks are SKIPPED.

**Alternatives.** Put the inventory in the Snapshot and watcher: makes mutable discovery
data part of the security boundary. Re-evaluate meaning on change and continue if still permitted: more
code, and mistakes fail open. Check only between stages (v1): leaves scanners running.
Merge overlapping grants: can combine into permission nobody approved. Signed grants:
deferred (ADR-0004).

**Residual risk.** Packets already sent cannot be recalled. Revocation takes up to a few
seconds. A clock already wrong at start is not detected. Editing a file for an unrelated
reason stops the run.

**Amendment (M1-B-R1).** The snapshot is internal to one `Run` object: ADR-0013. "On
cancel ... within 1 s" is a target for native sockets at M1-C; change detection latency
has no claimed bound (ADR-0013).

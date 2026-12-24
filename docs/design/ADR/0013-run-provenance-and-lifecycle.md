# ADR-0013: One run object that loads its own configuration
Status: Accepted by the owner 2026-12-04. Resolves M1B-B01, B02, H01. Amends ADR-0006.
Note (2026-12-22): during an audit the guard's own watcher starts a check every 500 ms; `Run.Watch` is not used by the shipped commands.

**Decision.**
- `authz.Open(ctx, path, clock)` is the only way to obtain authorization. It reads and
  validates the file itself. No exported function in `authz` accepts a configuration.
- The result, `Run`, holds the private snapshot, the one clock it was judged by and the
  context. There is no separate snapshot or guard to mix or reuse. A run has exactly one
  lifecycle: once ended it permits nothing and cannot restart; open a new run (new ID).
- `Open` finishes with a full re-check (clock, expiry, digest of every file, clock again).
  Success describes that moment only.
- `Settings()` returns a deep copy of the validated configuration, so planner limits,
  policy, resolver and authorization come from the same bytes.
- Permission methods and target lists are false or empty after the run ends. Records
  (ID, digests, grant ID, modules, exclusions) stay readable and grant nothing.

**Pointer use.** `Run` is used as the `*Run` returned by `Open`. A copied value is the same
lifecycle (shared content, context and lock), tested in `TestCopiedRunValueSharesOneLifecycle`.

**Command output.** `validate` and `plan` produce their whole output, then run a final
`Check`, and release it only on success; otherwise nothing is printed and the exit code is
3. The result still describes a point in time.

**Alternatives.** Opaque validated configuration object (option A): keeps two objects and
needs accessors for every setting in `config`. Keeping snapshot and guard with an identity
check: more states to get wrong. Option B with one object was the smaller change.

**Trade-offs.** `authz` now depends on loading, so callers cannot authorize a
configuration built in memory; tests of rules unreachable from a file use a private
function. Rules for the current activity are still checked when `Config` is parsed.

**Not a security boundary.** In-process Go code can still use reflection or `unsafe`
(ADR-0011). `config.Load` remains public; its result authorizes nothing.

## Watcher timing (M1B-H02)
| Term | Meaning |
|---|---|
| Polling interval | A check starts about every second, and at the expiry instant |
| Detection latency | Interval plus scheduling, waiting for any check in progress, and reading and hashing every file (up to about 10.5 MiB). **No upper bound is claimed** |
| Expiry | A separate timer cancels the context; it does not depend on a check |
| Cancel, parent cancel | Immediate; neither waits for a check, and callers waiting for one return |
| Blocked read | The one goroutine inside the read returns only when the read does |

Assumes a local filesystem that answers reads promptly. Overhead and real cancellation
latency are acceptance items for M1-D.

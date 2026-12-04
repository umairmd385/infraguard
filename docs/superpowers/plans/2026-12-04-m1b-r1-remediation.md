# M1-B-R1 remediation plan

> **For agentic workers:** executed inline (superpowers:executing-plans) with
> superpowers:test-driven-development and verification-before-completion.

**Goal:** close M1B-B01, B02, H01; disposition H02, M01, M02. No redesign, no M1-E.
**Baseline:** `37a84d6` (code), `df93b21` (package). Evidence: `evidence/m1-b-r1/`.
**Reproduced on the baseline** before any change: `red/baseline-reproduction.log`.

## Design
- `authz.Open(ctx, path, clock) (*Run, error)` is the only way to obtain authorization. It
  loads the file itself (option B). No exported function in `authz` accepts a `Config`.
- `Run` is the single lifecycle object: private snapshot, bound clock, context. `Snapshot`,
  `Authorize`, `Guard`, `NewGuard` are removed.
- `Open` ends with a full re-check (clock, expiry, every file digest, clock again).
- Scope queries and target lists deny or are empty once the run has ended.
- `Run.Settings()` returns a deep copy of the validated configuration; `planner.Build`
  takes only the `Run`.
- Waiting for a check never outlasts cancellation.
- `validate` and `plan` state which modules are not covered.

## Tasks
| # | Failing tests | Change |
|---|---|---|
| 1 | provenance API check; settings copies; forged and substituted values | `config.Clone`, `authz.Open`, `Run` |
| 2 | one clock; no restart; zero run; ended run denies | `run.go` |
| 3 | expiry, file change, clock anomaly during `Open` | final check, post-read hook |
| 4 | cancellation while a check is blocked | channel lock |
| 5 | planner from `Run`; coverage wording | `planner`, `cli`, `main` |
| 6 | mutations, full suite, documents, package | |

## Review focus
1. A new reference-typed field added to `Config` later and not cloned.
2. A file replaced between the first read and the final check.
3. A second goroutine waiting on a check that is stuck in a read.
4. Code that keeps using a `Run` after `Cancel`.
5. Digest accessors after the run ends (records, not permission).

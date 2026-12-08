# M1-D: assessment supervisor, implementation plan (draft 1)
Status: **started 2026-12-08 on branch `m1-d/supervisor`, by owner decision**, while M1-C
qualification is pending. Steps 1 to 5 done. D-1 to D-4 approved as recommended
(2026-12-08); D-1 alternative not taken.
M1-C was accepted on 2026-12-08 (`a45c846`). M1-D is not accepted and is not linked into
the command.
Spec: ROADMAP (M1-D); ADR-0008, 0011, 0013; CLI-SPECIFICATION; FINDINGS-SCHEMA;
RESOURCE-LIMITS; TEST-STRATEGY (AT-03, 22, 23; N37, N39).

## Goal
`infraguard audit --config F` runs a plan under supervision, records what happened and
publishes an honest report with the right exit code. The four check modules stay in M2.

## Owner decisions (approved 2026-12-08)
| ID | Question | Recommendation | Consequence |
|---|---|---|---|
| D-1 | Does M1-D send traffic? | **No.** No check is implemented; each is SKIPPED with reason `not_implemented`. The supervisor is tested with fake checks | `audit` always ends incomplete (exit 4) until M2. The shipped-binary loopback-refusal test moves to M2, because nothing in the binary resolves a name |
| D-1 alternative | | Build `dns.resolution` now | Real DNS traffic one milestone early; the loopback test can run in M1-D |
| D-2 | How does the supervisor write the report? `netguard.Open` creates the store and keeps it | Add narrow `Guard.AddEvidence` and `Guard.Publish`; the store stays private | Small change to accepted M1-C code, with its own tests |
| D-3 | `audit --activity` | Not in M1-D; the activity comes from the file | CLI-SPECIFICATION gets a note |
| D-4 | `validate` accepts a report directory the store refuses (E-4) | `audit` refuses it with exit 6 before anything else; `validate` says it was not checked | No change to what `validate` accepts |

## Structure
| File | Responsibility |
|---|---|
| `internal/engine/check.go` | Check interface: ID, operations, applicability rules; result is a state, reason code and findings |
| `internal/engine/supervisor.go` | Queue (100, producer blocks), `assessment.concurrency` workers, one Handle per check and target, released when the check ends |
| `internal/engine/policy.go` | Pure functions: execution, coverage, outcome (ADR-0008); no I/O |
| `internal/engine/report.go` | Report envelope from run, plan and results |
| `internal/netguard/guard.go` | D-2 only |
| `internal/cli/audit.go` | Command, signals, panic recovery, summary, exit code |

`engine` imports no networking package; the existing boundary test covers it.

## Order of an audit
1. Usage, environment and platform refusals (exit 2, 6), as today.
2. `authz.Open` (2, 3). Start nothing before it succeeds.
3. `netguard.Open`: store and ledger first (1 or 6 on failure).
4. Plan; reject more than 30 000 checks.
5. Schedule under `run_timeout`. Each check gets `check_timeout`.
6. Decide the summary, publish, print the three dimensions and the report digest.
7. Close the guard.

## Rules the supervisor must hold
- Every planned check appears in the report exactly once, including those never started.
- A check that panics, times out or fails is ERROR. Never PASS, never NOT_APPLICABLE.
- NOT_APPLICABLE comes only from a check's declared rules over validated facts, with a code
  from the closed list.
- `no_findings` only when execution is complete and coverage sufficient.
- A limited module selection is stated in the report and summary, never shown as full.
- Cancellation, expiry, revocation or storage failure: stop scheduling, mark the rest
  SKIPPED, discard late results, publish `aborted`. If publication fails, leave no
  `report.json`.
- First SIGINT or SIGTERM cancels and writes that report; a second exits at once.
- Recover in every goroutine and map to exit 1.
- One revocation watcher. `netguard` already polls every 500 ms; do not add another.

## Exit codes
As CLI-SPECIFICATION. Before execution: usage 2, startup 6, configuration 2, authorization
3, other requirement 6. After: 1, then 5, 4, 7, 0. One table-driven function, every
combination tested.

## Sequence (test-first, one step per authorisation)
| # | Step | Evidence |
|---|---|---|
| 0 | Decisions D-1 to D-4 | Recorded in the register |
| 1 | Policy and exit codes (pure) | AT-23, N39; every code and precedence |
| 2 | Supervisor with fake checks: states, deadlines, concurrency, panics | Every planned check accounted for; limit never exceeded |
| 3 | Cancellation, expiry, revocation, storage failure | AT-03, AT-22, N37 through the supervisor; no goroutine left |
| 4 | Report assembly and publication (D-2) | Report passes `Validate`, `Decode`, `Inspect`; resolver and trust store recorded |
| 5 | `audit` command, signals, summary | Built-binary tests for each exit code and both signals |
| 6 | Boundary and qualification | Mutation per rule; amd64 and arm64 CI; measurements below |

## Step notes
Step 3: cancel, revocation and expiry were tested with the real guard and ledger, one
repetition per run; the 100-repetition measurement is step 6. A storage failure is noticed
when the guard is next asked for a handle; after the last handle it surfaces at publication
(step 4). Signals are step 5. These tests skip without a qualified filesystem.

Step 4: `engine.Assemble` builds the report; `netguard/publish.go` adds `AddEvidence` and
`Publish` (D-2), the only change to accepted M1-C code besides two methods on its internal
storage interface. `Publish` re-reads authorization and records the guard's own resolver
and trust store ("system"; the bundle is still not identified). No check produces separate
evidence before M2. **For step 5:** a complete report refused with `ErrNotComplete` must be
published again as aborted; and a report over 64 MiB is cut to a summary by the storage, so
the exit code must follow the published report, not the earlier summary.

Step 5: `audit` links `netguard` into the command. It has no checks, so every planned check
is SKIPPED and the exit is 4. The import ban was replaced by two tests: networking only
through `netguard`, and `scripts/qualification/binary-no-traffic.sh` (loopback packet
counter in a private network namespace, not a packet capture). That script's test skips
where namespaces are unavailable, as on default Ubuntu 24.04 CI; making it mandatory in
`qualify` is step 6. Exit codes other than 4 and signals are tested on a build with the
`infraguard_testchecks` tag, whose checks send nothing. Also found and fixed: step 4 broke
the macOS and Windows builds (a missing storage stub). Still open: the planner alignment
below.

## Review of steps 1 to 3 against the accepted M1-C (2026-12-08)
`netguard` and `hostname` on this branch equal `a45c846`.

**M1D-R01 (fixed 2026-12-08).** The supervisor never reads `Handle.Err()`. A check
whose handle was refused, and which ignores the error, is reported with the state it
claims. Reproduced with the real guard: a query the handle did not grant, then PASS, gave
PASS. ADR-0011 says the refusal fails the check. No traffic is involved and no check ships
yet. Now such a check is ERROR `refused` and its findings are dropped. Remaining:
Expiry noticed by the other path of IG-M1C-F01 would still not mark the handle.

## Changes to existing safeguards
- `cmd/infraguard/main_test.go` bans `net` in the binary. Linking `netguard` breaks it
  (O-C2). Replace it, at step 5, with: the module-wide import rule, plus a packet capture
  of the built binary showing **no traffic** (under D-1). Do not simply delete it.
- Planner: align its special-range blocker with the M1-C destination table, so `plan` does
  not allow what the guard will block.
- Build and messages stop saying "this build cannot perform" an assessment only where that
  stops being true.

## Measurements (acceptance items from ADR-0013)
- `Check()` overhead during a run with a 10 MiB approval document.
- Time from SIGINT, expiry and revocation to process exit, 100 repetitions; report what is
  measured, claim no guarantee.

## Not in M1-D
Check modules, TLS protocol probing (M2); aggregate memory and disk load N38 and
integrated qualification (M1-Q); coordination of rates between processes; external
scanners; any run against a production system.

## Carried conditions
M1-E-R2 conditions and M1-C limitations stay open unless closed by evidence.

## Gate
Independent review and explicit owner acceptance before M1-Q.

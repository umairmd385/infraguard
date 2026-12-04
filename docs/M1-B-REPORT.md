# M1-B implementation report: scope and authorization
Date: 2026-12-04. Author's self-verification. **Awaiting independent source-level review
and owner decision. M1-E, M1-C, M1-D and M1-Q are not authorised.**

## Commits
| Commit | Content |
|---|---|
| `6ab6e62` | Baseline (accepted M1-A; pushed) |
| `9018654` | Owner confirmation, M1-A closure, plan |
| `c60554f` | Grant schema, scope, snapshot, guard |
| `f7b75db` | `plan`, `validate` status |
| `f2a1eaa` | Fix: transition forms as destinations |
| `89ad95e` | Tests found missing by mutation |
| `37a84d6` | Examples, fixtures, documents. **Verified commit** |

This report is committed after `37a84d6` and changes no code. No M1-B commit is pushed.

## Delivered
Plan: [M1-B plan](superpowers/plans/2026-12-04-m1b-scope-and-authorization.md).
Lifecycle and snapshot design, grant rules: [AUTHORIZATION-MODEL](AUTHORIZATION-MODEL.md#implementation-at-m1-b).
Traceability: [REQUIREMENTS-TRACEABILITY](REQUIREMENTS-TRACEABILITY.md), section M1-B.
Grant example: `configs/private-baseline/`. Invalid fixtures:
`internal/config/testdata/invalid-grants/`.

| Item requested | Where |
|---|---|
| Canonical identity, exact matching, exclusion precedence | `internal/authz/snapshot.go`, `authorize.go` |
| Grant schema, secure loading, document digest | `internal/config/grants.go`, `internal/authz/authorize.go` |
| Activity/network authorization, windows | `authorize.go` |
| Immutable snapshot | `snapshot.go` |
| Change detection, cancellation, clock | `internal/authz/guard.go` |
| Offline planner, `plan`, `validate` | `internal/planner`, `internal/cli` |

## Acceptance
| Test | Result | Limit |
|---|---|---|
| AT-01 | Pass at authorization level | "No traffic" holds because no network code exists; packet capture is M1-Q |
| AT-02 | Pass | |
| AT-03 | Pass with stand-in operations | Real network and subprocess cancellation: M1-C, M1-D |
| AT-04 | Pass | No discovery exists yet; tested as "not in scope, not permitted, not planned" |
| N21, N22 | Pass | Fake clock; real suspend or time change not exercised |
| N36 | Pass | There is no inventory reader; the test shows a file beside the config has no effect |

## Verification at `37a84d6` (`evidence/m1-b/final/`)
| Check | Result |
|---|---|
| Tests, plain and `-race` | 100 passed, 0 failed, 0 skipped each |
| `authz` under `-race`, 25 repetitions | Pass |
| `go vet` amd64, arm64; `gofmt`; `mod verify`; `mod tidy -diff` | Pass |
| darwin/arm64, windows/amd64 | Compile only |
| Fuzz: config 120 s (5.2M), grants 180 s (2.9M), hostname 60 s (6.3M), scope names 60 s (5.1M) | No failure |
| `govulncheck` v1.10.0 | No vulnerabilities found |
| Banned imports | Absent |
| Mutation | 9 M1-A and 17 M1-B controls broken one at a time; all caught |
| End-to-end with shipped example | validate 0, plan 0, altered document 3 |
| Coverage (%) | authz 93, planner 100, cli 93, config 97, netaddr 98, safefile 87 |

## Problems found and fixed while building
- A watcher test raced with its own file edit and hung; the test now waits for idle.
- `ScopePermitsDestination` accepted the metadata address inside NAT64 and other
  transition forms on public runs.
- Mutation showed no test for exclusion precedence inside `Authorize`, or for expiry when
  the wall clock is set back within the drift tolerance. Both added.
- `plan` omitted parts of the effective configuration.

## CI and repository
`6ab6e62` was pushed after checks. **No CI result was obtained** (private repository not
visible to `gh`; Chrome not connected; built-in browser not signed in).
`ci-replica.log` replays the workflow steps locally on amd64 and passed; it is not CI
evidence. The workflow does not yet fuzz grants or scope names.

## Decisions and deviations needing review
H1-H12 in the plan. Most consequential:
- **H2** exit codes for grant failures.
- **H3** each run CIDR must lie in one grant CIDR.
- **H10** active authorization is not implemented; only its grant schema is validated.
- The M1-B brief asked for "activity and network authorization": only baseline on public
  and private networks can be authorized.

## Limitations and unresolved findings
See [LIMITATIONS](LIMITATIONS.md), section M1-B. In particular:
| ID | Finding | Proposed |
|---|---|---|
| B-1 | A `Snapshot` does not consult time; callers must hold a live `Guard` | M1-C: netguard must require both |
| B-2 | Nothing starts the watcher yet; there is no run to guard | M1-D |
| B-3 | Every `Check` re-reads up to ~10.5 MiB | Measure at M1-D |
| B-4 | A file changed and restored between checks goes unnoticed | Accept |
| B-5 | Public destination refusals are coarse | M1-C implements the full table |
| B-6 | A public grant range overlapping a transition prefix is not refused (active is not usable yet) | M4 |
| B-7 | Private CIDRs in public scope are planned with a blocker, not refused (G12) | M1-C enforcement |
| B-8 | Red-run logs exist for new units; several are compile failures only | |

arm64, macOS, Windows, old kernels and other filesystem types remain unqualified.

## Proposed decision
**M1-B: GO for independent source-level review.** No acceptance is claimed.
Production readiness and any infrastructure assessment: NO-GO.

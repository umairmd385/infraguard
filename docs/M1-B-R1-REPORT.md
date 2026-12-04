# M1-B-R1 remediation report
Date: 2026-12-04. Author's self-verification. **M1-B is not accepted: awaiting focused
independent closure and explicit owner approval. M1-E and later are not started.**

## Commits
| Commit | Content |
|---|---|
| `6ab6e62` | M1-A accepted baseline (`origin/main`) |
| `37a84d6` | M1-B implementation reviewed |
| `df93b21` | M1-B review package commit |
| `c7d72a3` | B01, B02, H01, H02, M01, M02 |
| `0fad3bf` | ADR-0013, documents, review record |
| `7c3879f` | Window boundary test. **Verified commit** |

This report is committed after `7c3879f` and changes no code. Nothing was pushed.

The reviewer verified the M1-B archive and 130 manifest entries and inspected source, but
could not run the Go suite.

## Reproduced before fixing
Against unchanged `37a84d6` (`red/baseline-reproduction.log`): a mutated configuration
widened the snapshot and passed the guard; a second guard revived a cancelled run ID; a
grant that expired during authorization was reported as passed. A guard built on another
clock was not rejected as such: it was accepted or misjudged depending on the readings.

## Remediation matrix
| Finding | Disposition | Change | Evidence |
|---|---|---|---|
| M1B-B01 | Fixed | `authz.Open(path)` loads itself; no exported function takes a config; settings are deep copies | API check test; copy tests; 3 mutations |
| M1B-B02 | Fixed | One `Run` with one clock and one lifecycle; ended runs permit nothing | lifecycle tests; 3 mutations |
| M1B-H01 | Fixed | Full re-check before `Open` returns; clock judged again after reading | deterministic tests; 2 mutations |
| M1B-H02 | Documented; cancellation independence fixed | No latency bound claimed; waiting callers return on cancel | blocked-read test; ADR-0013. Qualification: M1-D |
| M1B-M01 | Fixed | Planner takes only the `Run` | planner and CLI tests |
| M1B-M02 | Output states coverage | `validate` and `plan` name unassessed modules | `TestCoverageStatement`. Enforcement in reports: M1-D, M2 |
| M1B-E01 | Open | CI still unverified | |
| M1B-E02 | Recorded | LIMITATIONS, "Before any public release" | No history rewritten |

## Provenance decision
[ADR-0013](ADR/0013-run-provenance-and-lifecycle.md) (proposed): option B, merged with the
lifecycle into one object. Trade-offs and the watcher timing contract are recorded there.
This guards against programming errors, not hostile in-process code.

## API change
Removed: `Snapshot`, `Authorize`, `Guard`, `NewGuard`. Added: `Run`, `Open`,
`config.Clone`. Earlier M1-B documents that name the removed types are historical.

## Verification at `7c3879f` (`evidence/m1-b-r1/final/`)
| Check | Result |
|---|---|
| Tests, plain and `-race` | 107 passed, 0 failed, 0 skipped each |
| `authz` under `-race`, 25 repetitions | Pass |
| `go vet` amd64, arm64; `gofmt`; module verify and tidy | Pass |
| darwin/arm64, windows/amd64 | Compile only |
| Fuzz: config 120 s (7.4M), grants 180 s (6.5M), hostname 60 s (7.9M), scope names 60 s (5.2M) | No failure |
| `govulncheck` | No vulnerabilities found |
| Banned imports | Absent |
| Mutation | 9 M1-A and 27 authorization controls; all caught by failing tests, none counted from a build failure |
| Shipped example | validate 0, plan 0, altered document 3 |
| Coverage (%) | authz 94, config 94, cli 93, planner 75 (coverage statement is tested through the CLI) |

**First mutation run (`first-run-at-0fad3bf/`) had two survivors.** Both were redundant
defences: the window boundary in `authorize` is also caught by the final re-check, and one
of two early returns in `Check` is not needed for the outcome. A direct boundary test was
added, and the second mutation was replaced with one that actually lets an ended run pass.

The compile-time invariant mutation (an exported function taking a config) is caught by a
test that parses the package source, not by a build failure.

## Failing-first evidence
`red/baseline-reproduction.log` shows the behaviour. `red/r1-new-api.log` runs the new
tests on the old code and fails **at compile time** because the API did not exist; there
is no per-test behavioural red run for the new tests.

## Not tested
CI; arm64, macOS, Windows execution; old kernels; real slow or hung filesystems (a hook
simulates the block); real suspend or clock change; cancellation of real operations;
watcher overhead.

## Remaining limitations
[LIMITATIONS](LIMITATIONS.md). Earlier B-1 (snapshot ignores time) is resolved for ended
runs; permission methods still do not re-read files, so netguard (M1-C) must call `Check`.
B-2, B-3 (M1-D), B-4 to B-7 remain.

## Proposed decision
**M1-B: GO for focused closure review.** Proposed acceptance if B01, B02 and H01 are
closed and the owner accepts ADR-0013. CI remains an open evidence gap.

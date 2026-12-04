# M1-E implementation report: evidence and secure storage
Date: 2026-12-04. Author's self-verification. **Awaiting independent source-level review
and owner decision. M1-C, M1-D, M1-Q and later are not started.**

## Commits
| Commit | Content |
|---|---|
| `903d452` | M1-B accepted verified commit |
| `1cbdaa2` | M1-B acceptance record; **baseline, pushed** |
| `98faecc` | Findings, evidence, fingerprints, report schema (and plan) |
| `13c4178` | Audit ledger |
| `6d0e58d`, `29e9a53` | Secure store; test correction |
| `7f32710` | Qualification tests, documents, examples |
| `60527f5`, `e098da4`, `c322ae9` | Tests found missing or faulty. `c322ae9` **verified** |

This report is committed after `c322ae9` and changes no code. No M1-E commit is pushed.
**`6d0e58d` was committed with one failing test** (a wrong figure in the test), corrected
in `29e9a53`.

## M1-B closure
Both conditions met at `903d452`; record in [M0-REVIEW-TRACKER](M0-REVIEW-TRACKER.md).
Pushed as `6ab6e62..1cbdaa2` after checks. **CI: no result obtained** (private repository
not visible to `gh`; Chrome not connected). Not a pass or a fail.

## Design
Plan and the ten specification conflicts with resolutions (E1-E10):
[plan](superpowers/plans/2026-12-04-m1e-evidence-and-storage.md). None changes a security
contract. Layout, completeness rule, limits and schema:
[FINDINGS-SCHEMA](FINDINGS-SCHEMA.md#implementation-at-m1-e). Examples:
[docs/examples](examples/). Traceability: [REQUIREMENTS-TRACEABILITY](REQUIREMENTS-TRACEABILITY.md), M1-E.

**Trust boundaries.** Report root: every ancestor under ADR-0012, root owned by the user,
mode 0700, ext-family filesystem. All later operations are relative to held descriptors.
Files: exclusive, no-follow, 0600. Anything read back is untrusted until verified.

```
Create: verify root -> free space -> mkdir run -> reserve -> audit + run-start (durable)
AddEvidence: write file, fsync, fsync dir -> ledger records its digest
Publish: validate -> check identities -> write partial, fsync -> ledger: digest
         -> rename no-replace -> fsync dir -> ledger: run-end
Inspect: complete only if all of it verifies
```
**Failure interface** (for M1-D and M1-C): `Run.Err()` and `Run.Context()`, cancelled with
the first persistence failure. A failed or cancelled run cannot publish `complete`.

## Acceptance
| Test | Result | Nature of evidence |
|---|---|---|
| AT-13 | Pass | Real renames and replacements by the same user |
| AT-14 | Pass | Real symlinks, hard links, planted files |
| AT-15 | Pass | Concurrent goroutines in one process |
| AT-16 | Pass | Disk-full, fsync, rename **injected**; one real write error from a file size limit |
| AT-17 | Pass | Seeded values absent from every stored file |
| AT-18 | Pass | A real process killed at seven publication points. **Not power loss** |
| N29 | Pass | |
| N35 | Pass | `diff` does not exist; mixed fingerprint versions refused at validation |

## Verification at `c322ae9` (`evidence/m1-e/final/`)
| Check | Result |
|---|---|
| Tests, plain and `-race` | 152 passed, 0 failed, 2 skipped (opt-in qualification, crash helper) |
| Repeated `-race`: authz 25, store and audit 10 | Pass |
| vet amd64, arm64; gofmt; module checks; darwin and windows builds | Pass (compile only off Linux) |
| Fuzz: config 60 s, grants 90 s, hostname 40 s, scope 40 s, report 60 s, ledger 60 s | No failure (3.5M to 5.6M executions each) |
| `govulncheck` | No vulnerabilities found |
| Banned imports, binary and all internal packages | Absent |
| Mutation | 9 M1-A, 29 M1-B, 25 M1-E controls; all caught by failing tests |
| Coverage (%) | store 87, audit 89, findings 93, safefile 87 |

`first-run-at-e098da4/` is kept: its plain test run **failed** because the file-size-limit
helper also blocked Go's coverage output. Test-only fix in `c322ae9`.

## Filesystem and crash qualification (`evidence/m1-e/qualify/`)
On one real ext4 volume and one kernel: store and safefile tests 35 passed, including the
process-kill and file-size-limit cases. Other runs use a stand-in for the filesystem type
because `/tmp` here is tmpfs, which is refused.

## Resource qualification (maximum load, ext4)
| Measure | Result |
|---|---|
| 2 000 durable audit records | 0.87 s |
| 4 000 evidence files (24.8 MB) | 17 s, about 4 ms each |
| Report: 2 000 findings, 30 000 checks | 28 MB of 64 MiB; publish 0.45 s; 249 MB allocated |
| Inspect it | 0.35 s |
| Peak process memory (test process) | about 200 MB |

The 32 MiB evidence and 64 MiB report and audit ceilings are tested with lowered limits,
not reached for real. Aggregate memory acceptance (N38) remains M1-Q.

## Problems found while building
No per-check finding limit in reports; no cap on evidence embedded in findings; a second
publication was possible after a failed rename; mutation exposed three untested controls
(exclusive creation, ledger link, complete-with-errors) and a missing post-rename case.

## Not tested
Power loss, device caches, other kernels, XFS/btrfs/network/FUSE behaviour (refused),
arm64 execution, CI, a second user account, real disk exhaustion.

## Limitations and open findings
[LIMITATIONS](LIMITATIONS.md), M1-E. For the reviewer:
| ID | Finding | Proposed |
|---|---|---|
| E-1 | No command uses the store; integration is unproven | M1-D |
| E-2 | `Inspect` ignores extra, unrecorded files in a run directory | Accept or tighten |
| E-3 | `audit.Ledger.Restrict` exists mainly for tests (it can only lower limits) | Accept |
| E-4 | `validate` accepts a report directory the store will refuse (E3) | Decide at M1-D |
| E-5 | ext-family only; Linux users on XFS or btrfs cannot store reports | Qualify later |
| E-6 | The workflow does not fuzz the newer targets | Small CI change |
| E-7 | Report example contains the local numeric user ID | Include in sanitization |

## Proposed decision
**M1-E: GO for independent source-level review.** No acceptance claimed. Production
readiness and infrastructure assessment: NO-GO.

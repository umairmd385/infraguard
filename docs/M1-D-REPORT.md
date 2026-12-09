# M1-D report: assessment supervisor
Date: 2026-12-09. Branch `m1-d/supervisor` (local only, not pushed, not merged). Built on the
accepted M1-C code `a45c846`. **Not accepted. No CI result. No independent review.
Production NO-GO.**

## What exists
| Step | Result |
|---|---|
| 1 | Pure policy and exit codes: `internal/engine/policy.go` |
| 2 | Supervisor with fake checks: states, deadlines, concurrency, panics |
| 3 | Cancellation, expiry, revocation, storage failure, over the real guard and ledger |
| 4 | `engine.Assemble`; `Guard.AddEvidence` and `Guard.Publish` (D-2) |
| 5 | `audit --config F`: signals, summary, exit codes; `netguard` linked into the command |
| 6 | Two mandatory `qualify` steps; measurements below |

No check is implemented (D-1), so the shipped `audit` marks every check SKIPPED
`not_implemented` and exits 4. It sends nothing.

## Defects found by this work
- **M1D-R01.** The supervisor ignored a refused handle, so a check could claim PASS after
  the guard refused it. Reproduced, fixed test-first (`8fcada1`).
- **Step 4 broke the macOS and Windows builds** (missing storage stub). Found by the
  cross-build in step 5 and fixed there (`99afc35`). It was never pushed.

## Evidence (local, linux/amd64, ext4; not yet CI)
| Item | Result |
|---|---|
| `go test -race ./...` | pass (`findings` needs the 40 minute limit CI uses) |
| Mutations | 96 of 96 caught, 23 of them M1-D |
| No traffic from the built command | `TestShippedAuditSendsNoPacket`: loopback packet counter in a private network namespace did not move; a control datagram moved it. A counter, not a packet capture |
| Shutdown after the run ends, built command, 100 repetitions each | SIGINT median 4.0 ms, worst 8.1 ms; SIGTERM 4.3 and 9.2 ms; expiry (from the deadline) 9.6 and 15.5 ms; revocation 508 and 542 ms (the guard re-reads authorization every 500 ms) |
| `Check()` with a 10 MiB approval document | 13 to 15 ms per call, against 28 µs with a small one. The guard calls it every 500 ms and around actions |

Files: `evidence/m1-d/` (not committed; gitignored).

These are measurements on one development host, not guarantees. The test bound (3 s) only
catches a gross change.

## What is not done
- No CI run: nothing is pushed. `qualify` has two new mandatory steps that have never run
  on a runner. The no-traffic step needs the namespace setting the capture step applies.
- No independent review of M1-D.
- The planner still allows what the guard blocks (special-range blocker); required before
  operational assessment.
- IG-M1C-F01 (low) is open and due before M2.
- The trust store bundle is not identified; the report says "system".
- No outcome record for a TLS handshake or HTTP request (M1-C limitation).
- Standalone evidence has no producer until M2.

## Behaviour to know
- A second signal ends the process at once. Depending on the moment, `report.json` may
  exist but does not count unless the ledger records its end; the verifier says so.
- A signal arriving after the report was assembled, while it is written, does not turn it
  into an aborted report: it is already past the point where the guard looks.
- A check that ignores its context is abandoned, not killed. Its handle is released, so it
  has no way to the network; the goroutine may linger until it returns.
- The exit code follows the published report, so an oversized report cut to a summary
  exits as incomplete.

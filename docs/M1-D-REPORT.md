# M1-D report: assessment supervisor

> **M1-D was accepted on 2026-12-09 (code `a5fb7da`); see the register. The text below is the author's report at the time and is kept as written.**
Date: 2026-12-09. Branch `m1-d/supervisor` (pushed at `39e53c1`, no PR, not merged). Built on the
accepted M1-C code `a45c846`. **Not accepted. CI and qualification passed on `39e53c1` (see
below). No independent acceptance review. Production NO-GO.**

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
- CI result, recorded 2026-12-09: `ci` run 48239897767 and `qualify` run 48239997161 passed on
  `39e53c1`, amd64 (job 148084444868) and arm64 (job 148084445177). 96 of 96 mutations caught
  on each. The `notraffic` and `shutdown` steps ran and passed (not skipped). Evidence archive
  digests: amd64 sha256:f059112dac9106ac8f59ccbf57b83138586d23a4dbcb650dd92c859fdf79d4a1,
  arm64 sha256:99487c28b0fd2db681defc26a496536b0c1b9fcaffd739ab8c00265a922eda3f. The zero-packet
  step reads a loopback counter in a namespace; it is not a full packet capture.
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
- A signal or the run timeout arriving after the report was assembled, before its commit
  point, makes it an aborted report (R1, IG-M1D-F02). After the commit point it does not.
- A check that ignores its context is abandoned, not killed. Its handle is released, so it
  has no way to the network; the goroutine may linger until it returns, and it keeps its
  concurrency slot until then (R1, IG-M1D-F01), so later checks wait for the run to end.
- The exit code follows the published report, so an oversized report cut to a summary
  exits as incomplete.

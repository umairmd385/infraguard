# M2-P2-R1: qualification and fixture-isolation remediation
Branch `m2/p1-destination-policy`. Reviewed base: `df9a34c`. **Frozen code candidate: `6b932ad`**; documentation follows it.
**Submitted for independent review. Not pushed. No hosted CI. No M1-Q.** P3 not started. No assessment check implemented or wired; nothing assessed. Production NO-GO.

## Findings and what was done (red-first logs in `evidence/p2r1/red/`)
| ID | Red evidence | Correction |
|---|---|---|
| H01 | all four reviewer sequences accepted by the P2 classifier (`reviewer-reproductions.log`); 40 new tests failing (`classifier.log`) | per-execution run/end lifecycle, package end after the tests, exact import paths from `go list`, exit status passed in and required to agree, execution count; separate TIMEOUT, CRASHED, INCOMPLETE, INFRA, none of them CAUGHT; `\|\| true` removed from the release gate |
| H02 | the P2 verifier printed NO EGRESS with every table unreadable through `EGRESS_PROC_ROOT` (`h02-shell-fail-open.log`); Go parser accepted empty state (`h02-go-parser.log`); `h02-verifier-unit.log` | verifier rewritten (`verify_no_egress.py`): ALLOW, REFUSE or BLOCKED; strict parsing; only "network unreachable" counts; IPv6 absence only when the kernel says disabled and no address exists; no argument or override. Same strictness in the Go gate |
| H03 | SKIP then PASS summarised as 1 passed, exit 0 (`h03-fixture-accounting.log`) | per-execution accounting against the test list of the binary, exact count; exact skip names; `--require`; the environment-controlled skip list and argument string are gone |
| H04 | 6 build-matrix and 2 discovery cases undetected (`h04-h05-boundarycheck.log`) | linux/amd64, linux/arm64, darwin/arm64, windows/amd64, cgo on and off, toolchain release and tool tags; a file in no configuration is reported; discovery errors are fatal (exit 2); dependency check per target |
| H05 | 19 unsafe constructor and hook cases and 7 ungated overrides undetected (same log) | the constructor's literal must use `run.ScopePermitsAll`, port 443, the validated resolver, no roots; no later assignment, no other `Guard`; hooks inert and declared once; every test override gated. Nine real ungated sites found (resolver, roots, packet test) and gated |
| M01 | by source | harness: `set -euo pipefail` and an error trap, verification repeated inside the finished root, binary and converter statuses checked; inspection distinguishes "cannot inspect" (exit 2); shown by injected failures in `test-isolation.sh` (24 controls) |
| M02 | by source | one entrypoint `scripts/test.sh` for `make test`, `ci.yml`, `qualify.yml`; namespaces and ext4 `TMPDIR` set up first; ledger, repetition and cancellation steps through the harness; packet capture keeps its own namespace and assertions, now with `/proc`, the verifier and the gate; release boundary in both workflows; `docs/DEVELOPING.md` |
| L01 | | bytecode untracked and ignored |

## Results on the frozen candidate (local; `evidence/p2r1/final/`)
| Check | Result |
|---|---|
| `make test` on a clean checkout, ext4 `TMPDIR` (executed, not a dry run) | exit 0. Outside netguard: 257 passed, 0 failed, 6 gated skips (all `-race`). Netguard in the namespace: 62 passed, 0 failed, 2 gated skips (`-race`). Python tools: 41 and 16 passed |
| Full mutation manifest | **168 of 168 CAUGHT** (124 earlier, 44 new); per-mutation logs and `results.json` included |
| Release boundary | verified; binary sha256 `78fdb713...fa36d3` is the one inspected and the one run with fixture switches off and on, zero packets |
| Harness controls; runner end-to-end; gating; `go vet`; `gofmt` | all pass |
| Workflow blocks run as written | gating, netguard `-race -count=20` (1240 passed, 0 failed, 40 gated skips), ledger, cancellation, packet capture, release boundary, zero-packet: all exit 0; every `run` block of both workflows parses |

## History of this run, including what failed
The first full manifest on `b875124` had **4 of 168 not CAUGHT** (`../full-manifest.log`):
- `PREM2-ASSESSMENT-NOT-FORGED`: an accepted pre-M2 mutation that only ever "passed" because the mutant crashed the test with a nil dereference. The stricter classifier rightly refused it. The test now reports that panic as an assertion failure (it still fails; the assertion is not weaker). **This is a change to a previously accepted test.**
- `R1-GO-EGRESS-SHORT-ROUTE`, `R1-CLASSIFY-UNTERMINATED`: my new tests were masked by another rule; tightened.
- `R1-GO-EGRESS-NO-V6-TABLE`: my mutation did not compile; fixed.
All four were rerun (`../rerun-four.log`), then everything was rerun on `6b932ad`.
Defects found in my own R1 work before that: the harness tests' temporary copy used symlinks, so the setup-failure controls could pass for the wrong reason (now real copies, and each control requires its own failure message).

## Behaviour changes to accept or reject
- A detecting test that fails by crashing is no longer `CAUGHT`.
- `make test` needs the prerequisites in `docs/DEVELOPING.md`; without them it reports BLOCKED instead of passing with skips.
- `ci.yml` now sets `kernel.apparmor_restrict_unprivileged_userns=0` on its disposable runners (as `qualify.yml` already did) and runs the release boundary; expect a longer job.

## Not verified, and residual risk
- **No hosted run.** The `sysctl` steps, the arm64 runner, GitHub's `findmnt` result and job timeouts (`ci.yml` 60 min; `internal/findings` alone took about 27 min here under `-race`) are unconfirmed. arm64 was covered only by static source and dependency checks.
- Not executed here: the `store`, `shutdown`, `vulnerability` and fuzz steps (M1-Q).
- Structural checks are syntactic (reflection, `unsafe`, aliases, wrappers: P7). Further residuals: `M2-P2-FIXTURE-INVENTORY.md`.
- The earlier disclosure stands: P1 and P1-R1 integration "passes" contained skipped tests; and the P2 "135 of 135" was judged by the weaker classifier.

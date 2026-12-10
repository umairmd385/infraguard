# M2-P2-R2: closure revision
Branch `m2/p1-destination-policy`. Reviewed base: `a64cf2a`. Code candidate `db424c2`; one later commit `5324505` adds assertions to one Python test file. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P3 not started. No check implemented or wired; nothing assessed. No P1 or production change. Production NO-GO.

## The four items (red-first logs in `evidence/red/`)
| ID | Red | Correction |
|---|---|---|
| H01 Python errors counted as caught | 7 adapter tests failing; the runner end-to-end reported `CAUGHT` for a mutant raising `KeyError` | `pyunit_json.py`: only a failed assertion is a failure; unexpected exception and unexpected success are CRASHED; skip and expected failure are skipped executions; unloadable module BUILD_FAILED; exit inside a test CRASHED or INCOMPLETE. Runner control `T-PY-ERROR` = `INFRA_ERROR` |
| H02 inconsistent streams | all three reviewer streams, and two-ends | exactly one end per executed package, after its tests; each package's end agrees with its own tests; a skip is reported before a sibling's failure (whole-package summaries report both) |
| H03 gate by source position | 8 of the conditional, deferred, loop, block, goroutine and closure cases accepted | the gate must be a plain statement directly in a function body that encloses the override, before it. **It found a real site** (`ledger_linux_test.go`: gate inside a `for` loop), moved to the top of the test |
| M01 discovery outside isolation | a package whose `init()` exits wherever a second interface exists ended the harness: it had run outside | `-test.list` runs inside the finished, verified root; control added to `test-isolation.sh` |

## Results, by kind of evidence
**Executed here, on a clean checkout of `db424c2`** (`evidence/final/`):
- `make test` exit 0: 258 passed, 0 failed, 6 gated skips outside netguard; 62 passed, 0 failed, 2 gated skips in the namespace; Python tools 58 and 16 passed.
- Release boundary verified; binary `547b37b6...3447` is the one inspected and run for zero packets, switches off and on.
- Harness controls (25), runner end-to-end (15 statuses), gating, `go vet`, `gofmt`: pass.
- Workflow blocks as written: netguard `-race -count=20` 1240 passed, 0 failed, 40 gated skips; ledger; cancellation; packet capture; release; zero-packet.
- Full mutation manifest: **175 of 176 CAUGHT, 1 SURVIVED**.

**The survivor** `R2-CLASSIFY-PACKAGE-OF-FAILURE`: my test used the reviewer's stream, which a second rule also rejects. `5324505` adds a stream only that rule rejects (test file only; no classifier code). All 14 mutations that use that test file were rerun on `5324505`: 14 CAUGHT. The other 162 results are those of `db424c2`; **there is no single run showing 176 of 176**.

**Replayed archived evidence (nothing executed):** all 336 P2-R1 baseline and mutant logs through the corrected classifier: 168 PASSED, 168 FAILED, no difference from the P2-R1 verdicts. Exit statuses were not stored per log, so the required values were assumed. Because the old Python adapter could not distinguish errors, the 19 Python mutant tracebacks were checked separately: all `AssertionError`. (`evidence/replay-p2r1-logs.log`)

**Not verified:** no hosted run; arm64 only statically; the `store`, `shutdown`, `vulnerability` and fuzz steps (M1-Q); the `ci.yml` 60-minute limit (`make test` took 28 minutes here).

## Carried to M1-Q
Hosted CI execution, arm64 runtime qualification, vulnerability assessment, extended fuzzing, remaining mandatory qualification steps, CI job timeout measurement. The namespace relaxation is for disposable hosted runners only, never for production or shared servers.

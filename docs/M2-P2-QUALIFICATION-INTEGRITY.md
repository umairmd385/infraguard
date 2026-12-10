# M2-0 P2.0: qualification integrity (IG-Q-01)

## The weakness
`run-mutations.sh` decided that a detecting test "ran" by searching its text log for `=== RUN   <name>`. Go prints that line **before** the test body, so a test that immediately calls `t.Skip` (or whose parent passes while a subtest skips) looked executed, exited 0 and was recorded `SURVIVED`. Reproduced red first with a throwaway module (`evidence/p2/red-runner-e2e.log`): a skipped test was `SURVIVED`, a skipped child was not noticed, a crash outside the test was reported as `TEST_NOT_RUN`. Cached results (`(cached)` appeared in the old logs) were also possible because the runner did not pass `-count=1`.

## The 12 survivors: cause established from the individual logs
All 12 were baseline and mutant **skips**, not coverage gaps. Evidence: the individual logs of the earlier full run (`evidence/p2/survivor-logs/skipped-run/`) show `--- SKIP` in both the baseline and the mutant log of every one, with the reason `no qualified filesystem here` (`evidence/p2/survivor-skip-reasons.txt`). That run used the default `TMPDIR`, i.e. `/tmp`, which here is **tmpfs**; the store requires ext4 (`store.ErrFilesystem`).

A second environment fact found on the way: `/data` (where the repository lives) is ext4 but mode `0777` and not sticky, so the report-directory path check refuses it too (`a directory in the path is writable by other users or has another owner`). A qualified location here is `~/.cache/<dir>` on `/` (ext4, every path component owned by the user or root, `0700`). `evidence/p2/environment-verification.txt` records OS, kernel, Go version, filesystem types, `TMPDIR`, the path chain and the namespace capabilities.

Rerun on that location, with the new runner and complete per-mutation logs (`evidence/p2/survivor-logs/qualified-run/`): **all 12 are CAUGHT**; the detecting tests execute and the mutants fail them. No genuine survivor, no coverage gap, no change to accepted production behaviour. Nothing was bypassed: the production filesystem requirement is untouched; the tests simply ran where it is met.

The reviewer's hypothesis (unqualified filesystem causing skips) is therefore confirmed for all 12, from logs.

## Consequence for earlier evidence (disclosure)
Every earlier local "targeted test" and "race" run of `internal/engine`, `internal/cli`, `cmd/infraguard` and `internal/netguard` in this environment used the default `TMPDIR` and so **skipped** these integration tests while reporting `ok`. This includes the evidence for P1 and P1-R1. P1 and P1-R1 did not touch the code those tests cover, and the full 124-mutation run on a qualified directory now passes, but the earlier "pass" lines were weaker than they read. Two later runs on a qualified directory (below) are the ones to rely on.

## The runner now (`scripts/qualification/run-mutations.sh`, `classify_gotest.py`)
- Reads `go test -json -count=1 -run '^Name$'` events; exact test name (not a prefix), package identity on path boundaries.
- A test or **any subtest** that skips is `TEST_SKIPPED`; a missing test is `TEST_NOT_RUN`; a build failure is `COMPILE_ERROR`; a crash, an unfinished test or a failed package without a failing test is `INFRA_ERROR`; a timeout is `TIMEOUT`. `CAUGHT` requires the baseline to **pass** having executed and the mutant to **fail** an executed test; `SURVIVED` requires both to execute and pass. A fail beats a skip for the mutant (an executed failing assertion is real evidence); on the baseline any skip is disqualifying.
- Exit is nonzero for every status but `CAUGHT`. The default and the full workflow still run the whole manifest. `--id` and `--milestone` select a subset; an unknown selector is an error.
- Records `environment.txt` (OS, Go, user, `TMPDIR`, filesystem type, selection) with every run.
- netguard detecting tests run through the fixture harness (P2.1), which writes the same JSON events.

## Tests of the runner (written first)
- `test_classify_gotest.py`: 16 cases (pass, fail, skip, skipped child, failed child, fail-over-skip, exact name, "no tests to run", unfinished test, build failure, panic outside the test, garbage, package identity, path-boundary matching, two packages).
- `test-run-mutations.sh`: end to end on a throwaway git module, every status (`CAUGHT`, `SURVIVED`, `TEST_SKIPPED` for a skip and for a skipped subtest, `TEST_NOT_RUN`, `COMPILE_ERROR`, `TIMEOUT`, `INFRA_ERROR`, `BASELINE_FAILED`, `SOURCE_MISMATCH`), nonzero exit, `--id`, `--milestone`, unknown selector, and that the default covers the whole manifest.
- One bug in the new runner was found by running it on the real manifest, not by the tests: `./cmd/...` was matched as the import-path suffix `cmd`, so `TestAuditSignals` (package `cmd/infraguard`) read as not run. Regression test added, fixed.

## Fuzz inventory
`scripts/qualification/fuzz.sh` now lists 11 targets (added `FuzzSpecialUseAgreesWithTheAddressPolicy` and `FuzzSpecialUseISATAPIdentifier`; every `func Fuzz` in the repository is registered). `qualify.yml` says "all eleven targets" and `test-gating.sh` expects 33 invocations. Extended campaigns stay deferred to M1-Q.

## P2-R1: what the P2.0 runner still got wrong (IG-M2-P2-H01, H03)
The independent review reproduced four streams the P2 classifier accepted (PASS without RUN; test PASS then package FAIL; FAIL without RUN or package end; a second execution that never ends), and a harness summary that reported SKIP-then-PASS as one pass. All reproduced again here before the fix (`evidence/p2r1/red/`). The release gate also discarded `go test`'s exit status.
Now: per-execution lifecycle, exact import paths from `go list`, a package end after the tests, an exit status that agrees, a requested execution count; crashes, timeouts and incomplete streams are separate verdicts and never `CAUGHT`; the whole-package accounting uses the same code. **The P2 results "135 of 135 CAUGHT" were judged by the weaker rules**; the P2-R1 full run replaces them.


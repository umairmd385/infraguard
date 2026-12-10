# M2-0 P2: qualification integrity and isolated fixture harness
**Superseded in part by `M2-P2-R1-CLOSURE.md`: the independent review did not accept this submission (IG-M2-P2-H01 to H05, M01, M02, L01).**
Branch `m2/p1-destination-policy`. Base (reviewed): `b4269d3`. Code candidate for the full mutation run: `c07773b`. One later code commit changes only `Makefile` and `.github/workflows/qualify.yml` (see "Last change"); documentation follows.
**Submitted for independent review. Not pushed. No hosted CI. No extended fuzzing.** P3 not started. No check is implemented; the shipped command sends nothing. Production NO-GO.

## P1 documentation (IG-M2-P1R1-L01, L02)
Corrected in `M2-P1-R1-CLOSURE.md` and `CONFIG-SPECIFICATION.md`; acceptance recorded in the register. No P1 production code changed.

## P2.0: qualification integrity (details: `M2-P2-QUALIFICATION-INTEGRITY.md`)
- IG-Q-01 reproduced red, then fixed: results come from `go test -json -count=1`; skipped tests and subtests are `TEST_SKIPPED`.
- **The 12 survivors were all skips** (default `TMPDIR` on tmpfs). Rerun on a qualified ext4 directory: **12 of 12 CAUGHT**. No genuine unresolved mutation, so P2.1 proceeded.
- **Disclosure:** earlier local test and race "passes" of engine, cli, cmd and netguard in this environment, including those submitted for P1 and P1-R1, skipped their integration tests for the same reason.
- Both P1 fuzz targets registered (11 targets); counts updated.

## P2.1: fixture isolation (contract: `M2-P2-FIXTURE-ISOLATION-CONTRACT.md`; inventory: `M2-P2-FIXTURE-INVENTORY.md`)
- `tools/boundarycheck`: structural check of production source (build-tag gate, hooks, destination and trust overrides, environment reads, testing imports). Dependency check by `go list -deps` in the release script.
- `scripts/release/verify-boundary.sh`: structure, dependencies, release build, binary inspection, positive control on a fixture-tag build, zero-packet run of that exact binary with and without fixture switches, and `TestShippedAuditSendsNoPacket` required to execute and pass.
- `scripts/fixture/`: no-egress verifier, `isolate.sh`, fixture test runner, harness tests with a locally built leaky namespace, verifier mutation controls.
- Netguard tests that replace the destination policy fail outside a verified no-egress namespace.
- No production Go file under `internal/` or `cmd/` changed in P2.

## Results (local; `evidence/p2/`)
| Check | Result | Log |
|---|---|---|
| Full mutation manifest, qualified `TMPDIR` | **135 of 135 CAUGHT** (124 existing, 11 new P2) | `full-manifest-final.log`, `full-manifest-final-results.json` |
| Targeted `-race`: netaddr, config, planner, authz, engine, cli, cmd, store, boundarycheck | pass; only gated qualification and helper-process tests skip | `targeted-race.log` |
| Netguard `-race` in the no-egress namespace | 61 passed, 0 failed, 2 gated skips | `fixture-tests-race-netguard.log` |
| Release boundary, including zero-packet and the shipped-command test | verified | `release-boundary.log`, `release/` |
| Isolation harness tests; verifier mutations | pass; 6 of 6 detected | `isolation-harness-tests.log`, `verifier-mutations.log` |
| Runner and classifier tests; gating tests | pass | `green-runner-e2e.log`, `green-classifier.log`, `gating.log` |
| Red-first | runner, classifier, fixture tests outside the namespace | `red-*.log` |
`boundarycheck`'s tests were also written before it (initial failure: undefined symbols); that log was not kept.

## Defects found in my own P2 work and fixed before submission
1. The first verifier read `/sys/class/net`, which shows the host's interfaces from inside a new namespace; the harness test caught it.
2. Three verifier mutations survived because its checks overlapped; each check now has its own control.
3. The runner matched `./cmd/...` wrongly (`TestAuditSignals` read as not run); regression test added.
4. The boundary tool first used `os/exec`, which the existing ADR-0002 test forbids; the dependency check moved to the script and tests, the rule unchanged.
5. **Last change:** the new `make test` and workflow lines would have silently tested fewer packages if `go list` failed; now they fail.

## Not verified, and open
- The edited `qualify.yml` lines have never run on a hosted runner. Its ledger, cancellation and packet-capture netguard steps still call plain `go test`, which now fails by design: **migrate before M1-Q**.
- `make test` was checked by dry run only after the last change. In this working tree `go list ./...` fails because of old, ignored `evidence/` directories holding Go files; use a clean checkout.
- Plain `go test ./...` no longer passes on a host with a network (netguard). This is a developer-workflow change for the reviewer to accept or reject.
- The structural checks are syntactic; reflection, `unsafe` and wrapper packages are P7.

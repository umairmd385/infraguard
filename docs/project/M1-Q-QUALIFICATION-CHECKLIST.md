# M1-Q qualification checklist

**Not executed.** M1-Q is the single integrated qualification of a frozen candidate.
Every item below is open. Prerequisites name what must exist first; criteria say what a
pass is. A skipped, timed-out, blocked or incomplete step is not a pass, and a result
from an earlier commit is not a result for the candidate.

| # | Activity | Prerequisite | Acceptance criteria |
|---|---|---|---|
| 1 | Freeze the candidate | pre-registration gate reviewed (its record is no longer in the tree) | one commit, clean checkout, hashes recorded |
| 2 | Full `make test` | 1 | exit 0; no unexpected skip; netguard in the no-egress fixture |
| 3 | Full mutation manifest | 1 | every entry CAUGHT in one run; compile errors, skips, timeouts and baseline failures counted as failures |
| 4 | Extended fuzzing, every target | 1 | the campaign length in `qualify.yml` completed, no crash, corpus kept |
| 5 | Both Linux architectures, runtime | 1, a host of each | items 2 and 3 on amd64 and arm64 (arm64 on real hardware, not emulation) |
| 6 | Fixture isolation | 1 | harness self-tests; verifier controls; no way out found |
| 7 | Packet-level qualification | 1 | fail-stop boundaries, handshake-only, and the shipped command: zero packets |
| 8 | Accounting reconciliation (IG-M2-P10-L03) | 1 | totals in the ledger equal the packets and records of isolated fixtures, including cancelled runs (missing totals read as unknown) |
| 9 | Resource growth (IG-M2-P10-L01) | 1 | logical, cached and shared operations and ledger size at the largest plan stay inside the disk and ledger limits |
| 10 | Storage, shutdown and crash qualification | 1 | the opt-in suites, repeated shutdown latency, crash at every publication step |
| 11 | Trust bundle compatibility (IG-M2-P5-L02) | 1 | Debian, Ubuntu, RHEL-family, SUSE and Alpine bundles load or are refused as documented; none is weakened |
| 12 | Dependency provenance (IG-M2-P7-L01) | 1 | `go.mod`, `go.sum`, module cache and toolchain match recorded hashes; no replace or vendor surprise |
| 13 | Vulnerability assessment | 1 | `govulncheck` on source and on the built binary, no unreviewed finding |
| 14 | Release boundary | 1 | `verify-boundary.sh` for every target; fixture build detected; zero packets |
| 15 | Hosted CI | 1, owner approval to push | `ci.yml` and `qualify.yml` green on disposable runners; timeout measured |
| 16 | Shared resource budgets across processes | design decision | a mechanism reviewed and tested, or a documented single-process deployment limit |
| 17 | Wired-command qualification | the owner's D-1 authorisation, wired checks (wired: `internal/cli/wire.go`) | traffic only to the configured resolver and declared targets |
| 17a | Mutation-control review | 3 | every control on an early exit that the acceptance point now duplicates is shown to be detected through the point; no control is deleted |
| 18 | Final independent acceptance | 1 to 17 | written acceptance of the frozen candidate |

Checks are now registered and wired; items 16 to 18 are still open. External scanners do
not run (empty manifest), and this list does not yet cover the passive, active,
repository or snapshot modules.

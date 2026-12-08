# M1-C-R1: closure of the independent review of `79ce787`
Date: 2026-12-08. Candidate `f6cf0f9`. **Not an acceptance.** M1-C stays PENDING.
All six findings were reproduced. "Failing first": `red-IR01-04.log`, `red-IR05-06.log`.

| ID | Reproduced | Change | Tests (`internal/netguard/r1_test.go` unless named) | Mutations |
|---|---|---|---|---|
| IR-01 | Released handle still sent a query, connection and request; handshake ran to its timeout | Each handle has its own context, cancelled on release or failure; handle re-checked before each send | `TestReleaseWhile…`, `TestReleaseDuring…`, `TestMisuseCancels…`, `TestTheCheckBefore…` | `RELEASE-CANCEL`, `FAIL-CANCEL`, `AUTHORITY` |
| IR-02 | Address data beside a CNAME was ignored | An alias owner with A, AAAA or data of the asked type makes the reply invalid; nothing is pinned | `TestAliasWithAddressData…`, `TestUnrelatedRecords…` | `CNAME-CONFLICT` |
| IR-03 | Query left after revocation during the audit write; so did a TLS ClientHello | Check immediately before the UDP write, TCP connect to the resolver and TLS handshake | `TestNothingIsSentIfAuthorityEnds…` | `DNS-FINAL-CHECK`, `DNS-TCP-CHECK`, `HELLO-CHECK` |
| IR-04 | Ledger said "answer" for unrelated, alias-only and invalid replies | One function reads the reply for both the ledger and the result; adds alias, invalid, timeout, not-sent | `TestRecordedDNSOutcome…`, `TestNoUsableDNSReply…` | `OUTCOME-VALIDATED`, `OUTCOME-TIMEOUT` |
| IR-05 | Input interpolated into shell code | Environment variable, choice input, `fuzz.sh` accepts 3m, 5m, 10m only; nine targets | `scripts/qualification/test-gating.sh` | none (shell) |
| IR-06 | Skipped capture left the job green | PASS, FAIL, INCOMPLETE; only PASS succeeds. Skips detected; `netguard` race x20 added; capture needs ext4 and keeps evidence on failure | `test-gating.sh` | none (shell) |

Mutation names are prefixed `M1CR1-`.

## Also changed
- `M1C-DNS-ALIASES` and `M1C-DNS-OUTCOME` were re-pointed at the moved code, same invariants.
- `M1C-HANDLE-OWNER` survived once, hidden by the new check. `TestRunsCannotShareHandles` now
  also requires the refusal to be recorded with no intent record.
- `TestSlowAuditWritesCannotBunchWhatIsSent` failed twice in the x20 run of `3ecf759`
  (189 and 192 ms for a 200 ms limit). It timed connections after the TLS handshake. Timed at
  accept in `f6cf0f9`, same limit and tolerance; it still reports 50 ms when the TCP interval
  is counted before the audit write. Logs: `diag-*.log`, `pace-test-*.log`.

## Limits of this closure
- The check before the HTTP write and the one in the TCP dial hook sit behind handle
  cancellation; removing either alone is not detected by a test.
- A CNAME query inspects the asked name only, not later aliases in the same reply.
- A gap remains between the last check and the system call.
- The new workflow has never run on GitHub.
- The author of the fixes wrote this; it is not an independent review.

## Re-review of `f6cf0f9` (2026-12-08): final corrections in `e261a8f`
All three reproduced first (`evidence/m1-c-r2/red-*.log`).

| ID | Reproduced | Change | Test | Mutations |
|---|---|---|---|---|
| IG-M1C-R1-01 | Handle expiring during an audit write still sent queries and a ClientHello | The send-time check reads the handle deadline and the operation context; expiry is recorded and fails the check | `r2_test.go` | `M1CR2-EXPIRY`, `M1CR2-OPERATION-CONTEXT` |
| IG-M1C-R1-02 | Two CNAMEs were returned and kept as an answer | One alias required before it is returned or followed | `TestDirectCNAMEQueryNeedsExactlyOneAlias` | `M1CR2-CNAME-ONE` |
| IG-M1C-R1-03 | Prerequisite steps not counted; exit code 2 passed on for capture only | Prerequisites counted; `mandatory.sh` reports each code | `test-gating.sh` | none (shell) |

Focused checks on `e261a8f`: format, build, vet (amd64, arm64 cross only), `netguard` and
`authz` race x5, gating tests, packet capture, 72 of 72 mutations caught.
**Not repeated on this candidate:** the full local qualification (fuzzing, store tests,
cancellation repetitions, vulnerability scan). The re-review directs that CI provide the
consolidated qualification. Until it does, those results belong to `f6cf0f9`.

## First CI qualification (2026-12-08), commit `5379c21`
- `ci` passed on both architectures: https://github.com/umairmd385/infraguard/actions/runs/47997228628
- `qualify` FAILED: https://github.com/umairmd385/infraguard/actions/runs/47997862594
  - Packet capture could not run on either runner (INCOMPLETE). The cause was not read from
    the logs; the namespace restriction of Ubuntu 24.04 is assumed.
  - arm64 fuzzing was cancelled by the matrix when amd64 failed.
  - Every other step passed on amd64; on arm64 every other step before fuzzing passed.

The workflow was changed (no production code): no fail-fast, the restriction is lifted on
the disposable runner before the capture, and the reason for NOT RUN is reported.

## Second CI qualification (2026-12-08), commit `7c9995a`
https://github.com/umairmd385/infraguard/actions/runs/48012414758
- Packet capture passed on both architectures.
- amd64 FAILED: `FuzzCanonical` found that `hostname.Canonical` accepted "0ℵ" and returned
  "xn--0-0hc", which it then refused. Code unchanged since before M1-C. By reading the
  callers it failed closed (later components canonicalise again and refuse); not tested end
  to end. Fixed: the result must convert to itself. Test, corpus entry and mutation added.

## Third CI qualification (2026-12-08), commit `a45c846`
`ci` (run 48028662122) and `qualify` (run 48033565502) passed on amd64 and arm64.
Details: `M1-C-ACCEPTANCE-REQUEST.md`. Hostname analysis: `M1-C-HOSTNAME-ANALYSIS.md`.


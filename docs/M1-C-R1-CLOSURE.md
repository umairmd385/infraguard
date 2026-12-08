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

# Resource limits
Status: Accepted at M0 (2026-12-04). Single source for limits. Values are starting points to be confirmed by
tests. "Fixed" cannot be configured; otherwise a key in CONFIG-SPECIFICATION may set up
to the maximum.
Zero or negative is an error. Reaching a limit is never silent: the input is rejected,
or the check is ERROR and the run `incomplete`, with a reason code.

| Resource | Default | Maximum | On reaching it |
|---|---|---|---|
| Config file | | 256 KiB fixed | Exit 2 |
| Grants file | | 256 KiB fixed | Exit 3 |
| Approval document | | 10 MiB fixed | Exit 3 |
| Exceptions file | | 256 KiB fixed | Exit 3 |
| Exceptions per file | | 200 fixed | Exit 2 |
| Exception approval document, each | | 10 MiB fixed | Exit 3 |
| Exception lifetime (`not_after` - `not_before`) | | 90 days fixed | Exit 2 |
| Infrastructure snapshot file | | 16 MiB fixed | ERROR `snapshot_unreadable` |
| `infra.max_snapshot_age` | none | 720 h | SKIPPED `snapshot_stale` |
| YAML depth | | 10 fixed | Exit 2 |
| YAML elements per collection / total | | 1 000 / 10 000 fixed | Exit 2 |
| Scalar length | | 4 KiB fixed | Exit 2 |
| Targets per run | 100 | 1 000 | Exit 2 |
| Planned checks per run | | 30 000 fixed | Exit 2 |
| Pending work queue | 100 | 100 fixed | Producer blocks |
| Concurrency | 2 | 10 | |
| New TCP connections/s global; per name or IP | 2; 1 | 20; 5 | Wait |
| DNS queries/s global | 5 | 20 | Wait |
| HTTP requests/s global; per name or IP | 2; 1 | 20; 5 | Wait |
| TCP connections per target per run | | 30 fixed | Check ERROR |
| HTTP requests per target per run | | 10 fixed | Check ERROR |
| DNS queries per run | | 50 000 fixed | Run incomplete |
| Retries (TCP/HTTP; DNS) | 0; 1 | 1; 1 | |
| DNS query timeout | 3 s | 10 s | ERROR |
| Operation timeout; check timeout | 10 s; 30 s | 60 s; 120 s | ERROR |
| Run timeout | 15 min | 4 h | Run aborted |
| DNS message | | 64 KiB fixed | ERROR |
| DNS records per response | | 100 fixed | ERROR |
| Discarded DNS replies per query | | 20 fixed | ERROR |
| CNAME chain | | 8 fixed | ERROR |
| TLS handshake bytes read | | 256 KiB fixed | ERROR |
| Certificates in chain | | 10 fixed | ERROR |
| HTTP response header bytes | | 64 KiB fixed | ERROR |
| HTTP response body | not read | not read | |
| Evidence per observation / total per run | | 8 KiB / 32 MiB fixed | Marked truncated; check ERROR if decision needs it. Over the total, snapshot evidence is left out and its finding kept |
| Findings per check and asset / per run (unaccepted) | | 2 000 / 2 000 fixed | Run incomplete; omitted count recorded, broken down by check and severity (`omitted.by_check`) |
| Accepted findings per run | | 200 fixed | Bounded by the exceptions per file; counted toward no other findings limit, no evidence kept |
| Error message | | 1 KiB fixed | Truncated |
| Audit log per run | | 64 MiB fixed | Stop run; reserved space holds final record |
| Serialized report | | 64 MiB fixed | Summary-only incomplete report |
| Disk per run | | 512 MiB fixed | Stop run |
| Minimum free disk at start | | 600 MiB fixed | Exit 6 |
| Scanner stdout; stderr (M3+) | | 32 MiB; 1 MiB fixed | Kill, ERROR |
| Scanner scratch; memory; processes (M3+) | 256 MiB; 512 MiB; 64 | 1 GiB; 2 GiB; 256 | Kill, ERROR |
| Nuclei time budget per check: 127 requests at the configured rate + 3 s, per HTTPS port | | `check_timeout` | SKIPPED `rate_or_timeout_too_low`, nothing sent |
| Provider response; pages; records (M3+) | | 8 MiB; 100; 10 000 fixed | Marked partial |

A new externally influenced allocation must add a row here and a test.
Per-process rate limits do not coordinate between concurrent runs (LIMITATIONS).

The DNS query limit counts physical attempts; sharing and caching are accounted in
`docs/design/DNS-ACCOUNTING.md`.

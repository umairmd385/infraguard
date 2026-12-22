# CLI specification
Status: Accepted at M0 (2026-12-04). These commands are implemented; the generated flag reference is [CLI-REFERENCE.md](CLI-REFERENCE.md).

| Command | Does | Network | Since |
|---|---|---|---|
| `init [--dir D] [--domain N] [--cluster C] [--account A] [--host H]` | Create a workspace offline: configuration, grants from a supplied approval, collectors, `run.sh`; never overwrites | None | Post-M10 |
| `validate --config F` | Parse; check scope, grant, document digest | None (control proof is not checked) | M1-A, grants M1-B |
| `plan --config F` | Effective config, targets, checks, mandatory set, limits, blockers | None | M1-B |
| `version` | Print version and build information | None | M1-A |
| `doctor` | Platform features; digests of the manifest's scanner binaries | None | M1-A, M3-S |
| `audit --config F [--no-exceptions]` | Run; repository scanning is `activity: repository`; `--no-exceptions` applies no finding exceptions but still validates them | Yes | M1-D, checks M2 |
| `report --input R --format html\|sarif` | Render HTML, or SARIF 2.1.0 | None | M5; SARIF post-M10 |
| `correlate --reports R1[,R2...] [--format text\|json]` | Synthesize cross-layer attack chains, chokepoints, and injection warnings | None | Post-M10 |
| `diff --previous A --current B` | Compare | None | M6 |
| `history --dir D [--format text\|json]` | Inspect verified run directories chronologically | None | M6 |
| `sbom` | Emit CycloneDX 1.5 JSON SBOM and enforce OSI license allowlist | None | M10 |
| `anchor --dir D --run ID [--verify F]` | Export or verify external `ig-anchor-1` audit-ledger/report anchor | None | M10 |
| `discover-script` | Print the read-only discovery script; InfraGuard runs nothing | None | Post-M10 |
| `help [COMMAND]` | Show usage | None | M1-A |

The earlier `secrets` command is removed: a repository path must come from config.

`doctor` verifies a binary's digest before anything else and never executes an
unverified one. Version queries run only inside a qualified sandbox; before M3-S it
only hashes.

`doctor` checks every manifest entry for this platform without running it, and exits 6 if an
enabled scanner is missing or does not match. The shipped manifest is empty, so this build has
no scanner to check.

`report --format sarif` results are about assets, not files: each carries a synthetic artifact
path (`infraguard/<asset kind>/<asset>`). For a run that was not successful the SARIF is still
written, with a warning on stderr and exit 4. The output has not been validated against the
SARIF schema or uploaded to GitHub code scanning.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Execution complete, coverage sufficient, nothing unaccepted at or above `fail_on` |
| 1 | Internal failure |
| 2 | Invalid configuration or usage |
| 3 | Authorization or scope violation before execution; no target contact |
| 4 | Execution incomplete or aborted (cancel, revocation, expiry, runtime block) |
| 5 | Unaccepted findings at or above `fail_on` (`diff`: a regression) |
| 6 | Platform, dependency or sandbox requirement unmet before execution |
| 7 | Complete but coverage insufficient |

Findings accepted by a finding exception (CONFIG-SPECIFICATION) do not count toward
`fail_on`. Nothing else changes: an incomplete run is still 4 and low coverage still 7.
`diff` exits 5 for a new unaccepted finding or a lapsed acceptance.

Order before execution: (a) command-line usage errors, 2; (b) startup refusals, 6:
refused environment variables and unsupported platform, decided before any file is read;
(c) configuration errors, 2; (d) authorization, 3; (e) other unmet requirements, 6.
After: 1, then 5, then 4, then 7, then 0. If required output cannot be written, a result
that would be 0 becomes 1; other codes are kept.

`version` and `help` run on any platform the program builds for. `validate`, `doctor`
success and `audit` require linux/amd64 or linux/arm64.
Exit 0 means the configured policy was satisfied. It does not mean secure. The summary
always prints all three result dimensions.

**Signals.** First SIGINT/SIGTERM cancels and writes an incomplete report; a second exits
immediately, leaving no `report.json`.

**Panics.** Go exits 2 on an unrecovered panic. Recover in every goroutine and map to 1.
Fatal runtime errors cannot be recovered and may still exit 2, so CI must also require
`report.json`. `go run` does not preserve exit codes; test the built binary.

`validate` and `plan` verify grants offline and print what was not verified:
domain control, destination addresses, resolver, reachability. Neither resolves a name.

Stdout carries requested output; diagnostics go to stderr; both pass through redaction.

`--activity` is not accepted (owner decision D-3). A report directory that storage
refuses is exit 6 (D-4); `validate` says it was not checked. External scanners do not run in
this build ([LIMITATIONS.md](LIMITATIONS.md)).

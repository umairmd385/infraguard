# M2 foundation status (after P11)

Production: **NO-GO**. No native check exists, is registered or is wired; the shipped
`audit` plans eleven checks and reports each `SKIPPED not_implemented`. Evidence is
local, linux/amd64 for P5 to P11, with earlier stages on arm64 as recorded. M1-Q has not
run.

| Stage | Subject | Status |
|---|---|---|
| P1, P1-R1 | destination policy | accepted |
| P2 to P2-R2 | qualification integrity, fixture isolation | accepted |
| P3, P3-R1 | outcome auditing, publication distrust | accepted |
| P4 | version-pinned TLS handshake | accepted |
| P5 | immutable trust snapshot | accepted |
| P6 | run locking | accepted |
| P7 | check-package capability boundary | accepted |
| P8 | catalogue and registry | accepted |
| P9, P9-R1 | results, completeness, schema 1.2 | accepted at design level |
| P10 | DNS single flight and accounting | accepted at design level |
| P11 | resolution observation and evidence | **submitted** |

## Controls in force
Destinations refused before any traffic; authorisation per handle; audit intent before and
outcome after every network action, any failed record stopping the guard; one trust
snapshot per run, identified in the ledger and report; one run per report directory;
check packages limited to a listed set of imports and names, none linkable; a registry
that holds nothing and refuses anything outside `internal/checks/`; completeness decided
by the supervisor from guard evidence; partial results never conclusive and never a
complete execution; no report claims what its evidence does not support.

## Open findings and prerequisites
| Item | Needs |
|---|---|
| IG-M2-P9-M01: findings confirmed before a check deadline | submission step; **before any native check is registered** |
| IG-M2-P8-L02: `Supervisor.Checks` map beside the registry | production supervisor takes only validated registrations; before registration |
| IG-M2-P8-L03: callbacks into a check from outside | implementation review; before registration |
| P11 wiring | `Expect` built from guard evidence and population; before registration |
| IG-M2-P9-H01, M02 | guard side delivered in P11; closure depends on the wiring above |
| IG-M2-P4-L02: caller deadline recorded as `cancelled` | accept or fix before wiring |
| IG-M2-P10-L01 to L03 | resource growth and totals reconciliation at M1-Q |
| IG-M2-P5-L02 | other distributions, M1-Q |
| IG-M2-P7-L01 | dependency provenance and build sources, M1-Q |
| Shared cross-process target budgets | production gate |
| Authorisation to wire real checks into the shipped command | owner decision (D-1) |

## Not yet done
M1-Q: full `make test`, the full mutation manifest in one run, fuzzing, packet capture
of a wired command, both architectures, storage and shutdown qualification, hosted CI,
vulnerability assessment, integrated release qualification. M2-A to M2-E (the modules).

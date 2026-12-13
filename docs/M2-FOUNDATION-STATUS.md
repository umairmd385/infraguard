# M2 foundation status (frozen at M2-F1)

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
| P11 | resolution observation and evidence | accepted conditionally at foundation design level (2026-12-13) |
| M2-F0 | foundation closure and pre-registration review | conditionally accepted (2026-12-13) |
| M2-F0-R1 | result acceptance boundary, deadline semantics, scope limits | accepted within its scope (2026-12-13) |
| M2-F1 | evidence timing, final freeze | **submitted** (`docs/M2-F1-CLOSURE.md`, `docs/M2-FOUNDATION-FREEZE.md`) |

## Controls in force
Destinations refused before any traffic; authorisation per handle; audit intent before and
outcome after every network action, any failed record stopping the guard; one trust
snapshot per run, identified in the ledger and report; one run per report directory;
check packages limited to a listed set of imports and names, none linkable; a registry
that holds nothing and refuses anything outside `internal/checks/`; completeness decided
by the supervisor from guard evidence; partial results never conclusive and never a
complete execution; no report claims what its evidence does not support.

## Open findings and prerequisites
The authoritative list, with statuses, criteria and who must approve, is
`docs/M2-PRE-REGISTRATION-GATE.md`. In short: two blocking items remain open
(IG-M2-P9-M01 mechanism awaiting review; IG-M2-P8-L03 delegation review per check), the
wiring that builds scopes from guard evidence does not exist, and registering any check
needs owner authorisation (D-1) after independent review. IG-M2-P9-H01, IG-M2-P9-M02,
IG-M2-P8-L02 and IG-M2-P4-L02 are conditionally accepted, proposed. P10 follow-ups, trust
bundle compatibility, dependency provenance and shared budgets are deferred to M1-Q
(`docs/M1-Q-QUALIFICATION-CHECKLIST.md`, not executed).

## Not yet done
M1-Q: full `make test`, the full mutation manifest in one run, fuzzing, packet capture
of a wired command, both architectures, storage and shutdown qualification, hosted CI,
vulnerability assessment, integrated release qualification. M2-A to M2-E (the modules).

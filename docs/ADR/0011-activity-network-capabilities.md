# ADR-0011: Activity and network are separate; netguard issues scoped handles
Status: Accepted at M0 (2026-12-04). Resolves M0-B02 and M0-B04.

**Decision.**
1. A run has one `activity` and one `network`. The `internal` profile is removed.
2. Checks receive a `Handle`, not a `Target` plus a general dialer. The engine asks
   netguard for it for one check, one asset and one declared operation set. The handle
   is opaque; netguard looks its permissions up in the snapshot and never trusts values
   carried by the caller.
3. A zero, unknown, closed, expired or other-run handle is rejected, logged, and fails
   the check with ERROR.

**Alternatives.** Keep `internal` with a module matrix: still mixes where with what.
Exported `Target` struct with checks on use: Go always allows a zero or hand-built
value, so its contents cannot be authority. Separate process per capability: real
isolation, premature.

**Residual risk.** This prevents programming mistakes and confused-deputy bugs between
modules. It is not a boundary against malicious Go code in the same process, which can
import `net` or use `unsafe`. Review and import checks cover that.

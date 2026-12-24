# ADR-0009: Audit runs on Linux only at first
Status: Accepted at M0 (2026-12-04). Resolves H12.
Note: changed at M1-A-R1. `validate` and `plan` also refuse (exit 6) on other platforms (PLATFORM-SUPPORT).

**Decision.** `audit` and `doctor` sandbox features are supported on Linux. On other
platforms `audit` refuses (exit 6). `validate` and `plan` may run, labelled unsupported,
without filesystem security claims.

**Alternatives.** Ship macOS/Windows with weaker storage guarantees: a silent downgrade,
forbidden by the design principles. Implement all platforms in M1: much more work and
review before any value. Users elsewhere can use the Linux container image once it
exists, with its own limits.

**Residual risk.** Reduces early reach and defers the cross-platform goal.

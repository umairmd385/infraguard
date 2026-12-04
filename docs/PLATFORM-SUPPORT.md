# Platform support
Status: Accepted at M0 (2026-12-04), ADR-0009. Nothing has been tested on any platform.

**M1-A-R1:** `validate` refuses (exit 6) outside linux/amd64 and linux/arm64. amd64 is
the primary platform; arm64 is intended but **not runtime-qualified**; macOS and Windows
are compile-only. The `validate / plan` column below is superseded where it says otherwise.

| Platform | validate / plan | audit (native) | External adapters |
|---|---|---|---|
| Linux amd64, arm64, kernel 5.6+, local filesystem | Planned | Planned | Planned, only on qualified configurations |
| Linux older kernel, or network/FUSE output filesystem | Planned | Refused | Refused |
| macOS, Windows | Refused (exit 6) | Refused (exit 6) | Refused |
| Linux container | Planned | Needs the same kernel features; volume ownership checked | Only if qualified inside that runtime |

The tool probes required features at start (`openat2`, `renameat2` no-replace,
ownership and mode semantics) and refuses if absent. There is no weaker fallback.
Running as root is warned for native checks; adapters never run as root.

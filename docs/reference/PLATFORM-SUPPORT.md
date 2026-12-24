# Platform support
Status: Accepted at M0 (2026-12-04), ADR-0009. Implemented; no platform is qualified (M1-Q pending). CI is configured to run the tests on Ubuntu 24.04, amd64 and arm64.

Every command except `version`, `help`, `sbom`, `discover-script` and `completion` refuses (exit 6) outside linux/amd64 and
linux/arm64. amd64
is the primary platform; arm64 is intended but **not runtime-qualified**; macOS and Windows
are compile-only.

| Platform | validate / plan | audit (native) | External adapters |
|---|---|---|---|
| Linux amd64, arm64, kernel 5.6+, ext2/3/4 report directory | Implemented | Implemented | amd64: Nuclei for `vuln-check` (experimental). arm64 and every other scanner: none enabled |
| Linux, other report filesystem | Implemented | Refused | Refused |
| Linux kernel before 5.6 | Refused (exit 6) | Refused | Refused |
| macOS, Windows | Refused (exit 6) | Refused (exit 6) | Refused |
| Linux container | Implemented | Needs the same kernel features; volume ownership checked | Only if qualified inside that runtime |

The tool probes required features at start (`openat2`, `renameat2` no-replace,
ownership and mode semantics) and refuses if absent. `doctor` and `audit` run these probes, in a
temporary directory, before anything is created; other commands refuse without `openat2`.
There is no weaker fallback.
External scanners additionally need Linux 5.12+ (5.14+ for an exact process limit).
`audit` warns when built-in checks run as root (not for `active` or `repository` runs).
External scanners are refused as root.

## Report storage filesystems (M1-E)
Only the ext2/3/4 family is accepted (they share one identifier). tmpfs, overlay, XFS,
btrfs, NFS, FUSE and all others are refused until qualified. Mount options such as data
journaling modes are not inspected. Tested on one ext4 volume and one kernel.

# M3-S External Scanner Sandbox Design

**Status:** implemented (`internal/sandbox`) and linked into `cmd/infraguard` and `internal/cli`. The wiring gate in section 3 is **not met**: no qualification run or independent review is recorded. `manifest.json` is empty, so no external binary runs.

## 1. Chosen Mechanism (ADR-0003)

InfraGuard selects **rootless Linux namespaces + `pivot_root` + `PR_SET_NO_NEW_PRIVS` + `rlimit`**:

| Control | Enforcement | Verification Target |
|---|---|---|
| Network (`CLONE_NEWNET`) | Isolated empty network namespace for `offline` and `passive` binaries (zero route/NIC; passive provider calls stay native in `netguard`) | Hostile program IPv4/IPv6 TCP/UDP/DNS + Unix/abstract socket escape tests |
| Filesystem (`CLONE_NEWNS` + `pivot_root`) | Fresh private `tmpfs` mounted inside userns, `pivot_root` switches `/`, `/.oldroot` is detached and removed, and `/` is remounted `MS_RDONLY\|MS_NOSUID\|MS_NODEV` (preventing even namespace UID 0 writes via `CAP_DAC_OVERRIDE`); optional read-only (`MS_RDONLY\|MS_NOSUID\|MS_NODEV\|MS_NOEXEC`) input bind mount and single `0700` `MS_NOEXEC` `/scratch` `tmpfs` | Hostile read of `/etc/passwd`, `/input/escape` symlink traversal, writes to `/`, `/bin`, or `/input`, and `exec` inside `/scratch` |
| Manifest integrity (`S16`) | Embedded reviewed JSON manifest (`internal/sandbox/manifest.json`); private binary opened without symlinks, checked for safe ownership/mode, and SHA-256 verified before exec | Tampered manifest, swapped binary, symlinked path, group/world-writable binary |
| Descriptors & Environment (`T30`, `S11`) | `stdin` = `/dev/null`; `stdout`/`stderr` piped through bounded readers; `CLOEXEC` on init pipes; constructed env (`HOME=/scratch`, `TMPDIR=/scratch`, `PATH=/bin`, `LC_ALL=C`) | Hostile `/proc/self/fd` & `os.Environ()` inspection |
| Process containment | `CLONE_NEWUSER` (UID/GID mapped unprivileged), `CLONE_NEWPID` (kernel reaps all namespace descendants when PID 1 exits), `CLONE_NEWIPC`, `CLONE_NEWUTS`, `PR_SET_NO_NEW_PRIVS`, `Setpgid`, `Pdeathsig: SIGKILL`, group `SIGKILL` on cancel | PID 1 namespace verification, `PR_GET_NO_NEW_PRIVS == 1`, descendant group kill on deadline |
| Resource bounds | `RLIMIT_DATA` (`MemoryBytes`), `RLIMIT_FSIZE` (`ScratchBytes`), `/scratch` `tmpfs` `size=ScratchBytes`, `RLIMIT_CPU` (from `Timeout`), `RLIMIT_NOFILE` (`MaxFDCount`), bounded stdout (`32 MiB`), bounded stderr (`1 MiB`) | Stdout/stderr flood kills (`ErrOutputLimit`), `1 MiB` scratch cap, `64 MiB` `RLIMIT_DATA` cap, `RLIMIT_CPU` burn kill |
| Fail-closed startup | Non-Linux platforms refuse immediately (`ErrUnsupportedPlatform`); any failed namespace, mount, or `rlimit` aborts before `unix.Exec` | Cross-platform negative tests |

## 2. Manifest Rules (`SCANNER-ADAPTER-SPEC.md`)

1. Manifest is embedded at compile time (`//go:embed manifest.json`) — operators cannot supply or override entries at runtime.
2. M3-S permits only `offline` and `passive` classes (`active` remains forbidden until M4-S).
3. Data arguments passed to external tools are validated via `ValidateDataArg` (`S09` / `T05`: rejects `-`-prefixed values, NUL/control characters, and empty values).
4. Secrets (`API` tokens) are never accepted in argv or manifest entries.

## 3. Qualification & Integration Gate

- Rule during M3-S: `internal/sandbox` is **not imported** by `cmd/infraguard` or `internal/cli` (no longer true). The shipped command must still import no `os/exec` (`TestShippedBinaryNetworksOnlyThroughNetguard`).
- **Not met:** wiring `internal/sandbox` into `cmd/infraguard` for external passive adapters (`M3`) requires green execution of `qualify_linux_test.go` on `linux/amd64` and `linux/arm64` plus independent security review per [DEVELOPMENT-ROADMAP](DEVELOPMENT-ROADMAP.md).
- **Known limitation (M3-S):** Without root or delegated systemd/cgroup v2 controllers (`pids.max`), live concurrent fork-count ceilings (`Limits.Procs`) are not bounded via `RLIMIT_NPROC` inside single-UID rootless namespaces because Linux `RLIMIT_NPROC` counts all threads across the real host UID; `CLONE_NEWPID` + `RLIMIT_CPU` + `RLIMIT_DATA` + process-group `SIGKILL` bound process lifetime and clean teardown instead. External passive provider network access stays in Go (`netguard`) per [SCANNER-ADAPTER-SPEC](SCANNER-ADAPTER-SPEC.md); any future passive binary requiring direct provider egress must add a `netguard`-backed local forwarder before execution (such a forwarder now exists: `internal/netguard/provider_egress.go`).

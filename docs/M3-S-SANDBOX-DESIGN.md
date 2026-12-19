# M3-S External Scanner Sandbox Design

**Status:** M3-S foundation implemented in isolation (`internal/sandbox`, unlinked from `cmd/infraguard` pending Linux qualification and independent review).

## 1. Chosen Mechanism (ADR-0003)

InfraGuard selects **rootless Linux namespaces + `pivot_root` + `PR_SET_NO_NEW_PRIVS` + `rlimit`**:

| Control | Enforcement | Verification Target |
|---|---|---|
| Network (`CLONE_NEWNET`) | Isolated empty network namespace for `offline` and `passive` binaries (zero route/NIC; passive provider calls stay native in `netguard`) | Hostile program IPv4/IPv6 TCP/UDP/DNS + Unix/abstract socket escape tests |
| Filesystem (`CLONE_NEWNS` + `pivot_root`) | Fresh private `tmpfs` mounted inside userns; `pivot_root` switches `/` and detaches old host root; optional read-only (`MS_RDONLY\|MS_NOSUID\|MS_NODEV\|MS_NOEXEC`) input bind mount and single `0700` `/scratch` | Hostile read of `/etc/passwd`, `$HOME`, config, grants, or `/reports` |
| Manifest integrity (`S16`) | Embedded reviewed JSON manifest (`internal/sandbox/manifest.json`); private binary opened without symlinks, checked for safe ownership/mode, and SHA-256 verified before exec | Tampered manifest, swapped binary, symlinked path, group/world-writable binary |
| Descriptors & Environment (`T30`, `S11`) | `stdin` = `/dev/null`; `stdout`/`stderr` piped through bounded readers; `CLOEXEC` on init pipes; constructed env (`HOME=/scratch`, `TMPDIR=/scratch`, `PATH=/bin`, `LC_ALL=C`) | Hostile `/proc/self/fd` & `os.Environ()` inspection |
| Process containment | `CLONE_NEWUSER` (UID/GID mapped unprivileged), `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `PR_SET_NO_NEW_PRIVS`, `Setpgid`, `Pdeathsig: SIGKILL`, group `SIGKILL` on cancel | PID visibility, privilege gain check, descendant kill on cancel |
| Resource bounds | `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`, bounded stdout (`32 MiB`), bounded stderr (`1 MiB`) | Output-flood kill (`ErrOutputLimit`), file-size & process limits |
| Fail-closed startup | Non-Linux platforms refuse immediately (`ErrUnsupportedPlatform`); any failed namespace, mount, or `rlimit` aborts before `unix.Exec` | Cross-platform negative tests |

## 2. Manifest Rules (`SCANNER-ADAPTER-SPEC.md`)

1. Manifest is embedded at compile time (`//go:embed manifest.json`) — operators cannot supply or override entries at runtime.
2. M3-S permits only `offline` and `passive` classes (`active` remains forbidden until M4-S).
3. Data arguments passed to external tools are validated via `ValidateDataArg` (`S09` / `T05`: rejects `-`-prefixed values, NUL/control characters, and empty values).
4. Secrets (`API` tokens) are never accepted in argv or manifest entries.

## 3. Qualification & Integration Gate

- `internal/sandbox` is intentionally **not imported** by `cmd/infraguard` or `internal/cli` during M3-S, keeping `TestShippedBinaryNetworksOnlyThroughNetguard` (`no os/exec in shipped command`) passing.
- Wiring `internal/sandbox` into `cmd/infraguard` for external passive adapters (`M3`) requires green execution of `qualify_linux_test.go` on `linux/amd64` and `linux/arm64` plus independent security review per [DEVELOPMENT-ROADMAP](DEVELOPMENT-ROADMAP.md).

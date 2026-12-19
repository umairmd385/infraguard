# M4-S Active Network & Repository Sandbox Design

**Status:** M4-S sandbox containment (`internal/sandbox`, `internal/netguard` `ActiveEgress`) and M4 active/repository adapters (`internal/active`, `internal/repo`, `internal/netguard` `VerifyControl`, `internal/cli` wiring) implemented on branch `m4-s`, with bundled scanner binaries returning `SKIPPED binary_unavailable` until release packaging adds signed/reviewed scanner digests per [SCANNER-ADAPTER-SPEC](SCANNER-ADAPTER-SPEC.md).

## 1. Chosen Active & Repository Containment Mechanism (ADR-0003)

InfraGuard extends M3-S rootless Linux namespaces with **host-side `netguard.ActiveEgress` over a private Unix domain socket bind-mounted into an empty `CLONE_NEWNET` namespace**:

| Area | Enforcement | Qualification Evidence |
|---|---|---|
| Active network containment | Child runs inside isolated `CLONE_NEWNET` (`lo` only, zero route, zero raw/UDP/ICMP/DNS sockets). Only `/run/egress.sock` (mode `0600` in `0555` `/run`) is bind-mounted from `netguard.StartActiveEgress` | Hostile direct `tcp4`, `udp4`, `tcp6`, `ip4:icmp`, host Unix, and abstract sockets fail in-namespace; `HTTP CONNECT` to disallowed IP, disallowed port, DNS hostname, or `GET` fails (`403`/`405`) |
| Address, port & rate bounds | `ActiveEgress` permits only `HTTP CONNECT <ip>:<port>` where `<ip>` is inside `ActivePolicy.CIDRs` + `PublicDestination`/`PrivateDestination`, `<port>` is in `ActivePolicy.Ports`, total dials <= `MaxConnections`, and pacing enforces `RatePerSecond`; `net.Dialer.Control` re-checks IP+port right before `connect()` | `TestActiveEgressPolicyAddressPortAndRateContainment` verifies live echo relay (`200`), 2/s pacing (`>= 900ms` for 3 connects), and `429` beyond `MaxConnections`; `TestLinuxSandboxM4SActiveAndRepoQualification` verifies enforcement across namespace |
| Repository tree isolation (`M4`) | `Spec.RepoDir` verified symlink-free via ancestor `Lstat`, bind-mounted `MS_RDONLY\|MS_NOSUID\|MS_NODEV\|MS_NOEXEC` at `/repo` inside pivoted rootfs | Hostile read of `/repo/escape` symlink (`/etc/passwd`), `/repo` write, and `/repo/hook.sh` execution all fail (`qualify_linux_test.go`) |
| Manifest active class | `ParseManifest` permits `"active"` alongside `"offline"` and `"passive"` | `TestParseManifestValidation` |

## 2. Boundary & Limitations

- `internal/sandbox` retains zero `net`, `net/http`, or `os/exec` imports (`TestOnlyNetguardImportsNetworking`, `TestShippedBinaryNetworksOnlyThroughNetguard`, `tools/boundarycheck`).
- **Limitation:** Rootless `CLONE_NEWNET` + `/run/egress.sock` contains TCP connect active workflows (`HTTP CONNECT` / `nmap --proxies`, `nuclei -proxy`, `zap`); raw SYN or arbitrary UDP probes inside an unprivileged container remain disallowed (`ADR-0003` trade-off: no host root/privileged nftables daemon).
- **Wiring gate:** Attaching `ActiveEgress` and `RepoDir` adapters to `cmd/infraguard` / `internal/cli` waits for green `M4-S` Linux CI qualification (`amd64` and `arm64`) and independent review before starting **M4**.

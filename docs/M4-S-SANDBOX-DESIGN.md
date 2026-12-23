# M4-S Active Network & Repository Sandbox Design

**Status:** containment and M4 active/repository adapters are implemented and wired into `internal/cli`. `internal/sandbox/manifest.json` holds Nuclei for linux/amd64 only (experimental, shipped without the arm64 run and independent review this document requires); other external scanners return `SKIPPED binary_unavailable`. The "Qualification Evidence" column names tests in the code; no qualification run or independent review is recorded.

## 1. Chosen Active & Repository Containment Mechanism (ADR-0003)

InfraGuard extends M3-S rootless Linux namespaces with **host-side `netguard.ActiveEgress` over a private Unix domain socket bind-mounted into an empty `CLONE_NEWNET` namespace**:

| Area | Enforcement | Qualification Evidence |
|---|---|---|
| Active network containment | Child runs inside isolated `CLONE_NEWNET` (`lo` only, zero route, zero raw/UDP/ICMP/DNS sockets). Only `/run/egress.sock` (mode `0600` in `0555` `/run`) is bind-mounted from `netguard.StartActiveEgress` | Hostile direct `tcp4`, `udp4`, `tcp6`, `ip4:icmp`, host Unix, and abstract sockets fail in-namespace; `HTTP CONNECT` to disallowed IP, disallowed port, DNS hostname, or `GET` fails (`403`/`405`) |
| Address, port & rate bounds | `ActiveEgress` permits only `HTTP CONNECT <ip>:<port>` (**not met:** it also forwards a plain absolute-URL `http://` request to an allowed `<ip>:<port>`) where `<ip>` is inside `ActivePolicy.CIDRs` + `PublicDestination`/`PrivateDestination`, `<port>` is in `ActivePolicy.Ports`, total dials <= `MaxConnections`, and pacing enforces `RatePerSecond`; `net.Dialer.Control` re-checks IP+port right before `connect()` | `TestActiveEgressPolicyAddressPortAndRateContainment` verifies live echo relay (`200`), 2/s pacing (`>= 900ms` for 3 connects), and `429` beyond `MaxConnections`; `TestLinuxSandboxM4SActiveAndRepoQualification` verifies enforcement across namespace |
| Repository tree isolation (`M4`) | `Spec.RepoDir` verified symlink-free via ancestor `Lstat`, bind-mounted `MS_RDONLY\|MS_NOSUID\|MS_NODEV\|MS_NOEXEC` at `/repo` inside pivoted rootfs | Hostile read of `/repo/escape` symlink (`/etc/passwd`), `/repo` write, and `/repo/hook.sh` execution all fail (`qualify_linux_test.go`) |
| Manifest active class | `ParseManifest` permits `"active"` alongside `"offline"` and `"passive"` | `TestParseManifestValidation` |

## 2. Boundary & Limitations

- `internal/sandbox` retains zero `net`, `net/http`, or `os/exec` imports (`TestOnlyNetguardImportsNetworking`, `TestShippedBinaryNetworksOnlyThroughNetguard`, `tools/boundarycheck`).
- **Limitation:** raw SYN and arbitrary UDP probes remain disallowed (ADR-0003). The namespace only reaches the proxy, and `nmap --proxies` does not carry its port scan, so the nmap checks are switched off until an invocation is shown to work.
- **Wiring gate (not met: the adapters are already wired):** Attaching `ActiveEgress` and `RepoDir` adapters to `cmd/infraguard` / `internal/cli` waits for green `M4-S` Linux CI qualification (`amd64` and `arm64`) and independent review before starting **M4**.

# ADR-0003: External scanners need a qualified OS-enforced boundary
Status: Accepted at M0 (2026-12-04). Mechanism chosen at M3-S, **before any external binary executes**.
Note (2026-12-22): chosen mechanism is rootless namespaces with a host-side egress proxy (M3-S and M4-S sandbox designs). Independent review is pending, the manifest is empty and nothing executes. **Not met:** process count bound, and limiting active egress to the run's addresses (SAFETY-CONTRACT G3).

**Problem.** A subprocess ignores in-process scope checks. Its flags are requests,
not enforcement.

**Decision.** No external program (passive, active or offline) executes until the
sandbox for its class has passed qualification:

| Area | Must be shown with a hostile test program |
|---|---|
| Network | Only the run's IPs/ports (passive: provider endpoints; offline: nothing); IPv4, IPv6, TCP, UDP, ICMP, raw, DNS, Unix and abstract sockets; packet rate |
| Filesystem | Only its inputs (read-only) and one scratch directory; no host home, config, grants or reports |
| Descriptors and environment | Nothing inherited beyond stdio; scrubbed environment |
| Processes | No privilege gain; process count bounded; all descendants die on cancel |
| Resources | CPU, memory, disk and output caps enforced |
| Failure | If any control cannot be established, the program is not started |

Qualification is repeated per mechanism, distribution/kernel family and release. A
per-run canary is a smoke test only, not proof. No override flag.

| Candidate | Trade-off |
|---|---|
| Rootless user + network namespace with a userspace network | No root; raw scans and rate accuracy limited; distribution restrictions |
| Privileged helper writing nftables rules | Accurate; adds a privileged component |
| Container with operator-provisioned egress policy | Familiar; Docker socket access is root-equivalent |
| Proxy only; trust scanner flags | Rejected |

**Consequences.** Linux only. Native checks do not use the sandbox.
**Residual risk.** Kernel flaws; configurations that were not qualified.

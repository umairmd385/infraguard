# Architecture
Status: Accepted at M0 (2026-12-04). Implemented as described, except where marked. Not qualified (M1-Q) and not externally reviewed.

```
 config, grants, approval doc          (read once, hashed)
        |
 [config] strict parse
        |
 [authz] ---> refuse (exit 2/3; no target contact)
        |  immutable Snapshot  <--- [watcher] change/expiry/clock => cancel
 [planner] ---> plan, mandatory checks
        |
 [store+audit] opened first; no traffic without them
        |
 [engine/supervisor] budgets, deadlines, states
     |  asks for Handle(check, asset, operations)
     v
 [netguard] <--- Handle ---- [checks]          [adapters] --> [sandbox] --> program
  resolver, destination policy, pinning, limits            (manifest empty: none runs)
     |                           |                    |
  network                    [evidence] capture + redact
                                 |
                  [findings] --> [policy: execution, outcome, coverage]
                                 |
                  [output sink] --> report, stdout, stderr
```

| Package | Responsibility | Network |
|---|---|---|
| `cmd/infraguard` | Flags, wiring, panic and signal handling, exit code | No |
| `internal/cli` | Commands, check wiring (`wire.go`), audit orchestration | No |
| `internal/config`, `internal/safefile` | Safe read, strict parse, validate | No |
| `internal/authz` | Canonicalise, authorize, build Snapshot, watch it | No |
| `internal/netguard` | Handles, DNS, destination policy, dial, rate and operation budgets | **Only this** |
| `internal/planner` | Check catalogue, offline plan | No |
| `internal/engine` | Schedule, cancel, check states, coverage policy | No |
| `internal/checks/*` | Native checks | Through a Handle |
| `internal/passive` | Shodan and Censys clients; subfinder and amass adapters | Through a Handle; child only |
| `internal/active`, `internal/repo`, `internal/sandbox` | External scanner adapters and their sandbox | Child only |
| `internal/infra` | Offline evaluation of AWS, Kubernetes and host snapshots | No |
| `internal/findings` (evidence included), `report`, `history`, `inventory`, `store`, `audit`, `supplychain`, `output` | Data handling; `output` is the only writer of user-visible text | No |

**M1-B-R1:** the "immutable Snapshot" and watcher above are one `authz.Run` (ADR-0013),
which netguard must require for every handle.

## Capability contract (ADR-0011)
The planner's catalogue gives each check its ID, module and whether it is mandatory by
default; a native check also declares its version and operation set. For each execution
netguard issues a Handle bound to run, check, asset, operations and deadline; the port is
fixed at 443 and budgets are kept by the guard. Operations are `dns:<name>:<type>`,
`tcp:443`, `tls`, `http:GET`, `provider:<name>`, `sandbox:<name>`, `control:verify`,
`active:egress` and `snapshot:offline`. The Handle is opaque; netguard re-checks on
every call against the Snapshot, including expiry and cancellation. Handles are closed
when the check ends and cannot be reused or shared between checks.

Decision for every connection: activity allows module AND asset in scope and not excluded
AND operation and port allowed AND destination allowed for the network AND snapshot valid.
Authorization (may we assess this asset) and destination policy (may we send packets to
this address) are separate tests; both must pass. **Not met** by the two egress proxies for
external scanners, which take no Handle (SAFETY-CONTRACT G1, G2).

## Connections
HTTP/1.1 only, keep-alive and connection reuse disabled, redirects handled by InfraGuard,
so each request is one counted connection.

## Trust boundaries
B1 operator files to process; B2 process to resolver; B3 process to targets;
B4 process to subprocess; B5 process to disk and terminal; B6 process to providers;
B7 environment and OS to process; B8 between concurrent runs and between modules.

## Extension
Cloud, Kubernetes and host modules evaluate exported snapshot files offline; cloud and
Kubernetes need a grant. Live API access is not implemented; it would need its own egress
allowlist. The core imports no provider SDK.

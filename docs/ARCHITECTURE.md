# Architecture
Status: Accepted at M0 (2026-12-04); not yet verified by implementation.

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
  resolver, destination policy, pinning, limits                  (qualified only)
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
| `internal/config` | Safe read, strict parse, validate | No |
| `internal/authz` | Canonicalise, authorize, build Snapshot, watch it | No |
| `internal/netguard` | Handles, DNS, destination policy, dial, rate and operation budgets | **Only this** |
| `internal/engine` | Schedule, cancel, check states, coverage policy | No |
| `internal/checks/*` | Native checks | Through a Handle |
| `internal/adapters/*`, `internal/sandbox` | M3+ | Child only |
| `internal/evidence`, `findings`, `report`, `store`, `audit`, `output` | Data handling; `output` is the only writer of user-visible text | No |

**M1-B-R1:** the "immutable Snapshot" and watcher above are one `authz.Run` (ADR-0013),
which netguard must require for every handle.

## Capability contract (ADR-0011)
A check declares ID, version, activity, module, operation set, asset kinds and whether it
is mandatory by default. For each execution netguard issues a Handle bound to run, check,
asset, operations, ports, budget and deadline. Operations are `dns:<type>`, `tcp:<port>`,
`tls`, `http:GET`. The Handle exposes only the permitted methods; netguard re-checks on
every call against the Snapshot, including expiry and cancellation. Handles are closed
when the check ends and cannot be reused or shared between checks.

Decision for every connection: activity allows module AND asset in scope and not excluded
AND operation and port allowed AND destination allowed for the network AND snapshot valid.
Authorization (may we assess this asset) and destination policy (may we send packets to
this address) are separate tests; both must pass.

## Connections
HTTP/1.1 only, keep-alive and connection reuse disabled, redirects handled by InfraGuard,
so each request is one counted connection.

## Trust boundaries
B1 operator files to process; B2 process to resolver; B3 process to targets;
B4 process to subprocess; B5 process to disk and terminal; B6 process to providers;
B7 environment and OS to process; B8 between concurrent runs and between modules.

## Extension
Cloud and Kubernetes modules add credentialed API operations with their own egress
allowlist and grant values. The core imports no provider SDK; packaging is decided at M7.

# ADR-0019: The guard owns the cluster transport

Status: Implemented. Locally verified on Linux amd64. Not qualified or
independently reviewed. Supersedes the transport placement of ADR-0017 and the
result check of ADR-0018.

## Transport

ADR-0018 left `internal/kubecollect` as a second package with network access.
That exception is removed. `internal/netguard.Cluster` now:

- reads the binding and token from the run; no other package may
  (`TestOnlyNetguardImportsNetworking` checks this);
- offers four reads and writes each method, path, query, header and body itself.
  The only caller-supplied value is a list's continue token, at most 4 KiB and
  query-encoded;
- dials only the pinned address, with TLS verified against the pinned CA and
  name, no proxy, redirect or DNS;
- refuses link-local, cloud metadata, unspecified, multicast and address
  transition forms even when pinned. Private and loopback servers are allowed;
- bounds requests (202), bytes (8 MiB each, 64 MiB in all), rate (10 a second)
  and time, and ends with the caller, the run or the storage;
- records intent before sending and the outcome, with the response's SHA-256,
  before returning the body.

`kubecollect` has no network import and never sees the token. These remain code
boundaries inside one process.

The one socket call outside the guard is `socketpair(AF_UNIX)` in
`internal/sandbox/worker_linux.go`. It has no address and reaches nothing else;
the architecture test pins its file, count and family.

## Result integrity

This section described a broker that re-derived a worker's result. ADR-0020
removed both. Response digests in the ledger let a holder of the raw responses
check them; InfraGuard does not retain raw responses, because pod objects carry
environment values that can hold secrets. The API server and its CA remain
trusted.

## Containment

The collector is still not confined by the operating system. Evaluated:

| Option | Finding |
|---|---|
| Network namespace for the collector | Reaching the cluster needs a veth pair and filtering, which needs privilege |
| seccomp | Cannot inspect the address a `connect` names |
| Landlock TCP rules | Unprivileged; restricts ports, not addresses. Needs the collector in its own process with the ledger reached over IPC. Candidate |
| `systemd --user` `IPAddressDeny=` | Accepted and **not enforced** (probed on Ubuntu 26.04) |
| systemd system unit `IPAddressDeny=`/`IPAddressAllow=` | Independently enforced by the service manager. Needs an administrator |

Required deployment where independent endpoint enforcement is needed: a system
unit, run as a dedicated unprivileged user, naming only the API server address:

```ini
[Service]
Type=oneshot
User=infraguard
IPAddressDeny=any
IPAddressAllow=192.0.2.1/32
NoNewPrivileges=yes
ExecStart=/usr/local/bin/infraguard audit --config /etc/infraguard/k8s.yaml
```

This example has not been run or qualified.

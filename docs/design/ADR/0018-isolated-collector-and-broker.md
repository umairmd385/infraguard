# ADR-0018: Isolated collector worker behind a restricted broker

Superseded for the collector by [ADR-0020](0020-remove-collector-worker.md); the sandbox worker it describes is kept.

Status: Implemented. Locally verified on Linux amd64 with ext4. Not qualified:
no arm64 run, hosted qualification run or independent review. The transport
placement and result check below were changed by
[ADR-0019](0019-guard-owned-cluster-transport.md).

## Decision

A grant with `connection_isolation: isolated_worker` splits native Kubernetes
collection into two processes.

- The **broker** is the InfraGuard process. It holds the binding and token,
  dials the pinned address, verifies TLS, records each request in the ledger and
  enforces expiry.
- The **worker** is the same executable started again in new user, network,
  mount, PID, IPC and UTS namespaces. It turns API responses into the snapshot.

They share one socket pair made for that run.

### Protocol, version 1

A frame is a version byte, a type byte, a 4-byte big-endian length and the
payload. The broker sends `start` (target name) and `page` (one API response,
at most 8 MiB). The worker can send only `namespaces` and `pods`, both with an
empty payload, and `snapshot` (at most 16 MiB). It cannot express a host, path,
query, header or continue token. Any other version, type or length, a request
after the last page, or a snapshot before both lists end aborts the collection.

The broker accepts a snapshot only if it is byte for byte the one it derives
from the responses itself ([ADR-0019](0019-guard-owned-cluster-transport.md)).

### Worker restrictions

| Area | Restriction |
|---|---|
| Network | Own namespace with only a down loopback; `socket` and `socketpair` refused |
| Privilege | No capabilities, locked securebits, `no_new_privs`, seccomp |
| Files | Empty read-only tmpfs root, no `/proc` or `/dev`, a noexec scratch tmpfs |
| Descriptors | Inherited ones are closed; only the channel is a socket |
| Environment and credentials | Empty apart from two runtime settings; the token is never sent |
| Processes | `execve`, `fork` and non-thread `clone` refused |
| Resources | Memory, CPU, task, descriptor and file-size limits |
| Lifetime | Killed when the run ends or the broker dies; PID 1 of its namespace |

### Fail closed

Before the first request: the containment canary used for scanners must pass,
the worker must report that its restrictions are in place, and the broker must
read the same from `/proc/<pid>` (capabilities, `NoNewPrivs`, seccomp mode,
namespaces, interfaces, routes and descriptors). Any failure records
`isolation:failed` and ends the collection with no request sent. There is no
fallback to in-process collection. Root and non-Linux hosts are refused.

## What this does not provide

- The broker is **not** confined by the operating system. Its restriction to the
  pinned endpoint is application code, as in ADR-0017. A compromised broker
  process has the host's network and the token.
- The broker decodes and transforms the same responses, so isolating the worker
  does not reduce what that process parses.
- The kernel, the broker, the InfraGuard executable and the API server with its
  CA are trusted. There is no privileged setup component.
- There is no cgroup limit; memory is bounded per process by `RLIMIT_DATA`.
- Hosts that restrict unprivileged user namespaces are refused.
- AWS, host and external tool collection are unchanged.

## Alternatives

A container does not by itself remove the network from the parsing code and adds
a runtime to trust. Running the broker in its own namespace with a veth pair and
a packet filter needs privileged setup. Landlock port rules for the broker would
restrict ports but not addresses, and remain a candidate.

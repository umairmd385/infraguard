# ADR-0017: Grant-pinned native Kubernetes collection

Status: Implemented, locally tested in memory. Linux runtime qualification open.

## Decision

The audit path accepts one Kubernetes cluster and an optional
`infra.kubernetes_connection_file`. The selected grant must contain
`connection_sha256` for the exact binding bytes. The binding pins a literal
IP and port, TLS server name, CA, kube-system namespace UID, expected username
and the SHA-256 of a private static bearer token file. The authorization run
watches the config, grant, approval, binding and token. A grant must explicitly
acknowledge `connection_isolation: application_only`. Changes or expiry
cancel requests. A guard records admission and outcomes before results are used.

The native client uses direct TCP to the pinned address, verifies TLS against
the pinned CA and name, refuses redirects, ignores proxies, and does not read
kubeconfig, resolve DNS, invoke credential plugins or refresh credentials.
Only the fixed SelfSubjectReview request and GETs for kube-system, namespaces
and pods are permitted. The review is a non-persisted Kubernetes authentication
API operation. Pagination, response size, total bytes, time and resource counts
are bounded. Identity and cluster checks precede inventory reads.

This is application-enforced transport restriction. It is not an OS firewall
or a process sandbox. A compromised process or host can bypass it. A trusted
API server and CA, correct grant enrollment and a separately provisioned
least-privilege token remain necessary. The client cannot prove that the token
has no other permissions. Use the [minimal role](../../../internal/infra/k8s_native_readonly_clusterrole.yaml)
and independently review all other bindings. A rotated token requires a new
binding and grant digest.

Only current pods and namespace labels are collected. Workload completeness is
marked partial because controller templates and ServiceAccount defaults are
not collected. RBAC and network policy sections remain unknown. No AWS native
collector is implemented. Legacy quick scans and generated collection scripts
require an explicit unsafe opt-in. Offline snapshot evaluation remains available.

## Alternatives

Kubeconfig and cloud CLI execution can invoke plugins, discover endpoints and
refresh credentials outside the transport policy. A general SDK can have the
same problem through its credential and endpoint chains. An OS network namespace
with a separate broker could provide stronger process isolation, but requires
platform qualification and a separate credential protocol. This design keeps
the initial native surface small and leaves that stronger boundary open.

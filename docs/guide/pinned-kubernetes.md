# Pinned Kubernetes collection

Use `audit` with a Kubernetes grant for recorded authorization. The native
collector currently reads pods and namespace labels only. Other checks can
remain unknown. Legacy `scan` and generated `run.sh` collectors run local tools
outside the guard and require explicit unsafe opt-in.

## Prepare the binding

Have the cluster owner provision a short-lived static bearer token for a
least-privilege identity. Review the [native role](../../internal/infra/k8s_native_readonly_clusterrole.yaml)
and all other bindings for that identity. Obtain the API IP, port, TLS name,
CA, kube-system namespace UID and expected authenticated username through a
trusted administrative channel. This collector does not support exec plugins,
kubeconfig, DNS endpoints, token refresh or AWS credentials.

Place the token in a private file beside the binding, mode 0600. Keep the
configuration and its files in a trusted directory. The binding is JSON with
these fields. Replace every example value with independently verified data.

```json
{
  "version": 1,
  "endpoint": "192.0.2.1:443",
  "server_name": "cluster.example",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "cluster_uid": "namespace-uid",
  "username": "system:serviceaccount:security:auditor",
  "token_file": "token",
  "token_sha256": "<sha256 of exact token file bytes>"
}
```

In the audit configuration set `infra.kubernetes_connection_file: binding.json`
instead of `infra.snapshot_file`. Declare exactly one cluster in scope. In the
selected Kubernetes grant add `connection_sha256` with the SHA-256 of the
exact binding file and `connection_isolation: application_only`. It
acknowledges that the connection is restricted by application code, not by the
operating system. Without it the run is refused. (`isolated_worker` was removed
before any release; see [ADR-0020](../design/ADR/0020-remove-collector-worker.md).)
Have the approver review the binding before issuing the grant. Never put the
token in the binding, command line or logs.

```bash
infraguard validate --config k8s.yaml
infraguard plan --config k8s.yaml
# Run only after approval and independent endpoint and credential verification.
infraguard audit --config k8s.yaml
```

If the token expires or rotates, obtain a new token, update the binding and
approve its new digest. Redirects, identity mismatches, changed files and
unavailable ledger storage fail closed. The process that holds the token
restricts its connections in application code, which does not constrain a
compromised InfraGuard process.

For independent enforcement of the endpoint, run the audit under the system unit
shown in [ADR-0019](../design/ADR/0019-guard-owned-cluster-transport.md). A
`systemd --user` unit does not enforce address rules.

When `k8s-workloads` is selected, native collection also lists Deployments,
StatefulSets, DaemonSets, Jobs and CronJobs. The read-only role includes these
list permissions. Unavailable controller reads leave workload coverage partial.
No Secret values are requested.

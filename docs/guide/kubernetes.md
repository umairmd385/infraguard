# Check a Kubernetes cluster

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

**Checks:** privileged and root workloads, host paths, service account tokens, RBAC grants and escalation paths, network policies, Pod Security Admission labels, IRSA roles, externally routed admin UIs, Redis, pgAdmin, RedisInsight and Kong admin Services inside the cluster, and declared AI ports.

A script reads the cluster with `kubectl` (`get` and `list` only) and writes a JSON snapshot, which `infraguard` checks offline.

## You need

- `kubectl` and `python3`.
- Read access as in [k8s_readonly_clusterrole.yaml](../../internal/infra/k8s_readonly_clusterrole.yaml). Apply the role and bind it to the identity you use, or use one that can already read these objects.
- A written [approval](getting-started.md#approvals).

## Run it

```bash
kubectl config current-context       # is this the right cluster?
infraguard init --dir ~/ig-k8s --cluster my-cluster \
  --approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
~/ig-k8s/run.sh
```

If `run.sh` refuses because the current context has another name, and you are sure it is the same cluster:

```bash
INFRAGUARD_KUBE_CONTEXT=my-context ~/ig-k8s/run.sh
```

## Who can gain more than they were given

The `k8s.escalation` check reports bindings that let a subject:

- grant itself roles
- impersonate users, groups or ServiceAccounts
- reach the kubelet (`nodes/proxy`)
- exec into pods
- create or change workloads
- mint ServiceAccount tokens
- approve certificates
- change admission webhooks

It also shows paths, step by step, from a subject to control of the cluster. In the short view of `scan`:

```
  CRITICAL  ServiceAccount:ci/deployer  can reach control of the cluster, …
                                        → can exec into pods in argocd, so as ServiceAccount:argocd/controller, which has cluster-admin
```

The last step of a path says why the account it reaches matters: it has cluster-admin or wildcard rules, or can grant itself roles or impersonate. Powers that hold in one namespace only are listed under `STRONG PERMISSIONS IN A NAMESPACE`.

An exec step may rest on `get` on `pods/exec`, which allows exec only before Kubernetes 1.35. The cluster version is not collected, so check it.

A path shows what the permissions allow, not that it works. Check each step against its bindings, and read the [limits](../reference/LIMITATIONS.md#kubernetes-escalation-k8sescalation). A snapshot from an older collector gives `UNKNOWN`; collect again.

## What is read

Running pods, and the templates of Deployments, StatefulSets, DaemonSets, CronJobs and Jobs, so a workload scaled to zero is still checked. Custom controllers are seen only through their pods. See [limitations](../reference/LIMITATIONS.md).

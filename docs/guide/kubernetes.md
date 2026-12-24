# Check a Kubernetes cluster

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

**Checks:** privileged and root workloads, host paths, service account tokens, RBAC grants, network policies, Pod Security Admission labels, IRSA roles, externally routed admin UIs and declared AI ports.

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

## What is read

Running pods, and the templates of Deployments, StatefulSets, DaemonSets, CronJobs and Jobs, so a workload scaled to zero is still checked. Custom controllers are seen only through their pods. See [limitations](../reference/LIMITATIONS.md).

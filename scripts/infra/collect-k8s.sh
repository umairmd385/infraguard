#!/usr/bin/env bash
# Read-only Kubernetes cluster posture snapshot collector matching M8 K8sSnapshot schema.
# Reads only the 7 allowlisted resources in internal/infra/k8s_readonly_clusterrole.yaml
# and aggregates identical controller replicas (DaemonSet/Deployment/StatefulSet/Job) so
# bounded audit reports retain maximum unique workload signal.
set -euo pipefail

out="${1:-k8s-snapshot.json}"
umask 077

python3 - "$out" <<'PY'
import datetime, json, os, re, subprocess, sys

out_path = sys.argv[1]

def kget(res, all_ns=True):
    cmd = ["kubectl"]
    # Every read names the same context, even if the current one is switched.
    if os.environ.get("INFRAGUARD_KUBE_CONTEXT"):
        cmd += ["--context", os.environ["INFRAGUARD_KUBE_CONTEXT"]]
    cmd += ["get", res]
    if all_ns:
        cmd.append("-A")
    cmd.extend(["-o", "json"])
    raw = subprocess.check_output(cmd)
    return json.loads(raw).get("items", [])

namespaces = kget("namespaces", False)
pods = kget("pods", True)
netpols = kget("networkpolicies", True)
roles = kget("roles", True)
croles = kget("clusterroles", False)
rbs = kget("rolebindings", True)
crbs = kget("clusterrolebindings", False)

crole_map = {r["metadata"]["name"]: r.get("rules", []) for r in croles}
role_map = {(r["metadata"].get("namespace", ""), r["metadata"]["name"]): r.get("rules", []) for r in roles}
ai_ports = {11434, 6333, 6334, 19530}

def controller_owner(pod):
    """Names the thing that stays the same across redeploys and schedules."""
    meta = pod.get("metadata", {})
    labels = meta.get("labels") or {}
    for o in meta.get("ownerReferences") or []:
        kind = o.get("kind", "")
        name = o.get("name", "")
        if not kind or not name:
            continue
        if kind == "ReplicaSet":
            # Only the controller's own hash label marks a suffix as generated.
            for label, parent in (("pod-template-hash", "Deployment"), ("rollouts-pod-template-hash", "Rollout")):
                suffix = "-" + labels.get(label, "")
                if len(suffix) > 1 and name.endswith(suffix):
                    return parent, name[:-len(suffix)]
        if kind == "Job":
            # CronJobs name each Job <cronjob>-<scheduled unix minutes>.
            m = re.match(r"^(.+)-\d{8}$", name)
            if m:
                return "CronJob", m.group(1)
        if kind == "Node":
            # Static pods are <manifest name>-<node name>.
            node = "-" + (pod.get("spec", {}).get("nodeName") or name)
            pod_name = meta.get("name", "unknown")
            return "StaticPod", pod_name[:-len(node)] if pod_name.endswith(node) else pod_name
        return kind, name
    return "Pod", meta.get("name", "unknown")

grouped = {}
for p in pods:
    meta = p.get("metadata", {})
    spec = p.get("spec", {})
    ns = meta.get("namespace", "default")
    okind, oname = controller_owner(p)
    containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
    pod_sc = spec.get("securityContext") or {}

    privileged = any((c.get("securityContext") or {}).get("privileged") is True for c in containers)
    host_ns = bool(spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"))

    pod_non_root = pod_sc.get("runAsNonRoot") is True or (isinstance(pod_sc.get("runAsUser"), int) and pod_sc.get("runAsUser") > 0)
    def c_non_root(c):
        sc = c.get("securityContext") or {}
        if sc.get("runAsNonRoot") is True:
            return True
        if sc.get("runAsNonRoot") is False:
            return False
        if isinstance(sc.get("runAsUser"), int):
            return sc.get("runAsUser") > 0
        return pod_non_root
    run_as_non_root = bool(containers) and all(c_non_root(c) for c in containers)

    host_path = any("hostPath" in v for v in (spec.get("volumes") or []))
    automount = spec.get("automountServiceAccountToken") is not False
    writable_rootfs = any((c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True for c in containers)
    exposed_ai = any(
        port.get("containerPort") in ai_ports
        for c in containers
        for port in (c.get("ports") or [])
    )

    gkey = (ns, okind, oname)
    cur = grouped.get(gkey)
    if cur is None:
        wname = oname if okind == "Pod" else f"{okind.lower()}/{oname}"
        grouped[gkey] = {
            "namespace": ns,
            "name": wname,
            "owner_kind": okind,
            "owner_name": oname,
            "replicas": 1,
            "privileged": privileged,
            "host_namespace": host_ns,
            "run_as_non_root": run_as_non_root,
            "host_path_mounts": host_path,
            "automount_sa_token": automount,
            "writable_rootfs": writable_rootfs,
            "exposed_ai_port": exposed_ai,
        }
    else:
        cur["replicas"] += 1
        cur["privileged"] = cur["privileged"] or privileged
        cur["host_namespace"] = cur["host_namespace"] or host_ns
        cur["run_as_non_root"] = cur["run_as_non_root"] and run_as_non_root
        cur["host_path_mounts"] = cur["host_path_mounts"] or host_path
        cur["automount_sa_token"] = cur["automount_sa_token"] or automount
        cur["writable_rootfs"] = cur["writable_rootfs"] or writable_rootfs
        cur["exposed_ai_port"] = cur["exposed_ai_port"] or exposed_ai

workloads = [grouped[k] for k in sorted(grouped)]

def analyze_rules(rules):
    wildcard = False
    secrets = False
    for rule in rules or []:
        verbs = rule.get("verbs") or []
        resources = rule.get("resources") or []
        api_groups = rule.get("apiGroups") or []
        if "*" in verbs or "*" in resources or "*" in api_groups:
            wildcard = True
        if ("secrets" in resources or "*" in resources) and any(v in verbs for v in ("get", "list", "watch", "*")):
            secrets = True
    return wildcard, secrets

rbac_bindings = []
for b in crbs:
    bname = b["metadata"]["name"]
    rr = b.get("roleRef") or {}
    rname = rr.get("name", "")
    rules = crole_map.get(rname, []) if rr.get("kind") == "ClusterRole" else []
    wildcard, secrets = analyze_rules(rules)
    cadmin = rr.get("kind") == "ClusterRole" and rname == "cluster-admin"
    for s in b.get("subjects") or []:
        sname = s.get("name", "")
        sns = s.get("namespace", "")
        subj = f"{s.get('kind', 'Unknown')}:{sns + '/' if sns else ''}{sname}"
        rbac_bindings.append({
            "name": f"crb/{bname}",
            "subject": subj,
            "system_subject": sname.startswith("system:"),
            "cluster_admin": cadmin,
            "wildcard_rules": wildcard,
            "grants_secrets": secrets,
        })

for b in rbs:
    bns = b["metadata"].get("namespace", "default")
    bname = b["metadata"]["name"]
    rr = b.get("roleRef") or {}
    rname = rr.get("name", "")
    rules = crole_map.get(rname, []) if rr.get("kind") == "ClusterRole" else role_map.get((bns, rname), [])
    wildcard, secrets = analyze_rules(rules)
    for s in b.get("subjects") or []:
        sname = s.get("name", "")
        sns = s.get("namespace", "")
        subj = f"{s.get('kind', 'Unknown')}:{sns + '/' if sns else ''}{sname}"
        rbac_bindings.append({
            "name": f"rb/{bns}/{bname}",
            "subject": subj,
            "system_subject": sname.startswith("system:"),
            "cluster_admin": False,
            "wildcard_rules": wildcard,
            "grants_secrets": secrets,
        })

np_counts = {ns["metadata"]["name"]: 0 for ns in namespaces}
for np in netpols:
    ns = np["metadata"].get("namespace", "default")
    np_counts[ns] = np_counts.get(ns, 0) + 1

metadata = {"exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
# The name this cluster has in scope.clusters; kubectl context names differ.
if os.environ.get("INFRAGUARD_CLUSTER"):
    metadata["target"] = os.environ["INFRAGUARD_CLUSTER"]

snap = {
    "metadata": metadata,
    "workloads": workloads,
    "rbac_bindings": rbac_bindings,
    "network_policies": [{"namespace": ns, "policy_count": c} for ns, c in sorted(np_counts.items())],
}

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, mode=0o700, exist_ok=True)
with open(out_path, "w") as f:
    json.dump(snap, f, indent=2)
os.chmod(out_path, 0o600)
print(f"Wrote read-only K8s snapshot to {out_path} (controllers={len(workloads)} from pods={len(pods)}, rbac={len(rbac_bindings)}, namespaces={len(np_counts)})")
PY

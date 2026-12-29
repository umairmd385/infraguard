#!/usr/bin/env bash
# Read-only Kubernetes cluster posture snapshot collector matching M8 K8sSnapshot schema.
# Reads only the allowlisted resources in internal/infra/k8s_readonly_clusterrole.yaml
# and aggregates identical controller replicas (DaemonSet/Deployment/StatefulSet/Job) so
# bounded audit reports retain maximum unique workload signal.
set -euo pipefail

out="${1:-k8s-snapshot.json}"
umask 077

python3 -I - "$out" <<'PY'
import datetime, json, os, re, subprocess, sys

out_path = sys.argv[1]

def kget(res, all_ns=True, stderr=None):
    cmd = ["kubectl"]
    # Every read names the same context, even if the current one is switched.
    if os.environ.get("INFRAGUARD_KUBE_CONTEXT"):
        cmd += ["--context", os.environ["INFRAGUARD_KUBE_CONTEXT"]]
    cmd += ["get", res]
    if all_ns:
        cmd.append("-A")
    cmd.extend(["-o", "json"])
    raw = subprocess.check_output(cmd, stderr=stderr)
    return json.loads(raw).get("items", [])

incomplete = []

def optional(section, res, crd=False):
    """Items, [] when the CRD is not installed, or None (section incomplete)."""
    try:
        return kget(res, True, subprocess.PIPE)
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or b"").decode(errors="replace")
        if crd and "doesn't have a resource type" in err:
            return []
        sys.stderr.write(f"WARNING: {res} not read: {err}")
        if section not in incomplete:
            incomplete.append(section)
        return None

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

# A ServiceAccount can turn the token off for every pod that does not say
# otherwise. Unread, the token counts as mounted.
accounts = optional("service_accounts", "serviceaccounts")
no_token = {(a["metadata"].get("namespace", "default"), a["metadata"]["name"])
            for a in accounts or [] if a.get("automountServiceAccountToken") is False}

grouped = {}

def add(ns, okind, oname, spec, pods_seen):
    """Merges one pod or pod template into its workload, keeping the riskier value."""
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
    writable_rootfs = any((c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True for c in containers)
    exposed_ai = any(
        port.get("containerPort") in ai_ports
        for c in containers
        for port in (c.get("ports") or [])
    )

    sa_name = spec.get("serviceAccountName") or "default"
    automount = spec.get("automountServiceAccountToken")
    if automount is None:
        automount = (ns, sa_name) not in no_token
    # A projected volume mounts a token whatever the automount setting says.
    automount = automount or any("serviceAccountToken" in s for v in spec.get("volumes") or []
                                 for s in (v.get("projected") or {}).get("sources") or [])
    gkey = (ns, okind, oname)
    cur = grouped.get(gkey)
    if cur is None:
        wname = oname if okind == "Pod" else f"{okind.lower()}/{oname}"
        grouped[gkey] = {
            "namespace": ns,
            "name": wname,
            "owner_kind": okind,
            "owner_name": oname,
            "replicas": pods_seen,
            "privileged": privileged,
            "host_namespace": host_ns,
            "run_as_non_root": run_as_non_root,
            "host_path_mounts": host_path,
            "automount_sa_token": automount,
            "writable_rootfs": writable_rootfs,
            "exposed_ai_port": exposed_ai,
            "service_account_names": [sa_name],
        }
    else:
        cur["replicas"] += pods_seen
        cur["service_account_names"] = sorted(set(cur["service_account_names"]) | {sa_name})
        cur["privileged"] = cur["privileged"] or privileged
        cur["host_namespace"] = cur["host_namespace"] or host_ns
        cur["run_as_non_root"] = cur["run_as_non_root"] and run_as_non_root
        cur["host_path_mounts"] = cur["host_path_mounts"] or host_path
        cur["automount_sa_token"] = cur["automount_sa_token"] or automount
        cur["writable_rootfs"] = cur["writable_rootfs"] or writable_rootfs
        cur["exposed_ai_port"] = cur["exposed_ai_port"] or exposed_ai

# Pods and controller templates, for the images each service selects.
selectable = list(pods)
for p in pods:
    okind, oname = controller_owner(p)
    # A finished pod keeps its workload listed, but runs nothing.
    running = (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")
    add(p.get("metadata", {}).get("namespace", "default"), okind, oname, p.get("spec", {}), int(running))


RBAC, CERTS = "rbac.authorization.k8s.io", "certificates.k8s.io"
WRITE = "create update patch"
# Permissions that lead to more permissions: (power, API group, verbs, resources).
POWERS = (
    # get: websocket exec needs no create before 1.35.
    ("exec", "", "get create", "pods/exec pods/attach"),
    # Patching a pod can change its image.
    ("exec", "", "patch update", "pods pods/ephemeralcontainers"),
    ("run-workloads", "", "create", "pods"),
    ("run-workloads", "", WRITE, "replicationcontrollers"),
    ("run-workloads", "apps", WRITE, "deployments statefulsets daemonsets replicasets"),
    ("run-workloads", "batch", WRITE, "jobs cronjobs"),
    ("mint-tokens", "", "create", "serviceaccounts/token"),
    ("impersonate", "", "impersonate", "users groups serviceaccounts"),
    ("bind", RBAC, "bind", "roles clusterroles"),
    ("escalate", RBAC, "escalate", "roles clusterroles"),
    ("write-bindings", RBAC, WRITE, "rolebindings clusterrolebindings"),
    ("write-roles", RBAC, WRITE, "roles clusterroles"),
    ("kubelet", "", "get create", "nodes/proxy"),
    ("approve", CERTS, "update patch", "certificatesigningrequests/approval"),
    # "sign" is the approve verb on signers.
    ("sign", CERTS, "approve", "signers"),
    ("admission", "admissionregistration.k8s.io", WRITE,
     "validatingwebhookconfigurations mutatingwebhookconfigurations"),
)

# What a RoleBinding cannot grant, whatever its role says. bind on clusterroles
# stays: it is checked in the binding's namespace. escalate is checked on the
# role write, which for a ClusterRole has no namespace.
CLUSTER_SCOPED = {
    "impersonate": {"users", "groups"},
    "write-bindings": {"clusterrolebindings"},
    "write-roles": {"clusterroles"},
    "escalate": {"clusterroles"},
    "kubelet": {"nodes/proxy"},
    "approve": {"certificatesigningrequests/approval"},
    "sign": {"signers"},
    "admission": {"validatingwebhookconfigurations", "mutatingwebhookconfigurations"},
}

def matches(granted, wanted):
    return "*" in granted or wanted in granted

def resource_matches(granted, wanted):
    if matches(granted, wanted):
        return True
    # As upstream RBAC: "*/exec" matches, "pods/*" does not.
    subresource = wanted.partition("/")[2]
    return bool(subresource) and "*/" + subresource in granted

def covers(rule, group, resource):
    return (matches(rule.get("apiGroups") or [], group)
            and resource_matches(rule.get("resources") or [], resource))

def can_apply(rules, group, resource, names):
    """Whether one of names can be created by patching or updating it."""
    return any(covers(r, group, resource)
               and any(matches(r.get("verbs") or [], v) for v in ("patch", "update"))
               and (not r.get("resourceNames") or set(names) & set(r["resourceNames"]))
               for r in rules)

def powers_of(rules, namespaced):
    """A power is limited only if every rule granting it names resourceNames."""
    rules = rules or []
    limited = {}
    impersonates_identity = False
    for power, group, verbs, resources in POWERS:
        for resource in resources.split():
            if namespaced and resource in CLUSTER_SCOPED.get(power, ()):
                continue
            for rule in rules:
                if not covers(rule, group, resource):
                    continue
                names = rule.get("resourceNames")
                # A plain create carries no name, so a rule naming some grants
                # it only on a subresource, or through server-side apply.
                if not any(matches(rule.get("verbs") or [], v)
                           and (v != "create" or not names or "/" in resource
                                or can_apply(rules, group, resource, names))
                           for v in verbs.split()):
                    continue
                limited[power] = limited.get(power, True) and bool(names)
                if power == "impersonate" and resource != "groups":
                    impersonates_identity = True
    # A group can only be impersonated along with a user.
    if not impersonates_identity:
        limited.pop("impersonate", None)
    return [{"power": p, "limited": limited[p]} for p in sorted(limited)]

def analyze_rules(rules):
    wildcard = False
    secrets = False
    for rule in rules or []:
        verbs = rule.get("verbs") or []
        resources = rule.get("resources") or []
        api_groups = rule.get("apiGroups") or []
        if "*" in verbs or "*" in resources or "*" in api_groups:
            wildcard = True
        if (matches(api_groups, "") and matches(resources, "secrets") and not rule.get("resourceNames")
                and any(matches(verbs, v) for v in ("get", "list", "watch"))):
            secrets = True
    return wildcard, secrets

rbac_bindings = []
for b in crbs:
    bname = b["metadata"]["name"]
    rr = b.get("roleRef") or {}
    rname = rr.get("name", "")
    rules = crole_map.get(rname, []) if rr.get("kind") == "ClusterRole" else []
    wildcard, secrets = analyze_rules(rules)
    powers = powers_of(rules, False)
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
            "powers": powers,
        })

for b in rbs:
    bns = b["metadata"].get("namespace", "default")
    bname = b["metadata"]["name"]
    rr = b.get("roleRef") or {}
    rname = rr.get("name", "")
    rules = crole_map.get(rname, []) if rr.get("kind") == "ClusterRole" else role_map.get((bns, rname), [])
    wildcard, secrets = analyze_rules(rules)
    powers = powers_of(rules, True)
    for s in b.get("subjects") or []:
        sname = s.get("name", "")
        sns = s.get("namespace", "")
        if not sns and s.get("kind") == "ServiceAccount":
            sns = bns
        subj = f"{s.get('kind', 'Unknown')}:{sns + '/' if sns else ''}{sname}"
        rbac_bindings.append({
            "name": f"rb/{bns}/{bname}",
            "subject": subj,
            "system_subject": sname.startswith("system:"),
            "cluster_admin": False,
            "wildcard_rules": wildcard,
            "grants_secrets": secrets,
            "powers": powers,
        })

def rule_is_open(rule, peers_key):
    """Whether a rule lets traffic of any port to or from anyone."""
    if rule.get("ports"):
        return False
    peers = rule.get(peers_key) or []
    return not peers or any(
        (p.get("ipBlock") or {}).get("cidr") in ("0.0.0.0/0", "::/0")
        # Every pod of every namespace.
        or (p.get("namespaceSelector") == {} and not p.get("podSelector"))
        for p in peers)

np_counts = {ns["metadata"]["name"]: 0 for ns in namespaces}
# Directions a policy selecting every pod isolates, and those a rule opens again.
isolated, opened = set(), set()
for np in netpols:
    ns = np["metadata"].get("namespace", "default")
    np_counts[ns] = np_counts.get(ns, 0) + 1
    spec = np.get("spec") or {}
    types = spec.get("policyTypes") or ["Ingress"] + (["Egress"] if spec.get("egress") else [])
    selector = spec.get("podSelector") or {}
    every_pod = not selector.get("matchLabels") and not selector.get("matchExpressions")
    for direction, rules, peers_key in (("Ingress", "ingress", "from"), ("Egress", "egress", "to")):
        if direction not in types:
            continue
        if every_pod:
            isolated.add((ns, direction))
        # Policies add up, so an open rule on any pods leaves those pods open.
        if any(rule_is_open(r, peers_key) for r in spec.get(rules) or []):
            opened.add((ns, direction))

def ref(obj):
    meta = obj.get("metadata", {})
    return {"namespace": meta.get("namespace", "default"), "name": meta.get("name", "")}

def only(obj, wanted):
    """Keeps the annotations the evaluator reads; others may hold anything."""
    return {k: v for k, v in sorted((obj.get("metadata", {}).get("annotations") or {}).items()) if wanted(k)}

INGRESS_ANNOTATIONS = ("kubernetes.io/ingress.class", "kubernetes.io/ingress.allow-http",
                       "traefik.ingress.kubernetes.io/router.entrypoints",
                       "nginx.ingress.kubernetes.io/ssl-redirect", "nginx.ingress.kubernetes.io/force-ssl-redirect",
                       "alb.ingress.kubernetes.io/listen-ports", "alb.ingress.kubernetes.io/ssl-redirect",
                       "alb.ingress.kubernetes.io/actions.ssl-redirect", "alb.ingress.kubernetes.io/certificate-arn",
                       "alb.ingress.kubernetes.io/scheme", "alb.ingress.kubernetes.io/group.name")
SERVICE_ANNOTATIONS = ("service.beta.kubernetes.io/aws-load-balancer-scheme",
                       "service.beta.kubernetes.io/aws-load-balancer-internal",
                       "service.beta.kubernetes.io/aws-load-balancer-type",
                       "service.beta.kubernetes.io/load-balancer-source-ranges",
                       "service.beta.kubernetes.io/azure-load-balancer-internal",
                       "networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type")

extra = {}

# A controller scaled to zero, or whose pods were cleaned up, still has its template.
templates_unread = False
for res, kind, path in (
    ("deployments.apps", "Deployment", ("template",)),
    ("statefulsets.apps", "StatefulSet", ("template",)),
    ("daemonsets.apps", "DaemonSet", ("template",)),
    ("cronjobs.batch", "CronJob", ("jobTemplate", "spec", "template")),
    ("jobs.batch", "Job", ("template",)),
):
    items = optional("workloads", res)
    if items is None:
        templates_unread = True
        continue
    for obj in items:
        template = obj.get("spec", {})
        for field in path:
            template = template.get(field) or {}
        ns = obj.get("metadata", {}).get("namespace", "default")
        okind, oname = kind, obj.get("metadata", {}).get("name", "")
        if kind == "Job":
            # Named like its pods are: a CronJob's Job belongs to the CronJob.
            okind, oname = controller_owner({"metadata": {"ownerReferences": [{"kind": kind, "name": oname}]}})
        add(ns, okind, oname, template.get("spec") or {}, 0)
        selectable.append({"metadata": dict(template.get("metadata") or {}, namespace=ns), "spec": template.get("spec") or {}})

workloads = [grouped[k] for k in sorted(grouped)]

# Secrets are never read; a ServiceAccount's role annotation is all that is kept.
if accounts is not None:
    extra["service_accounts"] = []
    for sa in accounts:
        arn = (sa.get("metadata", {}).get("annotations") or {}).get("eks.amazonaws.com/role-arn")
        if arn:
            extra["service_accounts"].append(dict(ref(sa), role_arn=arn))

items = optional("services", "services")
if items is not None:
    extra["services"] = []
    for svc in items:
        spec = svc.get("spec", {})
        selector = spec.get("selector") or {}
        r = ref(svc)
        images = sorted({
            c["image"]
            for p in selectable
            if selector and p.get("metadata", {}).get("namespace", "default") == r["namespace"]
            and selector.items() <= (p["metadata"].get("labels") or {}).items()
            for c in p.get("spec", {}).get("containers") or []
            if c.get("image")
        })
        extra["services"].append(dict(
            r, type=spec.get("type", "ClusterIP"), load_balancer_class=spec.get("loadBalancerClass", ""),
            source_ranges=spec.get("loadBalancerSourceRanges") or [],
            # A named targetPort is left out; the service port still counts.
            ports=sorted({v for x in spec.get("ports") or [] for v in (x.get("port"), x.get("targetPort"))
                          if isinstance(v, int)}),
            annotations=only(svc, lambda k: k in SERVICE_ANNOTATIONS), images=images))

# A service's images may come only from a template that was not read.
if templates_unread and "services" not in incomplete:
    incomplete.append("services")

items = optional("ingresses", "ingresses.networking.k8s.io")
if items is not None:
    extra["ingresses"] = []
    for ing in items:
        spec = ing.get("spec", {})
        annotations = only(ing, lambda k: k in INGRESS_ANNOTATIONS)
        backends = [spec.get("defaultBackend") or {}]
        for rule in spec.get("rules") or []:
            backends += [p.get("backend") or {} for p in (rule.get("http") or {}).get("paths") or []]
        extra["ingresses"].append(dict(
            ref(ing), tls=bool(spec.get("tls")), annotations=annotations,
            backends=sorted({b["service"]["name"] for b in backends if (b.get("service") or {}).get("name")}),
            **{"class": spec.get("ingressClassName") or annotations.get("kubernetes.io/ingress.class", "")}))

items = optional("gateways", "gateways.gateway.networking.k8s.io", crd=True)
if items is not None:
    extra["gateways"] = []
    for g in items:
        spec = g.get("spec", {})
        annotations = dict((spec.get("infrastructure") or {}).get("annotations") or {},
                           **(g.get("metadata", {}).get("annotations") or {}))
        extra["gateways"].append(dict(
            ref(g), **{"class": spec.get("gatewayClassName", "")},
            annotations={k: v for k, v in sorted(annotations.items()) if k in SERVICE_ANNOTATIONS},
            listeners=[{"name": l.get("name", ""), "protocol": l.get("protocol", ""), "port": l.get("port", 0)}
                       for l in spec.get("listeners") or []]))

def redirects_https(rule):
    return any(f.get("type") == "RequestRedirect" and (f.get("requestRedirect") or {}).get("scheme") == "https"
               for f in rule.get("filters") or [])

items = optional("http_routes", "httproutes.gateway.networking.k8s.io", crd=True)
if items is not None:
    extra["http_routes"] = []
    for route in items:
        spec = route.get("spec", {})
        r = ref(route)
        rules = spec.get("rules") or []
        parents = []
        for p in spec.get("parentRefs") or []:
            if p.get("kind", "Gateway") != "Gateway":
                continue
            parent = {"name": p.get("name", "")}
            for src, dst in (("namespace", "namespace"), ("sectionName", "section_name"), ("port", "port")):
                if p.get(src):
                    parent[dst] = p[src]
            parents.append(parent)
        backends = sorted({
            (b.get("namespace") or r["namespace"], b["name"])
            for rule in rules for b in rule.get("backendRefs") or []
            if b.get("kind", "Service") == "Service" and b.get("name")
        })
        extra["http_routes"].append(dict(
            r, parents=parents, https_redirect=bool(rules) and all(redirects_https(x) for x in rules),
            backends=[{"namespace": n, "name": s} for n, s in backends]))

metadata = {"exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "powers_recorded": True}
# The name this cluster has in scope.clusters; kubectl context names differ.
if os.environ.get("INFRAGUARD_CLUSTER"):
    metadata["target"] = os.environ["INFRAGUARD_CLUSTER"]

if incomplete:
    metadata["incomplete"] = incomplete

snap = {
    "metadata": metadata,
    "namespaces": [
        {"name": n["metadata"]["name"],
         "pod_security_enforce": (n["metadata"].get("labels") or {}).get("pod-security.kubernetes.io/enforce", "")}
        for n in namespaces
    ],
    "workloads": workloads,
    "rbac_bindings": rbac_bindings,
    "network_policies": [
        {"namespace": ns, "policy_count": c,
         "default_deny_ingress": (ns, "Ingress") in isolated - opened,
         "default_deny_egress": (ns, "Egress") in isolated - opened}
        for ns, c in sorted(np_counts.items())
    ],
    **extra,
}

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, mode=0o700, exist_ok=True)
with open(out_path, "w") as f:
    json.dump(snap, f, indent=2)
os.chmod(out_path, 0o600)
print(f"Wrote read-only K8s snapshot to {out_path} (controllers={len(workloads)} from pods={len(pods)}, rbac={len(rbac_bindings)}, namespaces={len(np_counts)})")
PY

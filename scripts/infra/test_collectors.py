"""Runs each snapshot collector against fake aws/kubectl/docker/sshd commands."""

import json
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
a = [x for x in sys.argv[1:] if x not in ("--output", "json")]
deny = os.environ.get("FAKE_DENY", "").split(",")
if os.environ.get("FAKE_UNREACHABLE") and os.environ["FAKE_UNREACHABLE"] in a:
    with open(os.environ["FAKE_CALLS"], "a") as log:
        print(" ".join(a[:2]), file=log)
    print('Connect timeout on endpoint URL: "https://unreachable.example/"', file=sys.stderr); sys.exit(255)
op = a[1]
if a[0] == "s3control":
    op = "account-public-access-block"
if "--region" in a and op + "@" + a[a.index("--region") + 1] in deny:
    sys.stderr.write("An error occurred (AccessDenied)\n"); sys.exit(254)
if op in deny:
    sys.stderr.write("An error occurred (AccessDenied)\n"); sys.exit(254)
if "--max-items" in a:
    sys.stderr.write("lists must not be truncated\n"); sys.exit(2)
region = a[a.index("--region") + 1] if "--region" in a else ""
def allow(action, resource="*", **extra):
    return dict({"Effect": "Allow", "Action": action, "Resource": resource}, **extra)
out = {
 "get-caller-identity": {"Account": "123456789012"},
 "get-account-summary": {"SummaryMap": {"AccountMFAEnabled": 1}},
 "describe-regions": {"Regions": [{"RegionName": "eu-west-1"}, {"RegionName": "us-east-1"}]},
 "get-account-authorization-details": {
   "UserDetailList": [
     {"UserName": "boss", "Path": "/", "GroupList": ["admins"], "UserPolicyList": [], "AttachedManagedPolicies": []},
     {"UserName": "ops", "Path": "/", "GroupList": [], "UserPolicyList": [{"PolicyDocument": {"Statement": [allow("iam:*")]}}], "AttachedManagedPolicies": []},
     {"UserName": "dev", "Path": "/", "GroupList": [], "UserPolicyList": [{"PolicyDocument": {"Statement": allow("iam:PassRole")}}], "AttachedManagedPolicies": []}],
   "GroupDetailList": [{"GroupName": "admins", "GroupPolicyList": [{"PolicyDocument": {"Statement": [allow("*")]}}], "AttachedManagedPolicies": []}],
   "RoleDetailList": [{"RoleName": "ci", "Path": "/", "RolePolicyList": [], "AttachedManagedPolicies": [{"PolicyArn": "arn:p"}]},
                      {"RoleName": "root-like", "Path": "/", "RolePolicyList": [{"PolicyDocument": {"Statement": [allow("*")]}}], "AttachedManagedPolicies": []},
                      {"RoleName": "linked", "Path": "/aws-service-role/y/", "RolePolicyList": [{"PolicyDocument": {"Statement": [allow("*")]}}], "AttachedManagedPolicies": []},
                      {"RoleName": "svc", "Path": "/aws-service-role/x/", "RolePolicyList": [{"PolicyDocument": {"Statement": [allow("sts:AssumeRole")]}}], "AttachedManagedPolicies": []}],
   "Policies": [{"Arn": "arn:p", "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {"Statement": [allow(["iam:CreatePolicyVersion"]), allow("sts:AssumeRole", Condition={"x": 1})]}}]}]},
 "list-buckets": {"Buckets": [{"Name": "b1"}]},
 "get-public-access-block": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}},
 "get-bucket-policy-status": {"PolicyStatus": {"IsPublic": False}},
 "describe-vpcs": {"Vpcs": []},
 "describe-security-groups": {"SecurityGroups": [{"GroupId": "sg-" + region, "VpcId": "v", "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
 "describe-instances": {"Reservations": []},
 "describe-trails": {"trailList": [{"Name": "t", "TrailARN": "arn:t", "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}]},
 "get-trail-status": {"IsLogging": True},
}
out.update(json.loads(os.environ.get("FAKE_OUT", "{}")))
if op not in out:
    sys.stderr.write("An error occurred (NoSuchPublicAccessBlockConfiguration)\n"); sys.exit(254)
print(json.dumps(out[op]))
'''

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == "ps":
    print("abc")
    if any(x.startswith("-") and "a" in x for x in sys.argv[2:]) and os.environ.get("FAKE_STOPPED"):
        print("\n".join("s%d" % i for i in range(int(os.environ["FAKE_STOPPED"]))))
else:
    print(json.dumps([{"Name": "/runner" if i == "abc" else "/old-" + i, "HostConfig": {"Privileged": i != "abc"},
                       "Mounts": [{"Source": "/var/run/docker.sock"}] if i == "abc" else []} for i in sys.argv[2:]]))
'''

FAKE_SSHD = "#!/bin/sh\nexit 1\n"


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


class Collectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bin = os.path.join(self.tmp.name, "bin")
        self.root = os.path.join(self.tmp.name, "root")
        write(os.path.join(self.bin, "aws"), FAKE_AWS, 0o755)
        write(os.path.join(self.bin, "docker"), FAKE_DOCKER, 0o755)
        write(os.path.join(self.bin, "sshd"), FAKE_SSHD, 0o755)

    def collect(self, script, **env):
        out = os.path.join(self.tmp.name, "snap.json")
        full = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], INFRAGUARD_HOST_ROOT=self.root, **env)
        subprocess.run(["bash", os.path.join(HERE, script), out], env=full, check=True, capture_output=True)
        with open(out) as f:
            return json.load(f)

    def test_aws_reads_everything(self):
        s = self.collect("collect-aws.sh")
        self.assertEqual(s["metadata"]["target"], "123456789012")
        self.assertEqual(s["metadata"].get("incomplete", []), [])
        self.assertEqual([g["id"] for g in s["security_groups"]], ["sg-eu-west-1", "sg-us-east-1"])
        self.assertTrue(s["security_groups"][0]["all_ports"])
        self.assertEqual({u["name"]: u["wildcard_admin"] for u in s["iam_users"]}, {"boss": True, "dev": False, "ops": False})
        self.assertEqual(sorted((p["principal"], p["action"]) for p in s["iam_escalation_paths"]),
                         [("role/ci", "iam:CreatePolicyVersion"), ("user/dev", "iam:PassRole"), ("user/ops", "iam:*")])
        self.assertEqual(s["iam_admin_roles"], ["root-like"])
        self.assertEqual(len(s["cloud_trails"]), 1)

    def test_aws_denied_reads_are_marked_incomplete(self):
        s = self.collect("collect-aws.sh", FAKE_DENY="get-bucket-policy-status,describe-regions,get-account-authorization-details", AWS_REGION="eu-west-1")
        self.assertEqual(sorted(s["metadata"]["incomplete"]),
                         ["cloud_trails", "ec2_instances", "iam_escalation_paths", "iam_users", "s3_buckets", "security_groups"])
        self.assertEqual(s["s3_buckets"], [])

    def test_aws_records_every_world_open_port(self):
        def perm(proto, lo=None, hi=None, v6=False):
            p = {"IpProtocol": proto, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]} if v6 else {"IpProtocol": proto, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
            if lo is not None:
                p.update(FromPort=lo, ToPort=hi)
            return p
        def groups(*perms):
            out = {"describe-security-groups": {"SecurityGroups": [{"GroupId": "sg-1", "VpcId": "v", "IpPermissions": list(perms)}]}}
            return self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out), INFRAGUARD_AWS_REGIONS="eu-west-1")
        s = groups(perm("tcp", 6379, 6379), perm("tcp", 9200, 9200, v6=True), perm("tcp", 27017, 27017),
                   perm("tcp", 1000, 2000), perm("6", 1500, 2500), perm("udp", 53, 53), perm("17", 500, 600))
        g = s["security_groups"][0]
        self.assertEqual(g["ports"], [6379, 9200, 27017])
        self.assertEqual(g.get("port_ranges"), [{"protocol": "tcp", "from": 1000, "to": 2500},
                                                {"protocol": "udp", "from": 53, "to": 53},
                                                {"protocol": "udp", "from": 500, "to": 600}])
        self.assertIs(s["metadata"].get("world_ports_complete"), True)
        self.assertTrue(groups(perm("-1"))["security_groups"][0]["all_ports"])
        self.assertTrue(groups(perm("tcp", 1, 40000), perm("tcp", 40001, 65535))["security_groups"][0]["all_ports"])
        udp = groups(perm("udp", 0, 65535))["security_groups"][0]
        self.assertEqual((udp["all_ports"], udp["port_ranges"]), (False, [{"protocol": "udp", "from": 0, "to": 65535}]))

    def test_aws_asks_an_unreachable_endpoint_only_once(self):
        calls = os.path.join(self.tmp.name, "calls")
        s = self.collect("collect-aws.sh", FAKE_UNREACHABLE="me-south-1", FAKE_CALLS=calls, INFRAGUARD_AWS_REGIONS="me-south-1,eu-west-1")
        with open(calls) as f:
            self.assertEqual(sorted(line.split()[0] for line in f), ["cloudtrail", "ec2"])
        self.assertEqual(sorted(s["metadata"]["incomplete"]), ["cloud_trails", "ec2_instances", "security_groups"])

    def test_aws_records_the_regions_it_left_out(self):
        out = {"describe-regions": {"Regions": [{"RegionName": "eu-west-1"}, {"RegionName": "us-east-1"}]}}
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out), INFRAGUARD_AWS_REGIONS="eu-west-1")
        self.assertEqual(s["metadata"]["regions_excluded"], ["us-east-1"])
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out))
        self.assertEqual(s["metadata"]["regions_excluded"], [])

    def test_aws_records_group_attachment(self):
        out = {"describe-security-groups": {"SecurityGroups": [
                   {"GroupId": g, "VpcId": "v", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
                   for g in ("sg-used", "sg-idle")]},
               "describe-network-interfaces": {"NetworkInterfaces": [
                   {"Groups": [{"GroupId": "sg-used"}], "Association": {"PublicIp": "203.0.113.1"}},
                   {"Groups": [{"GroupId": "sg-used"}]}]}}
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out), INFRAGUARD_AWS_REGIONS="eu-west-1")
        self.assertEqual({g["id"]: (g.get("interfaces"), g.get("public_interfaces")) for g in s["security_groups"]},
                         {"sg-used": (2, 1), "sg-idle": (0, 0)})
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out), INFRAGUARD_AWS_REGIONS="eu-west-1", FAKE_DENY="describe-network-interfaces")
        self.assertEqual([g.get("interfaces") for g in s["security_groups"]], [None, None])
        self.assertNotIn("security_groups", s["metadata"].get("incomplete", []))

    def test_aws_records_role_trust_subjects(self):
        issuer = "oidc.eks.eu-west-1.amazonaws.com/id/ABC"
        def stmt(cond=None, effect="Allow", action="sts:AssumeRoleWithWebIdentity", principal=None):
            st = {"Effect": effect, "Action": action, "Principal": principal or {"Federated": "arn:aws:iam::123456789012:oidc-provider/" + issuer}}
            if cond:
                st["Condition"] = cond
            return st
        def role(name, *statements):
            r = {"RoleName": name, "Path": "/", "RolePolicyList": [{"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}
            if statements:
                r["AssumeRolePolicyDocument"] = {"Statement": list(statements)}
            return r
        sub = issuer + ":sub"
        roles = [
            role("exact", stmt({"StringEquals": {sub: "system:serviceaccount:a:api", issuer + ":aud": "sts.amazonaws.com"}})),
            role("like", stmt({"StringLike": {sub: ["system:serviceaccount:a:*", "repo:o/r"]}})),
            role("literal-star", stmt({"StringEquals": {sub: "system:serviceaccount:a:*"}})),
            role("any-sa", stmt({"StringEquals": {issuer + ":aud": "sts.amazonaws.com"}})),
            role("ec2", stmt(action="sts:AssumeRole", principal={"Service": "ec2.amazonaws.com"})),
            role("deny", stmt(), stmt(effect="Deny")),
            role("odd", stmt({"StringNotEquals": {sub: "x"}})),
            role("nodoc"),
        ]
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps({"get-account-authorization-details": {"RoleDetailList": roles}}))
        got = {t["role"]: (t["subjects"], t["unevaluated"]) for t in s.get("iam_role_trust", [])}
        self.assertEqual(got, {
            "exact": (["system:serviceaccount:a:api"], False), "like": (["system:serviceaccount:a:*"], False),
            "literal-star": ([], False), "any-sa": (["*"], False), "ec2": ([], False),
            "deny": ([], True), "odd": ([], True), "nodoc": ([], True)})

    def test_k8s_workload_names_are_stable(self):
        def pod(name, kind, owner, ns="d", node="n1", **labels):
            return {"metadata": {"name": name, "namespace": ns, "labels": labels,
                                 "ownerReferences": [{"kind": kind, "name": owner}]},
                    "spec": {"nodeName": node, "containers": [{}]}}
        pods = [
            pod("api-7d9f8b6c5-x1", "ReplicaSet", "api-7d9f8b6c5", **{"pod-template-hash": "7d9f8b6c5"}),
            pod("web-frontend-x1", "ReplicaSet", "web-frontend"),
            pod("web-backend-x1", "ReplicaSet", "web-backend"),
            pod("canary-5f6c7d8-x1", "ReplicaSet", "canary-5f6c7d8", **{"rollouts-pod-template-hash": "5f6c7d8"}),
            pod("backup-28912345-x1", "Job", "backup-28912345"),
            pod("backup-28913785-x1", "Job", "backup-28913785"),
            pod("etcd-n1", "Node", "n1", node="n1"),
            pod("etcd-n2", "Node", "n2", node="n2"),
            pod("kube-apiserver-n1", "Node", "n1", node="n1"),
        ]
        write(os.path.join(self.bin, "kubectl"), "#!/usr/bin/env python3\nimport json, sys\n"
              f"print(json.dumps({{'items': {pods!r} if sys.argv[2] == 'pods' else []}}))\n", 0o755)
        s = self.collect("collect-k8s.sh")
        self.assertEqual(sorted(w["name"] for w in s["workloads"]), [
            "cronjob/backup", "deployment/api", "replicaset/web-backend", "replicaset/web-frontend",
            "rollout/canary", "staticpod/etcd", "staticpod/kube-apiserver"])

    def fake_kubectl(self, items, errors=None):
        write(os.path.join(self.bin, "kubectl"), "#!/usr/bin/env python3\nimport json, sys\n"
              "a = sys.argv\nres = a[a.index('get') + 1].split('.')[0]\n"
              f"if res in {errors or {}!r}:\n    sys.stderr.write({errors or {}!r}[res]); sys.exit(1)\n"
              f"print(json.dumps({{'items': {items!r}.get(res, [])}}))\n", 0o755)

    def test_k8s_admission_exposure_and_identity(self):
        def meta(name, ns="a", **kw):
            return dict({"name": name, "namespace": ns}, **kw)
        arn = "arn:aws:iam::123456789012:role/ci"
        self.fake_kubectl({
            "namespaces": [{"metadata": {"name": "a", "labels": {"pod-security.kubernetes.io/enforce": "baseline"}}},
                           {"metadata": {"name": "b"}}],
            "pods": [{"metadata": meta("p1", labels={"app": "db"}),
                      "spec": {"serviceAccountName": "api", "containers": [{"image": "dpage/pgadmin4:8"}]}},
                     {"metadata": meta("p2"), "spec": {"containers": [{"image": "nginx"}]}}],
            "serviceaccounts": [{"metadata": meta("api", annotations={"eks.amazonaws.com/role-arn": arn, "other": "x"})},
                                {"metadata": meta("default")}],
            "services": [{"metadata": meta("db", annotations={"secret-ish": "x", "service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}),
                          "spec": {"type": "LoadBalancer", "selector": {"app": "db"}, "loadBalancerSourceRanges": ["10.0.0.0/8"]}},
                         {"metadata": meta("headless"), "spec": {}}],
            "ingresses": [{"metadata": meta("i", annotations={"kubernetes.io/ingress.class": "nginx", "junk": "x"}),
                           "spec": {"tls": [{}], "defaultBackend": {"service": {"name": "fallback"}},
                                    "rules": [{"http": {"paths": [{"backend": {"service": {"name": "db"}}}]}}]}}],
            "gateways": [{"metadata": meta("gw", annotations={"junk": "x"}), "spec": {"gatewayClassName": "gke-l7-rilb",
                          "infrastructure": {"annotations": {"networking.gke.io/load-balancer-type": "Internal", "junk": "y"}}, "listeners": [{"name": "web", "protocol": "HTTP", "port": 80}]}}],
            "httproutes": [
                {"metadata": meta("redirect"), "spec": {"parentRefs": [{"name": "gw", "sectionName": "web"}],
                    "rules": [{"filters": [{"type": "RequestRedirect", "requestRedirect": {"scheme": "https"}}]}]}},
                {"metadata": meta("app"), "spec": {"parentRefs": [{"name": "gw"}, {"kind": "Service", "name": "mesh"}],
                    "rules": [{"backendRefs": [{"name": "db"}, {"name": "x", "namespace": "b"}, {"kind": "Other", "name": "n"}]}]}}],
        })
        s = self.collect("collect-k8s.sh")
        self.assertEqual(s["metadata"].get("incomplete", []), [])
        self.assertEqual(s["namespaces"], [{"name": "a", "pod_security_enforce": "baseline"}, {"name": "b", "pod_security_enforce": ""}])
        self.assertEqual(sorted(n for w in s["workloads"] for n in w["service_account_names"]), ["api", "default"])
        self.assertEqual(s["service_accounts"], [{"namespace": "a", "name": "api", "role_arn": arn}])
        db = s["services"][0]
        self.assertEqual((db["images"], db["source_ranges"], list(db["annotations"])),
                         (["dpage/pgadmin4:8"], ["10.0.0.0/8"], ["service.beta.kubernetes.io/aws-load-balancer-scheme"]))
        self.assertEqual(s["services"][1]["images"], [])
        self.assertEqual(s["ingresses"], [{"namespace": "a", "name": "i", "class": "nginx", "tls": True,
                                           "annotations": {"kubernetes.io/ingress.class": "nginx"}, "backends": ["db", "fallback"]}])
        self.assertEqual(s["gateways"][0]["listeners"], [{"name": "web", "protocol": "HTTP", "port": 80}])
        self.assertEqual((s["gateways"][0]["class"], s["gateways"][0]["annotations"]),
                         ("gke-l7-rilb", {"networking.gke.io/load-balancer-type": "Internal"}))
        redirect, app = s["http_routes"]
        self.assertEqual((redirect["https_redirect"], app["https_redirect"]), (True, False))
        self.assertEqual(app["parents"], [{"name": "gw"}])
        self.assertEqual(app["backends"], [{"namespace": "a", "name": "db"}, {"namespace": "b", "name": "x"}])

    def test_k8s_service_account_can_turn_off_the_token(self):
        def pod(name, sa=None, **spec):
            if sa:
                spec["serviceAccountName"] = sa
            return {"metadata": {"name": name, "namespace": "a"}, "spec": dict(spec, containers=[{}])}
        items = {
            "serviceaccounts": [{"metadata": {"name": "off", "namespace": "a"}, "automountServiceAccountToken": False},
                                {"metadata": {"name": "default", "namespace": "a"}, "automountServiceAccountToken": False},
                                {"metadata": {"name": "on", "namespace": "a"}},
                                {"metadata": {"name": "on", "namespace": "b"}, "automountServiceAccountToken": False}],
            "pods": [pod("sa-off", "off"), pod("default-off"), pod("pod-wins", "off", automountServiceAccountToken=True),
                     pod("pod-off", "on", automountServiceAccountToken=False), pod("unset", "on")],
        }
        self.fake_kubectl(items)
        s = self.collect("collect-k8s.sh")
        self.assertEqual({w["name"]: w["automount_sa_token"] for w in s["workloads"]},
                         {"sa-off": False, "default-off": False, "pod-wins": True, "pod-off": False, "unset": True})
        # Unread ServiceAccounts must not hide a mounted token.
        self.fake_kubectl(items, {"serviceaccounts": "Error from server (Forbidden): forbidden\n"})
        s = self.collect("collect-k8s.sh")
        self.assertEqual({w["name"] for w in s["workloads"] if not w["automount_sa_token"]}, {"pod-off"})

    def test_k8s_projected_token_counts_as_mounted(self):
        def pod(name, *sources):
            return {"metadata": {"name": name, "namespace": "a"}, "spec": {
                "automountServiceAccountToken": False, "containers": [{}],
                "volumes": [{"name": "c", "configMap": {}}, {"name": "v", "projected": {"sources": list(sources)}}]}}
        self.fake_kubectl({"pods": [pod("token", {"configMap": {}}, {"serviceAccountToken": {"path": "t"}}),
                                    pod("none", {"configMap": {}})]})
        s = self.collect("collect-k8s.sh")
        self.assertEqual({w["name"]: w["automount_sa_token"] for w in s["workloads"]}, {"token": True, "none": False})

    def test_k8s_network_policies_are_judged_by_what_they_deny(self):
        def ns(name):
            return {"metadata": {"name": name}}
        def policy(name, namespace, **spec):
            return {"metadata": {"name": name, "namespace": namespace}, "spec": dict({"podSelector": {}}, **spec)}
        both = ["Ingress", "Egress"]
        internet = [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}]}]
        self.fake_kubectl({
            "namespaces": [ns(n) for n in ("denied", "untyped", "untyped-egress", "narrow", "allow-all",
                                           "internet", "any-pod", "web-only", "bare")],
            "networkpolicies": [
                policy("d", "denied", policyTypes=both,
                       egress=[{"to": [{"podSelector": {}}]}, {"ports": [{"port": 53}]}]),
                policy("u", "untyped"),
                policy("e", "untyped-egress", egress=[{"to": [{"podSelector": {}}]}]),
                policy("n", "narrow", podSelector={"matchLabels": {"app": "x"}}, policyTypes=both),
                policy("d", "allow-all", policyTypes=both),
                policy("a", "allow-all", podSelector={"matchLabels": {"app": "x"}}, policyTypes=both,
                       ingress=[{}], egress=[{}]),
                policy("i", "internet", policyTypes=both, egress=internet),
                policy("p", "any-pod", policyTypes=both, ingress=[{"from": [{"namespaceSelector": {}}]}]),
                policy("w", "web-only", policyTypes=["Ingress"],
                       ingress=[{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 443}]}]),
            ],
        })
        s = self.collect("collect-k8s.sh")
        self.assertEqual({p["namespace"]: (p["default_deny_ingress"], p["default_deny_egress"])
                          for p in s["network_policies"]},
                         {"denied": (True, True), "untyped": (True, False), "untyped-egress": (True, True),
                          "narrow": (False, False), "allow-all": (False, False), "internet": (True, False),
                          "any-pod": (False, True), "web-only": (True, False), "bare": (False, False)})

    def test_k8s_service_ports_are_recorded(self):
        self.fake_kubectl({"services": [
            {"metadata": {"name": "a", "namespace": "n"}, "spec": {"ports": [
                {"port": 80, "targetPort": 8001}, {"port": 8444, "targetPort": 8444}, {"port": 6379, "targetPort": "redis"}]}},
            {"metadata": {"name": "b", "namespace": "n"}, "spec": {}}]})
        s = self.collect("collect-k8s.sh")
        self.assertEqual([v["ports"] for v in s["services"]], [[80, 6379, 8001, 8444], []])

    def test_k8s_missing_crd_is_empty_but_unreadable_is_incomplete(self):
        self.fake_kubectl({}, {"gateways": 'error: the server doesn\'t have a resource type "gateways"\n',
                               "httproutes": 'error: the server doesn\'t have a resource type "httproutes"\n'})
        s = self.collect("collect-k8s.sh")
        self.assertEqual((s["gateways"], s["http_routes"], s["metadata"].get("incomplete", [])), ([], [], []))
        denied = "Error from server (Forbidden): forbidden\n"
        self.fake_kubectl({}, {"gateways": denied, "httproutes": denied, "ingresses": denied, "services": denied,
                               "serviceaccounts": denied})
        s = self.collect("collect-k8s.sh")
        missing = ["gateways", "http_routes", "ingresses", "service_accounts", "services"]
        self.assertEqual(sorted(s["metadata"]["incomplete"]), missing)
        for section in missing:
            self.assertNotIn(section, s)

    def rbac(self, rules, namespaced=False):
        """Binds one ClusterRole per entry to its own user; returns the bindings by entry name."""
        roles = [{"metadata": {"name": n}, "rules": r} for n, r in rules.items()]
        bindings = [{"metadata": dict({"name": n}, **({"namespace": "a"} if namespaced else {})),
                     "roleRef": {"kind": "ClusterRole", "name": n},
                     "subjects": [{"kind": "User", "name": n}]} for n in rules]
        self.fake_kubectl({"clusterroles": roles, "rolebindings" if namespaced else "clusterrolebindings": bindings})
        s = self.collect("collect-k8s.sh")
        self.assertIs(s["metadata"].get("powers_recorded"), True)
        return {b["name"].split("/")[-1]: b for b in s["rbac_bindings"]}

    def powers(self, rules, **kw):
        return {n: [(p["power"], p["limited"]) for p in b["powers"]] for n, b in self.rbac(rules, **kw).items()}

    @staticmethod
    def rule(verbs, resources, group="", names=None):
        r = {"apiGroups": [group], "resources": resources.split(), "verbs": verbs.split()}
        if names:
            r["resourceNames"] = names
        return r

    def test_k8s_records_each_power(self):
        rbac, certs, hooks = "rbac.authorization.k8s.io", "certificates.k8s.io", "admissionregistration.k8s.io"
        rows = [
            ("exec", "get create", "pods/exec pods/attach", ""),
            ("exec", "patch update", "pods", ""),
            ("exec", "patch update", "pods/ephemeralcontainers", ""),
            ("run-workloads", "create", "pods", ""),
            ("run-workloads", "create update patch", "deployments statefulsets daemonsets replicasets", "apps"),
            ("run-workloads", "create update patch", "replicationcontrollers", ""),
            ("run-workloads", "create update patch", "jobs cronjobs", "batch"),
            ("mint-tokens", "create", "serviceaccounts/token", ""),
            ("impersonate", "impersonate", "users serviceaccounts", ""),
            ("bind", "bind", "roles clusterroles", rbac),
            ("escalate", "escalate", "roles clusterroles", rbac),
            ("write-bindings", "create update patch", "rolebindings clusterrolebindings", rbac),
            ("write-roles", "create update patch", "roles clusterroles", rbac),
            ("kubelet", "get create", "nodes/proxy", ""),
            ("approve", "update patch", "certificatesigningrequests/approval", certs),
            ("sign", "approve", "signers", certs),
            ("admission", "create update patch", "validatingwebhookconfigurations mutatingwebhookconfigurations", hooks),
        ]
        rules, want = {}, {}
        for power, verbs, resources, group in rows:
            for verb in verbs.split():
                for resource in resources.split():
                    name = f"{power}-{verb}-{resource.replace('/', '-')}"
                    rules[name] = [self.rule(verb, resource, group)]
                    want[name] = [(power, False)]
        self.assertEqual(self.powers(rules), want)

    def test_k8s_power_wildcards(self):
        everything = ["admission", "approve", "bind", "escalate", "exec", "impersonate", "kubelet", "mint-tokens",
                      "run-workloads", "sign", "write-bindings", "write-roles"]
        got = self.powers({
            "all": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
            "pods-sub": [self.rule("create", "pods/*")],
            "any-exec": [self.rule("create", "*/exec")],
            "any-group": [self.rule("create", "deployments", "*")],
            "any-verb": [self.rule("*", "serviceaccounts/token")],
            "none": [],
        })
        self.assertEqual({n: [p for p, _ in v] for n, v in got.items()}, {
            "all": everything, "pods-sub": [], "any-exec": ["exec"], "any-group": ["run-workloads"],
            "any-verb": ["mint-tokens"], "none": []})

    def test_k8s_rolebinding_cannot_grant_cluster_scoped_powers(self):
        rbac, certs, hooks = "rbac.authorization.k8s.io", "certificates.k8s.io", "admissionregistration.k8s.io"
        # name: (rule, power from a ClusterRoleBinding, power from a RoleBinding)
        rows = {
            "kubelet": (self.rule("create", "nodes/proxy"), "kubelet", None),
            "any-proxy": (self.rule("create", "*/proxy"), "kubelet", None),
            "approve": (self.rule("update", "certificatesigningrequests/approval", certs), "approve", None),
            "sign": (self.rule("approve", "signers", certs), "sign", None),
            "validating": (self.rule("create", "validatingwebhookconfigurations", hooks), "admission", None),
            "mutating": (self.rule("create", "mutatingwebhookconfigurations", hooks), "admission", None),
            "users": (self.rule("impersonate", "users"), "impersonate", None),
            "groups": (self.rule("impersonate", "users groups"), "impersonate", None),
            "accounts": (self.rule("impersonate", "serviceaccounts"), "impersonate", "impersonate"),
            "clusterroles": (self.rule("create", "clusterroles", rbac), "write-roles", None),
            "roles": (self.rule("create", "roles", rbac), "write-roles", "write-roles"),
            "clusterrolebindings": (self.rule("create", "clusterrolebindings", rbac), "write-bindings", None),
            "rolebindings": (self.rule("create", "rolebindings", rbac), "write-bindings", "write-bindings"),
            "bind": (self.rule("bind", "clusterroles", rbac), "bind", "bind"),
            "escalate": (self.rule("escalate", "clusterroles", rbac), "escalate", None),
            "escalate-roles": (self.rule("escalate", "roles", rbac), "escalate", "escalate"),
        }
        rules = {n: [row[0]] for n, row in rows.items()}
        for namespaced, column in ((False, 1), (True, 2)):
            with self.subTest(namespaced=namespaced):
                self.assertEqual(self.powers(rules, namespaced=namespaced), {
                    n: [(row[column], False)] if row[column] else [] for n, row in rows.items()})
        # A cluster-scoped grant must not make a namespaced one look unlimited.
        got = self.powers({"mixed": [self.rule("impersonate", "users"),
                                     self.rule("impersonate", "serviceaccounts", names=["x"])]}, namespaced=True)
        self.assertEqual(got, {"mixed": [("impersonate", True)]})

    def test_k8s_power_near_misses(self):
        rules = {
            "list-exec": [self.rule("list", "pods/exec")],
            "groups-only": [self.rule("impersonate", "groups")],
            "apps-rc": [self.rule("create", "replicationcontrollers", "apps")],
            "core-replicasets": [self.rule("create", "replicasets")],
            "wrong-group": [self.rule("create", "pods", "example.com")],
            "list-bindings": [self.rule("list", "rolebindings", "rbac.authorization.k8s.io")],
            "core-deployments": [self.rule("create", "deployments")],
            "parent-only": [self.rule("create", "serviceaccounts nodes")],
            "subresource-only": [self.rule("create", "pods/log */status pods/exec/x")],
            "get-pods": [self.rule("get", "pods")],
            "approve-elsewhere": [self.rule("approve", "signers")],
            "no-group": [{"resources": ["pods"], "verbs": ["create"]}],
            "urls": [{"nonResourceURLs": ["*"], "verbs": ["get"]}],
        }
        self.assertEqual(self.powers(rules), {n: [] for n in rules})

    def test_k8s_limited_power(self):
        named = self.rule("create", "pods/exec", names=["x"])
        got = self.powers({
            "limited": [named],
            "both": [named, self.rule("create", "pods/attach")],
            "other-order": [self.rule("create", "pods/attach"), named],
            "two-limited": [named, self.rule("patch", "pods/ephemeralcontainers", names=["y"])],
        })
        self.assertEqual(got, {"limited": [("exec", True)], "both": [("exec", False)], "other-order": [("exec", False)],
                               "two-limited": [("exec", True)]})

    def test_k8s_named_create(self):
        rbac, hooks = "rbac.authorization.k8s.io", "admissionregistration.k8s.io"
        def named(verbs, resources, group="", name="x"):
            return self.rule(verbs, resources, group, [name])
        got = self.powers({
            # A plain create carries no name, so resourceNames never grants it.
            "pods": [named("create", "pods")],
            "deployments": [named("create", "deployments", "apps")],
            "rolebindings": [named("create", "rolebindings", rbac)],
            "roles": [named("create", "roles", rbac)],
            "webhooks": [named("create", "validatingwebhookconfigurations", hooks)],
            "exec": [named("create", "pods/exec")],
            "attach": [named("create", "pods/attach")],
            "token": [named("create", "serviceaccounts/token")],
            "proxy": [named("create", "nodes/proxy")],
            # Server-side apply creates under the name the patch names.
            "apply": [named("create", "pods"), named("patch", "pods")],
            "apply-one-rule": [named("create update", "pods")],
            "apply-open-patch": [named("create", "pods"), self.rule("patch", "pods")],
            "other-name": [named("create", "pods"), named("patch", "pods", name="y")],
            "other-resource": [named("create", "pods"), named("patch", "pods/status")],
            "other-group": [named("create", "pods"), named("patch", "pods", "example.com")],
        })
        apply = [("exec", True), ("run-workloads", True)]
        self.assertEqual(got, {
            "pods": [], "deployments": [], "rolebindings": [], "roles": [], "webhooks": [],
            "exec": [("exec", True)], "attach": [("exec", True)], "token": [("mint-tokens", True)],
            "proxy": [("kubelet", True)], "apply": apply, "apply-one-rule": apply,
            "apply-open-patch": [("exec", False), ("run-workloads", True)],
            "other-name": [("exec", True)], "other-resource": [], "other-group": []})

    def test_k8s_impersonating_groups_needs_a_user(self):
        groups = self.rule("impersonate", "groups")
        got = self.powers({
            "alone": [groups],
            "with-named-user": [self.rule("impersonate", "users", names=["x"]), groups],
            "named-both": [self.rule("impersonate", "users groups", names=["x"])],
            "with-account": [groups, self.rule("impersonate", "serviceaccounts", names=["x"])],
        })
        self.assertEqual(got, {"alone": [], "with-named-user": [("impersonate", False)],
                               "named-both": [("impersonate", True)], "with-account": [("impersonate", False)]})
        got = self.powers({"user-is-cluster-scoped": [self.rule("impersonate", "users groups")]}, namespaced=True)
        self.assertEqual(got, {"user-is-cluster-scoped": []})

    def test_k8s_rolebinding_powers_come_from_its_role(self):
        roles = [{"metadata": {"name": "r", "namespace": "a"}, "rules": [self.rule("create", "pods/exec")]},
                 {"metadata": {"name": "r", "namespace": "b"}, "rules": [self.rule("create", "pods")]}]
        self.fake_kubectl({"roles": roles, "rolebindings": [
            {"metadata": {"name": "rb", "namespace": "a"}, "roleRef": {"kind": "Role", "name": "r"},
             "subjects": [{"kind": "User", "name": "u"}]}]})
        s = self.collect("collect-k8s.sh")
        self.assertEqual(s["rbac_bindings"][0]["powers"], [{"power": "exec", "limited": False}])
        got = self.powers({"cr": [self.rule("create", "pods")]}, namespaced=True)
        self.assertEqual(got, {"cr": [("run-workloads", False)]})

    def test_k8s_subject_namespace_defaults_to_the_bindings(self):
        subjects = [{"kind": "ServiceAccount", "name": "own"},
                    {"kind": "ServiceAccount", "name": "other", "namespace": "b"},
                    {"kind": "User", "name": "u"}, {"kind": "Group", "name": "g"}]
        ref = {"kind": "ClusterRole", "name": "r"}
        self.fake_kubectl({
            "rolebindings": [{"metadata": {"name": "rb", "namespace": "a"}, "roleRef": ref, "subjects": subjects}],
            "clusterrolebindings": [{"metadata": {"name": "crb"}, "roleRef": ref, "subjects": subjects[:1]}],
        })
        s = self.collect("collect-k8s.sh")
        self.assertEqual([b["subject"] for b in s["rbac_bindings"]], [
            "ServiceAccount:own", "ServiceAccount:a/own", "ServiceAccount:b/other", "User:u", "Group:g"])

    def test_k8s_secrets_need_the_core_group(self):
        got = self.rbac({
            "core": [self.rule("get", "secrets")],
            "any-group": [self.rule("list", "secrets", "*")],
            "any-resource": [self.rule("watch", "*")],
            "other-group": [self.rule("get", "secrets", "example.com")],
            "other-group-any": [self.rule("get", "*", "apps")],
            "named": [self.rule("get", "secrets", names=["x"])],
            "named-and-open": [self.rule("get", "secrets", names=["x"]), self.rule("get", "secrets")],
        })
        self.assertEqual({n for n, b in got.items() if b["grants_secrets"]},
                         {"core", "any-group", "any-resource", "named-and-open"})

    def host_files(self, sshd="", daemon=None):
        write(os.path.join(self.root, "etc/ssh/sshd_config"), sshd)
        if daemon is not None:
            write(os.path.join(self.root, "etc/docker/daemon.json"), daemon)
        for name in ("kernel/kptr_restrict", "fs/suid_dumpable", "net/ipv4/ip_forward"):
            write(os.path.join(self.root, "proc/sys", name), "1\n")

    def test_host_defaults_are_the_real_defaults(self):
        self.host_files()
        s = self.collect("collect-snapshots.sh")
        self.assertEqual(s["ssh"], {"permit_root_login": True, "password_authentication": True})
        self.assertEqual(s["docker_daemon"], {"unencrypted_tcp": False, "icc_enabled": True, "no_new_privileges": False})
        self.assertEqual(s["containers"], [{"name": "runner", "privileged": False, "docker_socket_mounted": True}])

    def test_host_includes_first_value_wins_and_tcp(self):
        self.host_files("Include sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n",
                        '{"hosts": ["tcp://0.0.0.0:2375"], "icc": false, "no-new-privileges": true}')
        write(os.path.join(self.root, "etc/ssh/sshd_config.d/10.conf"), "PermitRootLogin=no\nPasswordAuthentication no\n")
        s = self.collect("collect-snapshots.sh", INFRAGUARD_HOST="node-1")
        self.assertEqual(s["ssh"], {"permit_root_login": False, "password_authentication": False})
        self.assertEqual(s["docker_daemon"], {"unencrypted_tcp": True, "icc_enabled": False, "no_new_privileges": True})
        self.assertEqual(s["metadata"]["target"], "node-1")

    def test_aws_conditioned_allow_does_not_hide_an_unconditioned_one(self):
        def allow(action, **extra):
            return dict({"Effect": "Allow", "Action": action, "Resource": "*"}, **extra)
        def user(name, *statements):
            return {"UserName": name, "UserPolicyList": [{"PolicyDocument": {"Statement": list(statements)}}]}
        cond = {"x": 1}
        details = {"UserDetailList": [
            user("role-then-open", allow("iam:PassRole", Condition=cond), allow("iam:PassRole")),
            user("iam-then-open", allow("iam:*", Condition=cond), allow("iam:*"))]}
        s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps({"get-account-authorization-details": details}))
        self.assertEqual(sorted((p["principal"], p["action"]) for p in s["iam_escalation_paths"]),
                         [("user/iam-then-open", "iam:*"), ("user/role-then-open", "iam:PassRole")])

    def test_aws_one_failed_region_keeps_what_was_read(self):
        env = {"FAKE_DENY": "describe-trails@us-east-1,describe-vpcs@us-east-1",
               "FAKE_OUT": json.dumps({"describe-trails": {"trailList": []}})}
        out = os.path.join(self.tmp.name, "snap.json")
        proc = subprocess.run(["bash", os.path.join(HERE, "collect-aws.sh"), out], capture_output=True, text=True, check=True,
                              env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], **env))
        with open(out) as f:
            s = json.load(f)
        self.assertEqual(sorted(s["metadata"]["incomplete"]), ["cloud_trails", "security_groups"])
        self.assertTrue(s["metadata"]["trail_list_read"])
        self.assertEqual([g["id"] for g in s["security_groups"]], ["sg-eu-west-1", "sg-us-east-1"])
        summary = [l for l in proc.stderr.splitlines() if "INFRAGUARD_AWS_REGIONS" in l]
        self.assertEqual(len(summary), 1)
        self.assertIn("us-east-1", summary[0])
        self.assertNotIn("eu-west-1", summary[0])

    def test_aws_unread_trail_status(self):
        trail = {"Name": "t", "TrailARN": "arn:t", "IsMultiRegionTrail": True, "LogFileValidationEnabled": False}
        s = self.collect("collect-aws.sh", FAKE_DENY="get-trail-status",
                         FAKE_OUT=json.dumps({"describe-trails": {"trailList": [trail]}}))
        self.assertEqual(s["cloud_trails"], [{"name": "t", "multi_region": True, "log_file_validation": False}])
        self.assertIn("cloud_trails", s["metadata"]["incomplete"])
        self.assertNotIn("trail_list_read", s["metadata"])
        s = self.collect("collect-aws.sh", FAKE_DENY="describe-trails")
        self.assertNotIn("trail_list_read", s["metadata"])

    def test_aws_account_public_access_block_combines_per_setting(self):
        keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        def pab(*on):
            return {"PublicAccessBlockConfiguration": {k: k in on for k in keys}}
        def protected(account=None, bucket=pab(*keys[:2]), **env):
            out = {"get-public-access-block": bucket}
            if account:
                out["account-public-access-block"] = account
            s = self.collect("collect-aws.sh", FAKE_OUT=json.dumps(out), **env)
            return s["s3_buckets"][0]["public_access_block"]
        self.assertTrue(protected(pab(*keys[2:])))
        self.assertFalse(protected(pab(*keys[:2])))
        self.assertFalse(protected())
        self.assertTrue(protected(bucket=pab(*keys)))
        s = self.collect("collect-aws.sh", FAKE_DENY="account-public-access-block",
                         FAKE_OUT=json.dumps({"get-public-access-block": pab(*keys[:2])}))
        self.assertEqual(s["s3_buckets"], [{"name": "b1", "public_policy": False}])
        self.assertIn("s3_buckets", s["metadata"]["incomplete"])
        self.assertTrue(protected(bucket=pab(*keys), FAKE_DENY="account-public-access-block"))

    def test_k8s_finished_pods_are_not_counted(self):
        def pod(name, phase, sa):
            return {"metadata": {"name": name, "namespace": "a", "ownerReferences": [{"kind": "Job", "name": "j"}]},
                    "spec": {"serviceAccountName": sa, "containers": [{"image": "i"}]}, "status": {"phase": phase}}
        self.fake_kubectl({"pods": [pod("j-1", "Succeeded", "s"), pod("j-2", "Failed", "s")]})
        s = self.collect("collect-k8s.sh")
        self.assertEqual([(w["name"], w["replicas"], w["service_account_names"]) for w in s["workloads"]],
                         [("job/j", 0, ["s"])])
        self.fake_kubectl({"pods": [pod("j-1", "Succeeded", "s"), pod("j-2", "Running", "s"), pod("j-3", "Pending", "s")]})
        s = self.collect("collect-k8s.sh")
        self.assertEqual([w["replicas"] for w in s["workloads"]], [2])

    def test_k8s_controller_templates_are_read(self):
        def meta(name, **kw):
            return dict({"name": name, "namespace": "a"}, **kw)
        def template(**spec):
            return {"metadata": {"labels": {"app": "db"}}, "spec": dict({"containers": [{"image": "dpage/pgadmin4:8"}]}, **spec)}
        bad = template(hostNetwork=True)
        items = {
            "deployments": [{"metadata": meta("api"), "spec": {"replicas": 0, "template": bad}}],
            "statefulsets": [{"metadata": meta("db"), "spec": {"template": bad}}],
            "daemonsets": [{"metadata": meta("agent"), "spec": {"template": bad}}],
            "cronjobs": [{"metadata": meta("backup"), "spec": {"jobTemplate": {"spec": {"template": bad}}}}],
            "jobs": [{"metadata": meta("backup-28912345"), "spec": {"template": bad}},
                     {"metadata": meta("migrate"), "spec": {"template": bad}}],
            "services": [{"metadata": meta("db"), "spec": {"selector": {"app": "db"}}}],
        }
        self.fake_kubectl(items)
        s = self.collect("collect-k8s.sh")
        self.assertEqual(s["metadata"].get("incomplete", []), [])
        self.assertEqual(sorted((w["name"], w["replicas"], w["host_namespace"]) for w in s["workloads"]),
                         [(n, 0, True) for n in ("cronjob/backup", "daemonset/agent", "deployment/api", "job/migrate", "statefulset/db")])
        self.assertEqual(s["services"][0]["images"], ["dpage/pgadmin4:8"])
        denied = "Error from server (Forbidden): forbidden\n"
        self.fake_kubectl(items, {"deployments": denied, "cronjobs": denied})
        s = self.collect("collect-k8s.sh")
        self.assertEqual(sorted(s["metadata"]["incomplete"]), ["services", "workloads"])
        self.assertIn("statefulset/db", [w["name"] for w in s["workloads"]])

    def dockerd(self, *args):
        write(os.path.join(self.root, "proc/7/cmdline"), "\0".join(("/usr/bin/dockerd",) + args) + "\0")

    def test_host_tcp_through_docker_socket_unit(self):
        self.host_files()
        self.dockerd("-H", "fd://")
        unit = os.path.join(self.root, "usr/lib/systemd/system/docker.socket")
        write(unit, "[Socket]\nListenStream=/run/docker.sock\n")
        s = self.collect("collect-snapshots.sh")
        self.assertFalse(s["docker_daemon"]["unencrypted_tcp"])
        self.assertNotIn("incomplete", s["metadata"])
        dropin = os.path.join(self.root, "etc/systemd/system/docker.socket.d/tcp.conf")
        write(dropin, "[Socket]\nListenStream=2375\n")
        self.assertTrue(self.collect("collect-snapshots.sh")["docker_daemon"]["unencrypted_tcp"])
        write(dropin, "[Socket]\nListenStream=\nListenStream=/run/docker.sock\n")
        self.assertFalse(self.collect("collect-snapshots.sh")["docker_daemon"]["unencrypted_tcp"])
        write(os.path.join(self.root, "etc/systemd/system/docker.socket"), "[Socket]\nListenStream=0.0.0.0:2375\n")
        os.remove(dropin)
        self.assertTrue(self.collect("collect-snapshots.sh")["docker_daemon"]["unencrypted_tcp"])

    def test_host_unreadable_socket_unit_is_incomplete(self):
        self.host_files(daemon='{"icc": false}')
        self.dockerd("-H", "fd://")
        s = self.collect("collect-snapshots.sh")
        self.assertEqual(s["metadata"]["incomplete"], ["docker_daemon"])
        self.assertFalse(s["docker_daemon"]["icc_enabled"])

    def test_host_includes_stopped_containers_within_a_bound(self):
        self.host_files()
        s = self.collect("collect-snapshots.sh", FAKE_STOPPED="1")
        self.assertEqual([(c["name"], c["privileged"]) for c in s["containers"]], [("runner", False), ("old-s0", True)])
        self.assertNotIn("incomplete", s["metadata"])
        s = self.collect("collect-snapshots.sh", FAKE_STOPPED="1500")
        self.assertEqual(len(s["containers"]), 1000)
        self.assertEqual(s["containers"][0]["name"], "runner")
        self.assertEqual(s["metadata"]["incomplete"], ["containers"])

    def test_host_unreadable_sections_are_omitted(self):
        write(os.path.join(self.root, "etc/docker/daemon.json"), "{not json")
        s = self.collect("collect-snapshots.sh")
        for section in ("ssh", "sysctl", "docker_daemon"):
            self.assertNotIn(section, s)


if __name__ == "__main__":
    unittest.main()

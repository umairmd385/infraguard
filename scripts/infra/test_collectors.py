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
op = a[1]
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
print(json.dumps(out[op]))
'''

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, sys
if sys.argv[1] == "ps":
    print("abc")
else:
    print(json.dumps([{"Name": "/runner", "HostConfig": {"Privileged": False}, "Mounts": [{"Source": "/var/run/docker.sock"}]}]))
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

    def test_host_unreadable_sections_are_omitted(self):
        write(os.path.join(self.root, "etc/docker/daemon.json"), "{not json")
        s = self.collect("collect-snapshots.sh")
        for section in ("ssh", "sysctl", "docker_daemon"):
            self.assertNotIn(section, s)


if __name__ == "__main__":
    unittest.main()

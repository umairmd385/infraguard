"""Runs discover.sh against fake kubectl and aws commands and fake DNS answers."""

import json
import os
import shlex
import socket
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# Records every call, and serves the lists in $FAKE_DATA. A missing key is a
# resource the cluster does not have.
FAKE_KUBECTL = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(json.dumps(["kubectl"] + a) + "\n")
data = json.load(open(os.environ["FAKE_DATA"]))
if a == ["config", "current-context"]:
    print(data["context"]); sys.exit(0)
if a[0] != "--context" or a[2] != "get":
    sys.exit(2)
kind = a[3].split(".")[0]
if kind not in data:
    sys.stderr.write('error: the server doesn\'t have a resource type "%s"\n' % kind); sys.exit(1)
print(json.dumps({"items": data[kind]}))
'''

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(json.dumps(["aws"] + sys.argv[1:]) + "\n")
if os.environ.get("FAKE_AWS_FAIL"):
    sys.exit(253)
print(json.dumps({"Account": "123456789012"}))
'''

ARN = "arn:aws:eks:eu-west-1:123456789012:cluster/Prod"

HOSTILE = [
    "a.example.com; touch PWNED",
    "$(touch PWNED).example.com",
    "`id`.example.com",
    "evil.example.com\ninfraguard audit",
    "evil.example.com\n",
    "x'y.example.com",
    "--approved-by.example.com",
    "a.example.com,b.example.com",
    "\u202eexample.com",
    "10.0.0.1",
    "a_b.example.com",
    "localhost",
]


def ingress(*hosts):
    return {"metadata": {}, "spec": {"rules": [{"host": h} for h in hosts]}}


class Discover(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for name, text in (("kubectl", FAKE_KUBECTL), ("aws", FAKE_AWS)):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)

    def discover(self, data, dns=None, args=(), **env):
        paths = {n: os.path.join(self.tmp, n) for n in ("data", "dns", "calls")}
        for name, value in (("data", dict({"context": ARN}, **data)), ("dns", dns or {})):
            with open(paths[name], "w") as f:
                json.dump(value, f)
        full = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"],
                    FAKE_DATA=paths["data"], FAKE_CALLS=paths["calls"],
                    INFRAGUARD_DISCOVER_RESOLVE=paths["dns"], **env)
        out = subprocess.run(["bash", os.path.join(HERE, "discover.sh"), *args], env=full,
                             cwd=self.tmp, check=True, capture_output=True, text=True).stdout
        with open(paths["calls"]) as f:
            self.calls = [json.loads(line) for line in f]
        comments, _, command = out.partition("\n\n")
        comments += "\n"
        for line in comments.splitlines():
            self.assertTrue(line.startswith("#"), line)
        words = shlex.split(command.replace("\\\n", " "))
        self.assertEqual(words[:2], ["infraguard", "init"])
        flags = words[2:]
        self.assertEqual(len(flags) % 2, 0, flags)
        return comments, dict(zip(flags[::2], flags[1::2]))

    def test_classifies_hosts(self):
        out, flags = self.discover({
            "gateways": [{"spec": {"listeners": [{"hostname": "*.example.com"}, {"hostname": "gw.example.com"}, {}]}}],
            "httproutes": [{"spec": {"hostnames": ["API.example.co.uk."]}}],
            "ingresses": [{"spec": {"rules": [{"host": "int.corp.example"}],
                                    "tls": [{"hosts": ["gone.example.com", "mixed.example.com", "lo.example.com"]}]}}],
            "services": [{"metadata": {"annotations": {
                "external-dns.alpha.kubernetes.io/hostname": "db.corp.example, v6.corp.example"}}}],
        }, {
            "gw.example.com": ["93.184.216.34"],
            "api.example.co.uk": ["93.184.216.35", "2606:4700::1"],
            "int.corp.example": ["10.1.2.3", "10.1.2.4"],
            "db.corp.example": ["10.1.2.3"],
            "v6.corp.example": ["fd00::5"],
            "mixed.example.com": ["10.0.0.1", "93.184.216.34"],
            "lo.example.com": ["127.0.0.1"],
        })
        self.assertEqual(flags["--cluster"], ARN)
        self.assertEqual(flags["--account"], "123456789012")
        self.assertEqual(flags["--web-domain"], "api.example.co.uk,gw.example.com")
        self.assertEqual(flags["--private-domain"], "db.corp.example,int.corp.example,v6.corp.example")
        self.assertEqual(flags["--cidr"], "10.1.2.3/32,10.1.2.4/32,fd00::5/128")
        self.assertEqual(flags["--approval-document"], "<FILE>")
        self.assertEqual(flags["--valid-days"], "<1-90>")
        self.assertNotIn("--domain", flags)
        self.assertIn("#   --domain example.co.uk\n", out)
        self.assertIn("#   --domain example.com\n", out)
        self.assertIn("'*.example.com'", out)
        for name in ("gone.example.com", "mixed.example.com", "lo.example.com"):
            self.assertIn("#   '%s'" % name, out)
        for call in self.calls:
            if call[0] == "kubectl" and call[1] != "config":
                self.assertEqual(call[1:4], ["--context", ARN, "get"])
            elif call[0] == "aws":
                self.assertEqual(call[1:3], ["sts", "get-caller-identity"])

    def test_hostile_names_are_dropped(self):
        out, flags = self.discover(
            {"ingresses": [ingress(*HOSTILE, 7, "ok.example.com")]},
            {"ok.example.com": ["93.184.216.34"]}, FAKE_AWS_FAIL="1")
        self.assertEqual(flags["--web-domain"], "ok.example.com")
        self.assertIn("Dropped, not valid host names", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("--account", flags)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "PWNED")))

    def test_hostile_context_is_not_used(self):
        for context in ("x; touch PWNED", "a\nb", "arn:aws:eks:eu-west-1:1:cluster/x y", "admin@kubernetes"):
            out, flags = self.discover({"context": context}, FAKE_AWS_FAIL="1")
            self.assertNotIn("--cluster", flags)
            self.assertNotIn("--approval-document", flags)
            self.assertIn("not usable as --cluster", out)

    def test_missing_resources_and_plain_context(self):
        out, flags = self.discover({"context": "kind-dev", "services": []})
        self.assertEqual(flags["--cluster"], "kind-dev")
        self.assertIn("no Gateway resource", out)
        self.assertIn("no Ingress resource", out)
        self.assertEqual(flags["--host"], socket.gethostname().lower())

    def test_private_targets_stay_within_limit(self):
        hosts = ["h%04d.corp.example" % i for i in range(600)]
        out, flags = self.discover(
            {"ingresses": [ingress(*hosts)]},
            {h: ["10.%d.%d.1" % divmod(i, 256)] for i, h in enumerate(hosts)})
        self.assertEqual(len(flags["--private-domain"].split(",")), 500)
        self.assertEqual(len(flags["--cidr"].split(",")), 500)
        self.assertIn("over the limit", out)

    def test_public_hosts_stay_within_limit(self):
        hosts = ["h%04d.example.com" % i for i in range(1005)]
        out, flags = self.discover(
            {"ingresses": [ingress(*hosts)]}, {h: ["93.184.216.34"] for h in hosts})
        self.assertEqual(len(flags["--web-domain"].split(",")), 1000)
        self.assertIn("over the limit of 1000 public names", out)
        self.assertIn("'h1004.example.com'", out)

    def test_no_resolve(self):
        out, flags = self.discover(
            {"ingresses": [ingress("a.example.com")]},
            {"a.example.com": ["93.184.216.34"]}, args=("--no-resolve",))
        self.assertNotIn("--web-domain", flags)
        self.assertIn("#   'a.example.com'", out)


if __name__ == "__main__":
    unittest.main()

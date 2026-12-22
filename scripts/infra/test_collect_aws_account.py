"""collect-aws.sh stops before reading an account other than the expected one."""

import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

FAKE_AWS = r'''#!/bin/sh
echo "$1 $2" >> "$FAKE_CALLS"
[ "$2" = get-caller-identity ] && { echo '{"Account": "999999999999"}'; exit 0; }
exit 254
'''


class Account(unittest.TestCase):
    def run_collector(self, **env):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        aws = os.path.join(tmp.name, "aws")
        with open(aws, "w") as f:
            f.write(FAKE_AWS)
        os.chmod(aws, 0o755)
        calls, out = os.path.join(tmp.name, "calls"), os.path.join(tmp.name, "snap.json")
        base = {k: v for k, v in os.environ.items() if k != "INFRAGUARD_ACCOUNT"}
        full = dict(base, PATH=tmp.name + os.pathsep + os.environ["PATH"], FAKE_CALLS=calls, **env)
        proc = subprocess.run(["bash", os.path.join(HERE, "collect-aws.sh"), out], env=full, capture_output=True, text=True)
        with open(calls) as f:
            return proc, f.read().split("\n")[:-1], os.path.exists(out)

    def test_wrong_account_stops_after_identity(self):
        proc, calls, wrote = self.run_collector(INFRAGUARD_ACCOUNT="123456789012")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(calls, ["sts get-caller-identity"])
        self.assertIn("999999999999", proc.stderr)
        self.assertIn("123456789012", proc.stderr)
        self.assertFalse(wrote)

    def test_without_an_expected_account_it_carries_on(self):
        _, calls, _ = self.run_collector()
        self.assertIn("iam get-account-summary", calls)


if __name__ == "__main__":
    unittest.main()

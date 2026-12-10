"""Controls for verify_no_egress.py (IG-M2-P2-H02). Synthetic observations enter
only here, by calling evaluate() directly: the command itself reads /proc and has
no override of any kind.
Run: python3 -I -m unittest discover -s scripts/fixture -p 'test_*.py'"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_no_egress as v  # noqa: E402

DEV_HEAD = ("Inter-|   Receive                |  Transmit\n"
            " face |bytes    packets errs drop|bytes\n")


def devline(name):
    return f"{name:>6}: " + " ".join(["0"] * 16) + "\n"


ROUTE_HEAD = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
Z = "0" * 32


def r6(dev):
    return f"{Z} 00 {Z} 00 {Z} ffffffff 00000001 00000000 00200200 {dev:>8}\n"


def clean(**over):
    obs = {
        "dev": DEV_HEAD + devline("lo"),
        "route": ROUTE_HEAD,
        "route6": r6("lo"),
        "if_inet6": "00000000000000000000000000000001 01 80 10 80       lo\n",
        "disable_ipv6": "0\n",
        "probes": {"192.0.2.1": "ENETUNREACH", "198.51.100.1": "ENETUNREACH", "2001:db8::1": "ENETUNREACH"},
    }
    obs.update(over)
    return obs


def verdict(**over):
    return v.evaluate(clean(**over))[0]


class Allowed(unittest.TestCase):
    def test_loopback_only(self):
        self.assertEqual(v.evaluate(clean()), (v.ALLOW, []))

    def test_ipv6_disabled_and_independently_established(self):
        for route6 in (None, ""):
            self.assertEqual(verdict(route6=route6, if_inet6=None, disable_ipv6="1\n",
                                     probes={"192.0.2.1": "ENETUNREACH", "198.51.100.1": "ENETUNREACH",
                                             "2001:db8::1": "EADDRNOTAVAIL"}), v.ALLOW)


class Refused(unittest.TestCase):
    def test_extra_interface(self):
        self.assertEqual(verdict(dev=DEV_HEAD + devline("lo") + devline("eth0")), v.REFUSE)

    def test_ipv4_route(self):
        self.assertEqual(verdict(route=ROUTE_HEAD + "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"), v.REFUSE)

    def test_ipv6_route(self):
        self.assertEqual(verdict(route6=r6("lo") + r6("eth0")), v.REFUSE)

    def test_probe_connects(self):
        for addr in ("192.0.2.1", "198.51.100.1", "2001:db8::1"):
            probes = dict(clean()["probes"], **{addr: "connected"})
            self.assertEqual(verdict(probes=probes), v.REFUSE, addr)


class Blocked(unittest.TestCase):
    """Anything that cannot be read or understood is not proof of isolation."""

    def test_missing_state(self):
        for key in ("dev", "route", "route6"):
            self.assertEqual(verdict(**{key: None}), v.BLOCK, key)

    def test_empty_state(self):
        for key in ("dev", "route", "route6"):
            self.assertEqual(verdict(**{key: ""}), v.BLOCK, key)

    def test_malformed_interfaces(self):
        for bad in ("lo\n", DEV_HEAD, DEV_HEAD + "garbage\n", DEV_HEAD + "lo: 1 2\n", DEV_HEAD + devline("eth0"),
                    devline("lo"), DEV_HEAD + devline("lo").replace(" 0", " x", 1)):
            self.assertIn(verdict(dev=bad), (v.BLOCK, v.REFUSE), repr(bad))
            self.assertNotEqual(verdict(dev=bad), v.ALLOW)
        self.assertEqual(verdict(dev=DEV_HEAD + "garbage\n"), v.BLOCK)

    def test_malformed_routes(self):
        self.assertEqual(verdict(route="nothing\n"), v.BLOCK)
        self.assertEqual(verdict(route=ROUTE_HEAD + "eth0 1\n"), v.BLOCK)
        self.assertEqual(verdict(route6="lo\n"), v.BLOCK)
        self.assertEqual(verdict(route6=r6("lo").replace("ffffffff", "zz")), v.BLOCK)

    def test_unknown_probe_failure(self):
        for name in ("EPERM", "EACCES", "EINVAL", "timeout", None):
            probes = dict(clean()["probes"], **{"192.0.2.1": name})
            self.assertEqual(verdict(probes=probes), v.BLOCK, name)

    def test_missing_probe(self):
        self.assertEqual(verdict(probes={}), v.BLOCK)

    def test_ipv6_absence_without_independent_evidence(self):
        self.assertEqual(verdict(route6=None, disable_ipv6="0\n"), v.BLOCK)
        self.assertEqual(verdict(route6=None, disable_ipv6=None), v.BLOCK)
        # "disabled" while an IPv6 address exists is a contradiction
        self.assertEqual(verdict(route6=None, disable_ipv6="1\n"), v.BLOCK)

    def test_ipv6_probe_exception_only_when_disabled(self):
        probes = dict(clean()["probes"], **{"2001:db8::1": "EADDRNOTAVAIL"})
        self.assertEqual(verdict(probes=probes), v.BLOCK)


class Command(unittest.TestCase):
    def test_reader_returns_none_for_unreadable_paths(self):
        self.assertIsNone(v.read("/nonexistent/net/dev"))

    def test_command_has_no_override(self):
        with open(v.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("environ", src)
        self.assertNotIn("getenv", src)
        self.assertNotIn("argv[", src)


if __name__ == "__main__":
    unittest.main()

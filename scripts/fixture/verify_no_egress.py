#!/usr/bin/env python3
"""Verify, from inside the current network namespace, that it has no path out
(M2-0 P2, P2-I03; IG-M2-P2-H02).

Exit 0 ALLOW: every required observation was read and understood, only loopback
exists, no route leaves it, and probes to documentation addresses are unreachable.
Exit 1 REFUSE: a way out was observed.
Exit 3 BLOCKED: something could not be read or understood; isolation is not shown.

It sends nothing: a UDP connect only asks the kernel for a route. It reads /proc
and takes no option or override; tests call evaluate() with synthetic input."""
import errno
import re
import socket
import sys

ALLOW, REFUSE, BLOCK = 0, 1, 3
PROBES = (("192.0.2.1", socket.AF_INET), ("198.51.100.1", socket.AF_INET), ("2001:db8::1", socket.AF_INET6))
IPV6_DISABLED_ERRORS = ("ENETUNREACH", "EADDRNOTAVAIL", "EAFNOSUPPORT")
_HEX = re.compile(r"[0-9a-fA-F]+\Z")


def read(path):
    try:
        with open(path, encoding="ascii") as f:
            return f.read()
    except (OSError, UnicodeError):
        return None


def probe(address, family):
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((address, 9))
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
    return "connected"


def _interfaces(text, refuse, block):
    lines = (text or "").splitlines()
    if len(lines) < 3 or not lines[0].startswith("Inter-|") or not lines[1].lstrip().startswith("face |"):
        return block("the interface table is missing, empty or not in the expected form")
    names = []
    for line in lines[2:]:
        name, colon, counters = line.partition(":")
        fields = counters.split()
        if not colon or not name.strip() or len(fields) != 16 or not all(f.isdigit() for f in fields):
            return block(f"unreadable interface line: {line[:60]!r}")
        names.append(name.strip())
    if "lo" not in names:
        block("the interface table does not list loopback")
    for name in names:
        if name != "lo":
            refuse(f"interface {name} exists")


def _routes4(text, refuse, block):
    lines = (text or "").splitlines()
    if not lines or lines[0].split()[:2] != ["Iface", "Destination"]:
        return block("the IPv4 route table is missing, empty or not in the expected form")
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 11:
            return block(f"unreadable IPv4 route line: {line[:60]!r}")
        refuse(f"IPv4 route via {fields[0]}")


def _routes6(text, disabled, refuse, block):
    if not text:
        if not disabled:
            block("the IPv6 route table is missing or empty and IPv6 is not established as disabled")
        return
    widths = (32, 2, 32, 2, 32, 8, 8, 8, 8)
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 10 or any(len(f) != w or not _HEX.match(f) for f, w in zip(fields, widths)):
            return block(f"unreadable IPv6 route line: {line[:60]!r}")
        if fields[9] != "lo":
            refuse(f"IPv6 route via {fields[9]}")


def evaluate(obs):
    """Returns (verdict, reasons). A way out wins over an unreadable observation."""
    refusals, blocks = [], []
    refuse, block = refusals.append, blocks.append
    # disabled only on the kernel's own word, with no IPv6 address anywhere
    disabled = (obs.get("disable_ipv6") or "").strip() == "1" and not (obs.get("if_inet6") or "").strip()
    _interfaces(obs.get("dev"), refuse, block)
    _routes4(obs.get("route"), refuse, block)
    _routes6(obs.get("route6"), disabled, refuse, block)
    probes = obs.get("probes") or {}
    for address, family in PROBES:
        got = probes.get(address)
        if got == "connected":
            refuse(f"a datagram socket to {address} was accepted: a route exists")
        elif got == "ENETUNREACH" or (family == socket.AF_INET6 and disabled and got in IPV6_DISABLED_ERRORS):
            continue
        else:
            block(f"the probe of {address} failed in an unexpected way ({got}); unreachability is not shown")
    if refusals:
        return REFUSE, refusals + blocks
    if blocks:
        return BLOCK, blocks
    return ALLOW, []


def observe():
    return {
        "dev": read("/proc/net/dev"),
        "route": read("/proc/net/route"),
        "route6": read("/proc/net/ipv6_route"),
        "if_inet6": read("/proc/net/if_inet6"),
        "disable_ipv6": read("/proc/sys/net/ipv6/conf/all/disable_ipv6"),
        "probes": {address: probe(address, family) for address, family in PROBES},
    }


def main():
    if len(sys.argv) != 1:
        print("usage: verify_no_egress.py (takes no arguments)", file=sys.stderr)
        return BLOCK
    verdict, reasons = evaluate(observe())
    word = {ALLOW: "NO EGRESS", REFUSE: "EGRESS", BLOCK: "BLOCKED"}[verdict]
    for reason in reasons:
        print(f"{word}: {reason}")
    if verdict == ALLOW:
        print("NO EGRESS: loopback only, no routes, documentation addresses unreachable")
    return verdict


if __name__ == "__main__":
    sys.exit(main())

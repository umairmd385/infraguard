#!/usr/bin/env bash
# Read-only discovery for "infraguard init". Reads the current kubectl context,
# Gateways, HTTPRoutes, Ingresses and Services, the AWS caller identity and this
# machine's name, then PRINTS an init command to review. It runs no init or
# audit, changes nothing, writes no file and records no approval.
#
# Usage: discover.sh [--no-resolve]
# Names are resolved with the system resolver only; --no-resolve skips that.
# INFRAGUARD_DISCOVER_RESOLVE=FILE (for tests) takes the addresses from a JSON
# object {"name": ["address", ...]} instead.
#
# Every output line outside the command starts with "#".
set -euo pipefail

exec python3 -I - "$@" <<'PY'
import concurrent.futures, ipaddress, json, os, re, shlex, shutil, socket, subprocess, sys

args = sys.argv[1:]
if args in (["-h"], ["--help"]):
    print("Usage: discover.sh [--no-resolve]")
    sys.exit(0)
if args not in ([], ["--no-resolve"]):
    sys.stderr.write("Usage: discover.sh [--no-resolve]\n")
    sys.exit(2)
resolve_names = not args

# The limits and patterns of internal/bootstrap and internal/hostname.
MAX_TARGETS = 1000
PRIVATE = [ipaddress.ip_network(n) for n in
           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
EKS_ARN = re.compile(r"arn:aws[a-z-]*:eks:[a-z0-9-]+:([0-9]{12}):cluster/[A-Za-z0-9][A-Za-z0-9_-]{0,99}")
CLUSTER = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
HOST = re.compile(r"[a-z0-9][a-z0-9._-]{0,253}")
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

notes = []

def note(text):
    notes.append(text)

def shown(value):
    """Untrusted text as one line of printable ASCII."""
    text = ascii(value)
    return text if len(text) <= 100 else text[:97] + "..."

def listing(title, values, render=shown):
    if not values:
        return
    note(title)
    for v in values[:50]:
        note("  " + render(v))
    if len(values) > 50:
        note("  ... and %d more" % (len(values) - 50))

def run(command):
    env = dict(os.environ, AWS_PAGER="")
    try:
        p = subprocess.run(command, capture_output=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", type(e).__name__
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

def obj(value):
    return value if isinstance(value, dict) else {}

def seq(value):
    return value if isinstance(value, list) else []

# --- Kubernetes ---------------------------------------------------------------

cluster, eks_account, found = None, None, []
if not shutil.which("kubectl"):
    note("kubectl is not installed; no cluster or host names were discovered.")
else:
    code, out, _ = run(["kubectl", "config", "current-context"])
    context = out.rstrip("\r\n")
    if code != 0 or not context:
        note("kubectl has no current context; no cluster or host names were discovered.")
    else:
        m = EKS_ARN.fullmatch(context)
        if m:
            cluster, eks_account = context, m.group(1)
        elif CLUSTER.fullmatch(context):
            cluster = context
        else:
            note("The kubectl context %s is not usable as --cluster. To check this cluster, add "
                 "--cluster with a lower case name and approval options, and run run.sh with "
                 "INFRAGUARD_KUBE_CONTEXT set to the context." % shown(context))

        def hosts_of(kind, item):
            meta, spec = obj(item.get("metadata")), obj(item.get("spec"))
            if kind == "Gateway":
                return [obj(l).get("hostname") for l in seq(spec.get("listeners"))]
            if kind == "HTTPRoute":
                return seq(spec.get("hostnames"))
            if kind == "Ingress":
                out = [obj(r).get("host") for r in seq(spec.get("rules"))]
                for t in seq(spec.get("tls")):
                    out += seq(obj(t).get("hosts"))
                return out
            value = obj(meta.get("annotations")).get("external-dns.alpha.kubernetes.io/hostname")
            return [v.strip() for v in value.split(",")] if isinstance(value, str) else []

        for kind, resource in (("Gateway", "gateways.gateway.networking.k8s.io"),
                               ("HTTPRoute", "httproutes.gateway.networking.k8s.io"),
                               ("Ingress", "ingresses.networking.k8s.io"),
                               ("Service", "services")):
            # Every read names the context read above, even if it is switched.
            code, out, err = run(["kubectl", "--context", context, "get", resource, "-A", "-o", "json"])
            if code != 0:
                if "doesn't have a resource type" in err:
                    note("This cluster has no %s resource." % kind)
                else:
                    note("Could not read %s objects, so host names may be missing: %s"
                         % (kind, shown(err.strip().split("\n")[-1])))
                continue
            try:
                items = seq(obj(json.loads(out)).get("items"))
            except (ValueError, RecursionError):
                note("Could not parse the %s list, so host names may be missing." % kind)
                continue
            for item in items:
                found += [h for h in hosts_of(kind, obj(item)) if h not in (None, "")]

# --- host names ---------------------------------------------------------------

def valid_name(name):
    if len(name) > 253:
        return False
    labels = name.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not LABEL.fullmatch(label):
            return False
        if label.startswith("xn--"):
            try:
                label.encode("ascii").decode("idna")
            except UnicodeError:
                return False
        elif label[2:4] == "--":
            return False
    # A numeric last label is an address form, not a name.
    return not re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1])

names, wildcards, invalid = set(), set(), set()
for raw in found:
    if not isinstance(raw, str) or not raw.isascii():
        invalid.add(shown(raw))
        continue
    name = raw.lower()
    if name.endswith("."):
        name = name[:-1]
    if name.startswith("*.") and valid_name(name[2:]):
        wildcards.add(name)
    elif valid_name(name):
        names.add(name)
    else:
        invalid.add(shown(raw))
names = sorted(names)
listing("WARNING: wildcard hosts were skipped; name each host you want assessed:", sorted(wildcards))
listing("Dropped, not valid host names:", sorted(invalid), render=str)

# --- resolution ---------------------------------------------------------------

override = os.environ.get("INFRAGUARD_DISCOVER_RESOLVE")

def lookup(name):
    try:
        # The trailing dot keeps the resolver's search suffixes out of it.
        return [i[4][0] for i in socket.getaddrinfo(name + ".", None, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        return []

public, private, addresses = [], [], set()
unresolved, unusable, over, over_public = [], [], [], []
if not resolve_names:
    listing("Not resolved (--no-resolve). Add each to --web-domain if public, or to "
            "--private-domain with a --cidr if private:", names)
else:
    if override:
        note("Addresses come from INFRAGUARD_DISCOVER_RESOLVE, not from the system resolver.")
        with open(override) as f:
            table = json.load(f)
        answers = [table.get(n, []) for n in names]
    else:
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            answers = list(pool.map(lookup, names))
    for name, answer in zip(names, answers):
        try:
            ips = {ipaddress.ip_address(a) for a in answer}
        except ValueError:
            unusable.append(name)
            continue
        inside = [any(ip in n for n in PRIVATE) for ip in ips]
        if not ips:
            unresolved.append(name)
        elif all(inside):
            if len(private) + 1 + len(addresses | ips) > MAX_TARGETS:
                over.append(name)
            else:
                private.append(name)
                addresses |= ips
        elif not any(inside) and all(ip.is_global and not ip.is_multicast for ip in ips):
            if len(public) < MAX_TARGETS:
                public.append(name)
            else:
                over_public.append(name)
        else:
            unusable.append(name)
listing("Not included, did not resolve:", unresolved)
listing("Not included, resolve to a mix of public and private or to special-use addresses:", unusable)
listing("Not included, over the limit of %d private names and addresses:" % MAX_TARGETS, over)
listing("Not included, over the limit of %d public names; run init for them with another --dir:"
        % MAX_TARGETS, over_public)
if private:
    note("--cidr lists the exact addresses the private names resolve to now. Check them against "
         "your approval; if they change, run discovery again.")

# --- AWS and this machine -----------------------------------------------------

account = None
if not shutil.which("aws"):
    note("aws is not installed; no --account.")
else:
    code, out, _ = run(["aws", "sts", "get-caller-identity", "--output", "json"])
    if code == 0:
        try:
            value = obj(json.loads(out)).get("Account")
        except (ValueError, RecursionError):
            value = None
        if isinstance(value, str) and re.fullmatch(r"[0-9]{12}", value):
            account = value
    if account is None:
        note("aws is not configured or did not return an account ID; no --account.")
    elif eks_account and eks_account != account:
        note("WARNING: the EKS cluster is in account %s but the aws credentials are for %s."
             % (eks_account, account))

machine = socket.gethostname().lower()
if not HOST.fullmatch(machine):
    note("This machine's name %s is not usable; add --host NAME to check it." % shown(machine))
    machine = None

# --- output -------------------------------------------------------------------

options = []
for flag, value in (("--cluster", cluster), ("--account", account), ("--host", machine),
                    ("--web-domain", ",".join(public)), ("--private-domain", ",".join(private)),
                    ("--cidr", ",".join(str(ipaddress.ip_network(a)) for a in
                                        sorted(addresses, key=lambda a: (a.version, a))))):
    if value:
        options.append(flag + " " + shlex.quote(value))
if cluster or account or private:
    note("Cluster, account and private checks need an approval you already have. Fill in every "
         "<...> below; init does not write an approval for you.")
    options += ["--approval-document '<FILE>'", "--approved-by '<NAME, ROLE>'",
                "--reference '<TICKET>'", "--valid-days '<1-90>'"]

apexes = set()
for name in public:
    labels = name.split(".")
    n = 2
    if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("ac", "co", "com", "edu", "gov", "net", "org"):
        n = 3
    apexes.add(".".join(labels[-n:]))

print("# Suggested by discover.sh. Nothing was run or changed. Review every target and")
print("# remove anything you do not own or are not allowed to assess.")
for n in notes:
    print("# " + n)
if apexes:
    print("#")
    print("# Optional, adds email checks. Only for domains you own, add to the command (and")
    print("# take the same name out of --web-domain):")
    for apex in sorted(apexes):
        print("#   --domain " + shlex.quote(apex))
print()
print(" \\\n  ".join(["infraguard init"] + options))
PY

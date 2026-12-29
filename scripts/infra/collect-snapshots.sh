#!/usr/bin/env bash
# Read-only host posture snapshot collector matching M9 HostSnapshot schema.
# Reads Docker daemon settings and its socket unit, containers (running and
# stopped), three sysctls and the effective SSH settings. A section that cannot be read is left out, so the
# evaluator reports it as unknown rather than secure.
# Set INFRAGUARD_HOST to the name this host has in scope.hosts.
set -euo pipefail

out="${1:-host-snapshot.json}"
umask 077

python3 -I - "$out" <<'PY'
import datetime, glob, json, os, re, shutil, subprocess, sys

out_path = sys.argv[1]
ROOT = os.environ.get("INFRAGUARD_HOST_ROOT", "")

def path(p):
    return ROOT + p

def read(p):
    with open(path(p), encoding="utf-8", errors="replace") as f:
        return f.read()

def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=30).stdout

def warn(section, exc):
    sys.stderr.write(f"WARNING: {section} not read: {exc}\n")

def sysctl():
    def value(name):
        return int(read("/proc/sys/" + name).strip())
    return {
        "ip_forward": value("net/ipv4/ip_forward"),
        "kptr_restrict": value("kernel/kptr_restrict"),
        "suid_dumpable": value("fs/suid_dumpable"),
    }

ROOT_LOGIN_ON = ("yes", "without-password", "prohibit-password")

def sshd_lines(name, depth=0):
    """Yields (keyword, value, in_match) in the order sshd reads them."""
    if depth > 8:
        raise ValueError("Include nesting too deep")
    in_match = False
    for line in read(name).splitlines():
        m = re.match(r'\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.*)', line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).split("#")[0].strip().strip('"')
        if key == "match":
            in_match = value.lower() != "all"
        elif key == "include":
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                for found in sorted(glob.glob(path(pattern))):
                    for k, v, inner in sshd_lines(found[len(ROOT):], depth + 1):
                        yield k, v, in_match or inner
        else:
            yield key, value.lower(), in_match

def ssh():
    first, in_match = {}, []
    for key, value, matched in sshd_lines("/etc/ssh/sshd_config"):
        if matched:
            in_match.append((key, value))
        else:
            first.setdefault(key, value)  # sshd keeps the first value
    if not ROOT:
        try:  # authoritative, but usually needs root
            for line in run("sshd", "-T").splitlines():
                key, _, value = line.partition(" ")
                first[key.lower()] = value.lower()
        except (OSError, subprocess.SubprocessError):
            pass
    root_login = first.get("permitrootlogin", "prohibit-password") in ROOT_LOGIN_ON
    password = first.get("passwordauthentication", "yes") == "yes"
    for key, value in in_match:
        root_login = root_login or key == "permitrootlogin" and value in ROOT_LOGIN_ON
        password = password or key == "passwordauthentication" and value == "yes"
    return {"permit_root_login": bool(root_login), "password_authentication": bool(password)}

def docker_installed():
    return shutil.which("docker") is not None or os.path.exists(path("/etc/docker/daemon.json"))

def dockerd_args():
    for cmdline in glob.glob(path("/proc/[0-9]*/cmdline")):
        try:
            with open(cmdline, "rb") as f:
                args = f.read().decode("utf-8", "replace").split("\0")
        except OSError:
            continue
        if os.path.basename(args[0]) == "dockerd":
            return args[1:]
    return []

UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
             "/usr/lib/systemd/system", "/lib/systemd/system")

def socket_listeners():
    """docker.socket's ListenStream values with drop-ins applied, or None when
    there is no unit to read."""
    main = next((d + "/docker.socket" for d in UNIT_DIRS if os.path.exists(path(d + "/docker.socket"))), None)
    if main is None:
        return None
    dropins = {}
    for d in UNIT_DIRS:
        try:
            names = os.listdir(path(d + "/docker.socket.d"))
        except FileNotFoundError:
            continue
        for name in names:
            if name.endswith(".conf"):
                dropins.setdefault(name, d + "/docker.socket.d/" + name)
    listeners = []
    for unit in [main] + [dropins[n] for n in sorted(dropins)]:
        for line in read(unit).splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() == "ListenStream":
                listeners = listeners + [value.strip()] if value.strip() else []
    return listeners

# Sections that were read only in part.
incomplete = []

def docker_daemon():
    if not docker_installed():
        raise OSError("docker is not installed; deselect docker-daemon if that is expected")
    try:
        config = json.loads(read("/etc/docker/daemon.json") or "{}")
    except FileNotFoundError:
        config = {}
    args = dockerd_args()
    hosts = list(config.get("hosts") or [])
    for i, a in enumerate(args):
        if a in ("-H", "--host") and i + 1 < len(args):
            hosts.append(args[i + 1])
        elif a.startswith(("--host=", "-H=")):
            hosts.append(a.split("=", 1)[1])
    # With fd://, or a daemon not yet started by its socket, systemd holds the listeners.
    activated = any(h.startswith("fd://") for h in hosts)
    if activated or not args:
        try:
            listeners = socket_listeners()
        except OSError as exc:
            warn("docker.socket", exc)
            listeners = None
        if listeners is None and activated:
            sys.stderr.write("WARNING: docker_daemon incomplete: dockerd uses fd:// and docker.socket was not read\n")
            incomplete.append("docker_daemon")
        # A path or abstract name is a unix socket; a port or address is TCP.
        hosts += ["tcp://" + v for v in listeners or [] if not v.startswith(("/", "@", "%", "vsock:"))]
    tls = config.get("tlsverify") is True or any(a in ("--tlsverify", "--tlsverify=true") for a in args)
    return {
        "unencrypted_tcp": not tls and any(h.startswith("tcp://") for h in hosts),
        "icc_enabled": config.get("icc", True) is not False and "--icc=false" not in args,
        "no_new_privileges": config.get("no-new-privileges") is True
            or any(a in ("--no-new-privileges", "--no-new-privileges=true") for a in args),
    }

MAX_CONTAINERS = 1000

def containers():
    if not docker_installed():
        raise OSError("docker is not installed")
    # Running containers first, so the bound drops only stopped ones.
    ids = list(dict.fromkeys(run("docker", "ps", "-q").split() + run("docker", "ps", "-aq").split()))
    if len(ids) > MAX_CONTAINERS:
        sys.stderr.write(f"WARNING: containers incomplete: reading {MAX_CONTAINERS} of {len(ids)}\n")
        incomplete.append("containers")
        ids = ids[:MAX_CONTAINERS]
    found = json.loads(run("docker", "inspect", *ids)) if ids else []
    def socket(mount):
        source = os.path.normpath(mount.get("Source") or ".")
        return source.endswith("docker.sock") or source in ("/", "/run", "/var/run")
    return [{
        "name": c["Name"].lstrip("/"),
        "privileged": bool((c.get("HostConfig") or {}).get("Privileged")),
        "docker_socket_mounted": any(socket(m) for m in c.get("Mounts") or []),
    } for c in found]

snap = {"metadata": {"exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}}
if os.environ.get("INFRAGUARD_HOST"):
    snap["metadata"]["target"] = os.environ["INFRAGUARD_HOST"]
for section, collect in (("docker_daemon", docker_daemon), ("containers", containers), ("sysctl", sysctl), ("ssh", ssh)):
    try:
        snap[section] = collect()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        warn(section, exc)
if incomplete:
    snap["metadata"]["incomplete"] = incomplete

with open(out_path, "w") as f:
    json.dump(snap, f, indent=2)
print(f"Wrote read-only host snapshot to {out_path}")
PY

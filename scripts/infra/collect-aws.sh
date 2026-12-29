#!/usr/bin/env bash
# Read-only AWS account posture snapshot collector matching M7 AWSSnapshot schema.
# Uses only read-only actions from internal/infra/aws_readonly_policy.json and fails
# closed if core read APIs return AccessDenied (e.g. missing MFA session).
set -euo pipefail

out="${1:-aws-snapshot.json}"
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-ap-southeast-2}}"
umask 077

python3 -I - "$out" "$region" <<'PY'
import datetime, fnmatch, json, os, re, subprocess, sys

out_path, region = sys.argv[1], sys.argv[2]

# (service, region) pairs whose endpoint could not be reached. Each later call
# would only wait through the same timeouts, so it fails at once instead.
unreachable = set()

def aws_json(args):
    endpoint = (args[0], args[args.index("--region") + 1]) if "--region" in args else None
    if endpoint in unreachable:
        raise RuntimeError(f"aws {' '.join(args)} not tried: the endpoint could not be reached")
    proc = subprocess.run(["aws"] + args + ["--cli-connect-timeout", "10", "--output", "json"], capture_output=True, text=True)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        if endpoint and ("Connect timeout on endpoint URL" in msg or "Could not connect to the endpoint URL" in msg):
            unreachable.add(endpoint)
        raise RuntimeError(f"aws {' '.join(args)} failed: {msg}")
    return json.loads(proc.stdout)

# Verify active credentials and fail closed cleanly if MFA / IAM read permissions are absent.
account = aws_json(["sts", "get-caller-identity"])["Account"]
expected = os.environ.get("INFRAGUARD_ACCOUNT", "")
if expected and account != expected:
    sys.stderr.write(f"ERROR: these AWS credentials are for account {account}, not {expected}; nothing else was read\n")
    sys.exit(6)
try:
    summary = (aws_json(["iam", "get-account-summary"])).get("SummaryMap", {})
except RuntimeError as exc:
    sys.stderr.write(f"ERROR: cannot read AWS IAM posture (ensure MFA/read-only role is active): {exc}\n")
    sys.exit(6)

root_mfa = bool(summary.get("AccountMFAEnabled", 0))
root_keys = bool(summary.get("AccountAccessKeysPresent", 0))

incomplete = set()

def as_list(v):
    return v if isinstance(v, list) else [] if v is None else [v]

def allows(statements, action):
    """Unconstrained Allow of action on every resource. Deny statements, SCPs
    and permission boundaries are not evaluated."""
    action = action.lower()
    conditioned = None
    for st in statements:
        if st.get("Effect") != "Allow" or "*" not in as_list(st.get("Resource")):
            continue
        if "NotAction" in st:
            matched = not any(fnmatch.fnmatchcase(action, p.lower()) for p in as_list(st["NotAction"]))
        else:
            matched = any(fnmatch.fnmatchcase(action, p.lower()) for p in as_list(st.get("Action")))
        if matched:
            # A later unconditioned Allow outranks an earlier conditioned one.
            if not st.get("Condition"):
                return st
            conditioned = conditioned or st
    return conditioned

def is_admin(statements):
    return any(st.get("Effect") == "Allow" and "*" in as_list(st.get("Resource"))
               and any(a in ("*", "*:*") for a in as_list(st.get("Action"))) for st in statements)

ESCALATIONS = (
    "iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup", "sts:AssumeRole",
)

iam_users, escalations, admin_roles = [], [], []
try:
    details = aws_json(["iam", "get-account-authorization-details"])
except RuntimeError as exc:
    sys.stderr.write(f"WARNING: IAM policies not read: {exc}\n")
    details = {}
    incomplete.update(("iam_users", "iam_escalation_paths"))

managed = {}
for pol in details.get("Policies", []):
    for ver in pol.get("PolicyVersionList", []):
        if ver.get("IsDefaultVersion"):
            managed[pol["Arn"]] = as_list((ver.get("Document") or {}).get("Statement"))

def statements_of(entity, inline_key):
    out = []
    for doc in entity.get(inline_key, []):
        out += as_list((doc.get("PolicyDocument") or {}).get("Statement"))
    for att in entity.get("AttachedManagedPolicies", []):
        if att.get("PolicyArn", "").endswith(":policy/AdministratorAccess"):
            out.append({"Effect": "Allow", "Action": "*", "Resource": "*"})
        out += managed.get(att.get("PolicyArn"), [])
    return out

def add_escalations(principal, statements):
    # All of IAM is one finding, not one per action.
    every_iam = allows(statements, "iam:AnyAction")
    all_iam = every_iam is not None and not every_iam.get("Condition")
    if all_iam:
        escalations.append({"principal": principal, "action": "iam:*"})
    for action in ESCALATIONS:
        if all_iam and action.startswith("iam:"):
            continue
        st = allows(statements, action)
        # A condition usually constrains who or what; it is not judged here.
        if st is not None and not st.get("Condition"):
            escalations.append({"principal": principal, "action": action})

groups = {g["GroupName"]: statements_of(g, "GroupPolicyList") for g in details.get("GroupDetailList", [])}
for u in details.get("UserDetailList", []):
    statements = statements_of(u, "UserPolicyList")
    for g in u.get("GroupList", []):
        statements += groups.get(g, [])
    admin = is_admin(statements)
    iam_users.append({"name": u["UserName"], "wildcard_admin": admin})
    if not admin:
        add_escalations("user/" + u["UserName"], statements)
for r in details.get("RoleDetailList", []):
    statements = statements_of(r, "RolePolicyList")
    if r.get("Path", "/").startswith("/aws-service-role/"):
        continue
    if is_admin(statements):
        admin_roles.append(r["RoleName"])
    else:
        add_escalations("role/" + r["RoleName"], statements)

# Which Kubernetes service accounts may assume a role through its trust policy.
# Anything not understood marks the role unevaluated, never untrusted.
MAX_SUBJECTS = 50

def trust_of(role):
    doc = role.get("AssumeRolePolicyDocument")
    out = {"role": role["RoleName"], "subjects": [], "unevaluated": False}
    if not isinstance(doc, dict):
        out["unevaluated"] = True
        return out
    subjects, denied = set(), False
    for st in as_list(doc.get("Statement")):
        web = "NotAction" in st or any(fnmatch.fnmatchcase("sts:assumerolewithwebidentity", a.lower()) for a in as_list(st.get("Action")))
        if not web:
            continue
        if st.get("Effect") != "Allow":
            denied = True
            continue
        principal = st.get("Principal")
        if "NotAction" in st or "NotPrincipal" in st or not isinstance(principal, dict):
            out["unevaluated"] = True
            continue
        for provider in as_list(principal.get("Federated")):
            if ":oidc-provider/" not in provider:
                continue
            issuer = provider.split(":oidc-provider/", 1)[1]
            found, understood = None, True
            for op, tests in (st.get("Condition") or {}).items():
                for key, value in tests.items():
                    values = as_list(value)
                    if op not in ("StringEquals", "StringLike"):
                        understood = False
                    elif key.lower() == (issuer + ":aud").lower():
                        understood = understood and "sts.amazonaws.com" in values
                    elif key.lower() == (issuer + ":sub").lower() and found is None and not any("${" in v for v in values):
                        # StringEquals takes * and ? literally, which no name contains.
                        found = [v for v in values if op == "StringLike" or not set("*?") & set(v)]
                    else:
                        understood = False
            if found is None:
                # An EKS provider issues tokens to service accounts only.
                understood = understood and issuer.startswith("oidc.eks.")
                found = ["*"]
            if understood:
                subjects.update(v for v in found if re.fullmatch(r"[a-z0-9.:*?-]{1,253}", v))
            else:
                out["unevaluated"] = True
    if denied:
        return dict(out, unevaluated=True)
    out["subjects"] = sorted(subjects)[:MAX_SUBJECTS]
    out["unevaluated"] = out["unevaluated"] or len(subjects) > MAX_SUBJECTS
    return out

linked = set(admin_roles) | {p["principal"][len("role/"):] for p in escalations if p["principal"].startswith("role/")}
role_trust = [trust_of(r) for r in details.get("RoleDetailList", []) if r["RoleName"] in linked]

def missing_config(exc, code):
    return code in str(exc)

s3_buckets = []
try:
    buckets = aws_json(["s3api", "list-buckets"]).get("Buckets", [])
except RuntimeError as exc:
    sys.stderr.write(f"WARNING: buckets not listed: {exc}\n")
    buckets = []
    incomplete.add("s3_buckets")
# The account's Public Access Block applies to every bucket, setting by setting.
account_pab = {}
account_pab_read = True
try:
    account_pab = aws_json(["s3control", "get-public-access-block", "--account-id", account, "--region", region]).get("PublicAccessBlockConfiguration") or {}
except RuntimeError as exc:
    if not missing_config(exc, "NoSuchPublicAccessBlockConfiguration"):
        account_pab_read = False
        sys.stderr.write(f"WARNING: account Public Access Block not read: {exc}\n")

for b in buckets:
    bname = b["Name"]
    try:
        try:
            cfg = aws_json(["s3api", "get-public-access-block", "--bucket", bname]).get("PublicAccessBlockConfiguration") or {}
        except RuntimeError as exc:
            if not missing_config(exc, "NoSuchPublicAccessBlockConfiguration"):
                raise
            cfg = {}
        try:
            status = aws_json(["s3api", "get-bucket-policy-status", "--bucket", bname]).get("PolicyStatus") or {}
        except RuntimeError as exc:
            if not missing_config(exc, "NoSuchBucketPolicy"):
                raise
            status = {}
    except RuntimeError as exc:
        # Unknown is neither safe nor unsafe: leave the bucket out and say so.
        sys.stderr.write(f"WARNING: bucket {bname} not read: {exc}\n")
        incomplete.add("s3_buckets")
        continue
    pab_ok = all(cfg.get(k) is True or account_pab.get(k) is True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
    # A missing account-level read cannot establish that a bucket lacks a
    # setting. Keep buckets proven protected locally, and mark the rest unknown.
    if not pab_ok and not account_pab_read:
        incomplete.add("s3_buckets")
        s3_buckets.append({"name": bname, "public_policy": bool(status.get("IsPublic", False))})
    else:
        s3_buckets.append({"name": bname, "public_access_block": pab_ok, "public_policy": bool(status.get("IsPublic", False))})

# Every enabled region, unless INFRAGUARD_AWS_REGIONS narrows it on purpose.
# What a narrowed run leaves out is recorded, so that it can be said.
regions_excluded = []
regions = [r for r in os.environ.get("INFRAGUARD_AWS_REGIONS", "").split(",") if r]
if not regions:
    try:
        regions = sorted(r["RegionName"] for r in aws_json(["ec2", "describe-regions", "--region", region]).get("Regions", []))
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: regions not listed, reading only {region}: {exc}\n")
        regions = [region]
        incomplete.update(("security_groups", "ec2_instances", "cloud_trails"))
else:
    try:
        enabled = [r["RegionName"] for r in aws_json(["ec2", "describe-regions", "--region", region]).get("Regions", [])]
        regions_excluded = sorted(set(enabled) - set(regions))
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: regions not listed, so those left out are unnamed: {exc}\n")
        regions_excluded = ["unlisted"]


def merged(spans):
    """Joins overlapping and adjacent port ranges; nothing is dropped."""
    out = []
    for lo, hi in sorted(spans):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out

def world_ports(permissions):
    """(all_ports, single TCP ports, TCP ranges and UDP) open to the world, or
    None when no rule is. Protocols without ports, such as ICMP, are not listed."""
    world, every = False, False
    spans = {"tcp": [], "udp": []}
    for perm in permissions:
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
        cidr6 = [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
        if "0.0.0.0/0" not in cidrs and "::/0" not in cidr6:
            continue
        world = True
        proto = perm.get("IpProtocol")
        if proto == "-1":
            every = True
            continue
        proto = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}.get(proto)
        if proto:
            lo, hi = perm.get("FromPort"), perm.get("ToPort")
            if not isinstance(lo, int) or not isinstance(hi, int) or lo < 0 or hi < 0:
                lo, hi = 0, 65535
            spans[proto].append((lo, hi))
    if not world:
        return None
    if every:
        return True, [], []
    tcp, udp = merged(spans["tcp"]), merged(spans["udp"])
    all_tcp = any(lo <= 1 and hi == 65535 for lo, hi in tcp)
    if all_tcp:
        tcp = []
    ranges = [{"protocol": "tcp", "from": lo, "to": hi} for lo, hi in tcp if lo != hi]
    ranges += [{"protocol": "udp", "from": lo, "to": hi} for lo, hi in udp]
    return all_tcp, [lo for lo, hi in tcp if lo == hi], ranges

sec_groups, ec2_instances = [], []
trails, unread_multi_region, failed_regions = {}, set(), set()
trails_listed = False

def not_read(region_name, section, what, exc):
    sys.stderr.write(f"WARNING: {region_name}: {what} not read: {exc}\n")
    incomplete.add(section)
    failed_regions.add(region_name)

def attach(name, groups):
    """Counts the network interfaces using each group read in this region. When
    they cannot be read the counts are left out, and the rating does not drop."""
    if not groups:
        return
    try:
        interfaces = aws_json(["ec2", "describe-network-interfaces", "--region", name]).get("NetworkInterfaces", [])
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: {name}: network interfaces not read, rating groups as if attached: {exc}\n")
        return
    for g in groups:
        using = [i for i in interfaces if any(x.get("GroupId") == g["id"] for x in i.get("Groups", []))]
        g["interfaces"] = len(using)
        g["public_interfaces"] = sum(1 for i in using if i.get("Association", {}).get("PublicIp"))

def read_region(name):
    global trails_listed
    first_group = len(sec_groups)
    default_vpcs = set()
    try:
        default_vpcs = {v["VpcId"] for v in aws_json(["ec2", "describe-vpcs", "--region", name]).get("Vpcs", []) if v.get("IsDefault")}
    except RuntimeError as exc:
        not_read(name, "security_groups", "VPCs", exc)
    try:
        for sg in aws_json(["ec2", "describe-security-groups", "--region", name]).get("SecurityGroups", []):
            found = world_ports(sg.get("IpPermissions", []))
            if found:
                all_ports, ports, port_ranges = found
                sec_groups.append({
                    "id": sg["GroupId"],
                    "default_vpc": sg.get("VpcId") in default_vpcs,
                    "ingress_world": True,
                    "all_ports": all_ports,
                    "ports": ports,
                    "port_ranges": port_ranges,
                })
    except RuntimeError as exc:
        not_read(name, "security_groups", "security groups", exc)
    attach(name, sec_groups[first_group:])

    try:
        for res in aws_json(["ec2", "describe-instances", "--region", name]).get("Reservations", []):
            for inst in res.get("Instances", []):
                if (inst.get("State") or {}).get("Name") == "terminated":
                    continue
                mopts = inst.get("MetadataOptions") or {}
                ec2_instances.append({
                    "id": inst["InstanceId"],
                    "imdsv1_enabled": mopts.get("HttpTokens") != "required" and mopts.get("HttpEndpoint") != "disabled",
                    "public_ip": bool(inst.get("PublicIpAddress")),
                })
    except RuntimeError as exc:
        not_read(name, "ec2_instances", "instances", exc)

    try:
        listed = aws_json(["cloudtrail", "describe-trails", "--region", name]).get("trailList", [])
    except RuntimeError as exc:
        not_read(name, "cloud_trails", "trails", exc)
        return
    trails_listed = True
    for tr in listed:
        ident = tr.get("TrailARN") or tr["Name"]
        if "is_logging" in trails.get(ident, {}):
            continue
        trail = trails[ident] = {
            "name": tr["Name"],
            "multi_region": bool(tr.get("IsMultiRegionTrail", False)),
            "log_file_validation": bool(tr.get("LogFileValidationEnabled", False)),
        }
        try:
            st = aws_json(["cloudtrail", "get-trail-status", "--region", tr.get("HomeRegion") or name, "--name", ident])
        except RuntimeError as exc:
            not_read(name, "cloud_trails", f"status of trail {tr['Name']}", exc)
            if trail["multi_region"]:
                unread_multi_region.add(ident)
            continue
        trail["is_logging"] = bool(st.get("IsLogging", False))
        unread_multi_region.discard(ident)

for name in regions:
    read_region(name)

if failed_regions:
    sys.stderr.write(f"WARNING: not everything was read in: {', '.join(sorted(failed_regions))}. The affected checks stay incomplete. "
                     "Grant read access there, or set INFRAGUARD_AWS_REGIONS to the regions you use (regions left out are not assessed).\n")

snap = {
    "metadata": {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": account,
        "incomplete": sorted(incomplete),
        "regions": regions,
        "regions_excluded": regions_excluded,
        "world_ports_complete": True,
    },
    "root_mfa_enabled": root_mfa,
    "root_access_keys_active": root_keys,
    "iam_users": iam_users,
    "iam_escalation_paths": escalations,
    "iam_admin_roles": sorted(admin_roles),
    "iam_role_trust": role_trust,
    "ec2_instances": ec2_instances,
    "s3_buckets": s3_buckets,
    "security_groups": sec_groups,
    "cloud_trails": list(trails.values()),
}

# A multi-region trail shows up in every region, so one region's list is enough
# to say that none is logging, unless such a trail's status was not read.
if "cloud_trails" in incomplete and trails_listed and not unread_multi_region:
    snap["metadata"]["trail_list_read"] = True

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, mode=0o700, exist_ok=True)
with open(out_path, "w") as f:
    json.dump(snap, f, indent=2)
os.chmod(out_path, 0o600)
print(f"Wrote read-only AWS snapshot to {out_path} (region={region})")
PY

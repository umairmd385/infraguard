#!/usr/bin/env bash
# Read-only AWS account posture snapshot collector matching M7 AWSSnapshot schema.
# Uses only read-only actions from internal/infra/aws_readonly_policy.json and fails
# closed if core read APIs return AccessDenied (e.g. missing MFA session).
set -euo pipefail

out="${1:-aws-snapshot.json}"
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-ap-southeast-2}}"
umask 077

python3 - "$out" "$region" <<'PY'
import datetime, fnmatch, json, os, subprocess, sys

out_path, region = sys.argv[1], sys.argv[2]

def aws_json(args):
    proc = subprocess.run(["aws"] + args + ["--output", "json"], capture_output=True, text=True)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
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
    for st in statements:
        if st.get("Effect") != "Allow" or "*" not in as_list(st.get("Resource")):
            continue
        if "NotAction" in st:
            if not any(fnmatch.fnmatchcase(action, p.lower()) for p in as_list(st["NotAction"])):
                return st
        elif any(fnmatch.fnmatchcase(action, p.lower()) for p in as_list(st.get("Action"))):
            return st
    return None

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

def missing_config(exc, code):
    return code in str(exc)

s3_buckets = []
try:
    buckets = aws_json(["s3api", "list-buckets"]).get("Buckets", [])
except RuntimeError as exc:
    sys.stderr.write(f"WARNING: buckets not listed: {exc}\n")
    buckets = []
    incomplete.add("s3_buckets")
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
    pab_ok = all(cfg.get(k) is True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
    s3_buckets.append({"name": bname, "public_access_block": pab_ok, "public_policy": bool(status.get("IsPublic", False))})

# Every enabled region, unless INFRAGUARD_AWS_REGIONS narrows it on purpose.
regions = [r for r in os.environ.get("INFRAGUARD_AWS_REGIONS", "").split(",") if r]
if not regions:
    try:
        regions = sorted(r["RegionName"] for r in aws_json(["ec2", "describe-regions", "--region", region]).get("Regions", []))
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: regions not listed, reading only {region}: {exc}\n")
        regions = [region]
        incomplete.update(("security_groups", "ec2_instances", "cloud_trails"))

# Ports the evaluator judges.
WATCHED = (22, 3389, 5432, 3306, 2375, 6443, 11434, 8000, 8265, 8888, 5000, 6333, 19530, 7860)
sec_groups, ec2_instances, cloud_trails, seen_trails = [], [], [], set()
def read_region(name):
    default_vpcs = set()
    try:
        default_vpcs = {v["VpcId"] for v in aws_json(["ec2", "describe-vpcs", "--region", name]).get("Vpcs", []) if v.get("IsDefault")}
        for sg in aws_json(["ec2", "describe-security-groups", "--region", name]).get("SecurityGroups", []):
            ingress_world = False
            all_ports = False
            ports = set()
            for perm in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
                cidr6 = [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                if "0.0.0.0/0" in cidrs or "::/0" in cidr6:
                    ingress_world = True
                    proto = perm.get("IpProtocol")
                    fp, tp = perm.get("FromPort"), perm.get("ToPort")
                    if proto == "-1" or proto in ("tcp", "6") and fp == 0 and tp == 65535:
                        all_ports = True
                    elif proto in ("tcp", "6") and isinstance(fp, int) and isinstance(tp, int):
                        if fp == tp:
                            ports.add(fp)
                        else:
                            ports.update(c for c in WATCHED if fp <= c <= tp)
            if ingress_world:
                sec_groups.append({
                    "id": sg["GroupId"],
                    "default_vpc": sg.get("VpcId") in default_vpcs,
                    "ingress_world": True,
                    "all_ports": all_ports,
                    "ports": sorted(ports),
                })
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: {name}: security groups not read: {exc}\n")
        incomplete.add("security_groups")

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
        sys.stderr.write(f"WARNING: {name}: instances not read: {exc}\n")
        incomplete.add("ec2_instances")

    try:
        for tr in aws_json(["cloudtrail", "describe-trails", "--region", name]).get("trailList", []):
            ident = tr.get("TrailARN") or tr["Name"]
            if ident in seen_trails:
                continue
            seen_trails.add(ident)
            st = aws_json(["cloudtrail", "get-trail-status", "--region", tr.get("HomeRegion") or name, "--name", ident])
            cloud_trails.append({
                "name": tr["Name"],
                "multi_region": bool(tr.get("IsMultiRegionTrail", False)),
                "log_file_validation": bool(tr.get("LogFileValidationEnabled", False)),
                "is_logging": bool(st.get("IsLogging", False)),
            })
    except RuntimeError as exc:
        sys.stderr.write(f"WARNING: {name}: trails not read: {exc}\n")
        incomplete.add("cloud_trails")

for name in regions:
    read_region(name)

snap = {
    "metadata": {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": account,
        "incomplete": sorted(incomplete),
        "regions": regions,
    },
    "root_mfa_enabled": root_mfa,
    "root_access_keys_active": root_keys,
    "iam_users": iam_users,
    "iam_escalation_paths": escalations,
    "iam_admin_roles": sorted(admin_roles),
    "ec2_instances": ec2_instances,
    "s3_buckets": s3_buckets,
    "security_groups": sec_groups,
    "cloud_trails": cloud_trails,
}

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, mode=0o700, exist_ok=True)
with open(out_path, "w") as f:
    json.dump(snap, f, indent=2)
os.chmod(out_path, 0o600)
print(f"Wrote read-only AWS snapshot to {out_path} (region={region})")
PY

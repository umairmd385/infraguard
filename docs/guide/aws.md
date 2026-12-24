# Check an AWS account

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

**Checks:** IAM (root MFA and keys, administrator users, ways to gain more access), S3 public access, open security group ports and IMDSv1, CloudTrail logging.

A script reads your account with **your own** AWS CLI credentials and writes a JSON snapshot. The `infraguard` program only reads that file and never holds your credentials.

## You need

- The `aws` CLI and `python3`.
- Credentials for the account with the read actions in [aws_readonly_policy.json](../../internal/infra/aws_readonly_policy.json).
- A written [approval](getting-started.md#approvals).

## Run it

```bash
aws sts get-caller-identity          # is this the right account?
infraguard init --dir ~/ig-aws --account 123456789012 \
  --approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
~/ig-aws/run.sh
```

Use `AWS_PROFILE=name ~/ig-aws/run.sh` to pick a profile. The script stops if the credentials belong to another account.

## Regions

Every enabled region is read. If one cannot be reached or is denied, the run is **incomplete**, and a warning names the region. To read only the regions you use:

```bash
INFRAGUARD_AWS_REGIONS=us-east-1,eu-west-1 ~/ig-aws/run.sh
```

Regions you leave out are not checked, and the report does not warn about them. `diff` shows their earlier findings as indeterminate, not fixed.

## Limits

Only unconditioned `Allow` statements on resource `*` are analysed for privilege escalation. Deny rules, service control policies and permission boundaries are not evaluated. See [limitations](../reference/LIMITATIONS.md).

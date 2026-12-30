# Pinned native AWS collection

`audit` can read a first set of AWS services itself. Read
[ADR-0021](../design/ADR/0021-pinned-aws-collection.md) for what it covers: IAM
account summary, security groups, EC2 metadata options and CloudTrail. It does
not read S3 or IAM policies; those checks stay incomplete. It has been tested
against synthetic responses only.

Use short-lived session credentials of a read-only role
(`internal/infra/aws_readonly_policy.json`). Keep the files in a private
directory, each secret file readable by you alone.

`binding.json`:

```json
{
  "version": 1,
  "account": "123456789012",
  "caller_arn": "arn:aws:sts::123456789012:assumed-role/audit/session",
  "regions": ["ap-south-1", "us-east-1"],
  "access_key_id": "ASIA...",
  "secret_file": "secret",
  "secret_sha256": "<sha256 of exact secret file bytes>",
  "session_token_file": "session",
  "session_token_sha256": "<sha256 of exact session token file bytes>"
}
```

`caller_arn` is what `aws sts get-caller-identity` reports for those
credentials. Omit the two session fields for long-lived keys. Only the listed
regions are read; enabled regions left out are named in the report.

In the audit configuration declare exactly that account in `scope.accounts`, set
`infra.aws_connection_file: binding.json` instead of `infra.snapshot_file`, and
in the cloud grant add `connection_sha256` (of the binding file) and
`connection_isolation: application_only`. Have the approver review the binding.

```bash
infraguard validate --config aws.yaml
infraguard plan --config aws.yaml
infraguard audit --config aws.yaml
```

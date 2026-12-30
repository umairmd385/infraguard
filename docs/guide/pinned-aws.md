# Pinned native AWS collection

`audit` can read a first set of AWS services itself. Read
[ADR-0021](../design/ADR/0021-pinned-aws-collection.md) for what it covers: IAM
account summary, security groups, EC2 metadata options, CloudTrail and S3 bucket
public-access settings, policy status, encryption, versioning, logging,
ownership and ACL metadata. The bucket policy document is read transiently
and only its presence is retained. S3 object contents are never read.
IAM policies and effective permissions remain unassessed. It has been tested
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
  "session_token_sha256": "<sha256 of exact session token file bytes>",
  "session_expires_at": "2030-01-01T00:00:00Z"
}
```

`caller_arn` is what `aws sts get-caller-identity` reports for those
credentials. Omit all three session fields for long-lived keys. For session credentials,
provide the actual UTC expiry from the credential issuer. The guard refuses
reads after that time and never refreshes credentials. Only the listed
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

S3 listing is restricted to approved regions. Bucket reads include the expected
account owner. Account public access block is read through S3 Control in the first approved
region. Bucket settings are read with the expected owner. An unavailable
account setting remains unknown. S3 may apply default encryption even without
an explicit configuration. Public policy or ACL status does not establish
effective object access.

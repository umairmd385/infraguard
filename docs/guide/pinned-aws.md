# Pinned native AWS collection

`audit` reads the selected AWS services through the pinned guard. IAM
collection includes account summary, users, groups, roles, attached and inline
policies, default managed policy versions, trust policies, boundaries, password
policy and per-user login, MFA and access-key metadata. Only counts and key
age are retained for credentials. Policy documents are summarized and discarded.
The collector reports observed statements and sensitive actions. It cannot
prove effective access without session, organization, resource policy and
condition context. Legacy effective-access checks can remain unknown.

Other reads cover security groups, EC2 metadata, CloudTrail and S3 posture.
S3 policy bodies are discarded and object contents are never read. Collection
has bounded request and response budgets. Denied, truncated or unsupported
data leaves coverage incomplete. Tests use synthetic responses only.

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

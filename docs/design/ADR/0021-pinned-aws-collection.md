# ADR-0021: Grant-pinned native AWS collection

Status: Implemented. Locally verified against synthetic responses on Linux
amd64. Never run against AWS. Not independently reviewed.

## Decision

`audit` can collect a first set of AWS services itself, under the same shape as
the Kubernetes connection (ADR-0017, ADR-0019): a binding file whose digest the
grant pins, a fixed set of reads that only `netguard` can send, and a collector
(`internal/awscollect`) that sees response bytes and no credential.

The AWS SDK v2 signing package signs requests with explicit credentials from
the binding. No SDK configuration, credential provider, endpoint resolver,
transport or retry client is used. The guard owns transport and endpoints.
Published IAM and S3 examples, independently generated Python reference
fixtures and wrapper differential fuzzing cover signing. The Python reference
supports the narrowly defined fixture requests. The differential fuzz oracle
shares the production signer.

## What the guard enforces

- Credentials come only from the pinned binding: static or session keys in
  private files beside it. No environment, profile, process or metadata source,
  and no refresh. Session credentials require a declared UTC expiry. The guard
  checks it before resolution and again before signing.
- Reads have fixed actions. A caller supplies an approved region, a
  list's page token (form-encoded) or a trail ARN of the bound account.
- Host names are derived from service and region: `sts`, `ec2`, `cloudtrail` and
  the global `iam`, regional `s3` and account-prefixed `s3-control`,
  commercial partition only. No endpoint override.
- Names are resolved by the run's resolver and every answer must be a permitted
  public address; the connection goes to that address with TLS verified for the
  host name. No proxy and no redirect.
- The caller identity (account and ARN) must equal the binding's before anything
  else is read.
- Responses are limited to 8 MiB, 64 MiB and 1000 requests in all, ten a second.
  Nothing is retried. Intent is recorded before each request and the outcome,
  with the response's SHA-256, before the body is returned.

## Coverage

| Read | Collected | Not collected |
|---|---|---|
| IAM | root MFA and root access keys | users, policies, escalation paths, roles, trust |
| VPC | security groups open to the internet, their interfaces, default VPCs | NACLs, routes |
| EC2 | instance metadata options and public address | the rest |
| CloudTrail | trails, validation, logging status | event selectors |
| S3 | account public block, region-scoped buckets, bucket public block, policy status and presence, encryption, versioning, logging, ownership and ACL posture | objects and effective access |
| KMS, RDS, Lambda, EKS | nothing | everything |

What is not collected, denied, failed or not recognized is named in
`metadata.incomplete`, so the check is UNKNOWN or incomplete and never PASS. A
response must be the one of the operation asked for and contain its list.

## Consequences

Throttling is not retried, so a large account may come back incomplete. Response
parsing runs in the process that holds the keys, as in ADR-0020. The connection
is restricted by application code only.

Bucket reads use expected bucket owner. Policy documents are processed
transiently and only presence is retained. The account read uses the bound
account ID and the first approved region. Reads distinguish specific absent-configuration
responses from denied or unrecognized responses. The bucket policy status
does not establish effective object access. Session expiry is supplied by the
operator and cannot independently establish the issuer expiry.

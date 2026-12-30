# ADR-0021: Grant-pinned native AWS collection

Status: Implemented. Locally verified against synthetic responses on Linux
amd64. Never run against AWS. Not independently reviewed.

## Decision

`audit` can collect a first set of AWS services itself, under the same shape as
the Kubernetes connection (ADR-0017, ADR-0019): a binding file whose digest the
grant pins, a fixed set of reads that only `netguard` can send, and a collector
(`internal/awscollect`) that sees response bytes and no credential.

No AWS SDK is used. An SDK resolves credentials from the environment, profiles,
processes and the instance metadata service, chooses endpoints, retries and
follows its own transport settings; each would be a way around the grant. The
cost is Signature Version 4 written here (`netguard/sigv4.go`, standard-library
HMAC-SHA256, checked against AWS's published example) and the response parsing.

## What the guard enforces

- Credentials come only from the pinned binding: static or session keys in
  private files beside it. No environment, profile, process or metadata source,
  and no refresh. An expired session fails.
- Nine reads, each with a fixed action. A caller supplies an approved region, a
  list's page token (form-encoded) or a trail ARN of the bound account.
- Host names are derived from service and region: `sts`, `ec2`, `cloudtrail` and
  the global `iam`, commercial partition only. No endpoint override.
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
| S3, KMS, RDS, Lambda, EKS | nothing | everything |

What is not collected, denied, failed or not recognized is named in
`metadata.incomplete`, so the check is UNKNOWN or incomplete and never PASS. A
response must be the one of the operation asked for and contain its list.

## Consequences

Throttling is not retried, so a large account may come back incomplete. Response
parsing runs in the process that holds the keys, as in ADR-0020. The connection
is restricted by application code only.

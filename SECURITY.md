# Security policy

## Report a vulnerability

Report it privately: [open a security advisory](https://github.com/umairmd385/infraguard/security/advisories/new). Do not open a public issue or pull request for a suspected vulnerability.

Include the version (`infraguard version`), platform, steps that reproduce it against local test fixtures, and the impact. Do not send live secrets or third-party data.

InfraGuard is maintained by one person. There is no guaranteed response time.

## Supported versions

Pre-v1.0: only the newest release gets fixes. The release workflow requires
publisher signatures against an enrolled key. Verify the specific artifact
using the [release key guide](docs/project/RELEASE-KEY-GUIDE.md). Independent
security acceptance for the current candidate remains pending.

## In scope

Scope or authorization bypass, destination-check bypass, sandbox escape, command injection, secret leakage, report injection, and any result that says secure, complete or unchanged when that was not established.

## Out of scope

Actions by an operator who modifies the tool or declares authorization they do not have.

## Using InfraGuard

Assess only what you are authorized to assess. A completed run is not evidence that a system is secure. See the [known limits](docs/reference/LIMITATIONS.md).

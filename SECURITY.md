# Security policy (draft)

InfraGuard is in development. There is no released or supported software.

**Reporting:** GitHub private vulnerability reporting will be enabled before publication
(decision O-2). No channel exists yet. Do not report vulnerabilities in public issues. Do not include real
third-party data or live secrets.

**To include in a report:** version, platform, steps against local fixtures, impact.

**In scope once released:** scope or authorization bypass, destination-validation bypass,
sandbox escape, command injection, secret leakage, report injection, false "complete" or
"sufficient" results.

**Out of scope:** actions by an operator who deliberately modifies the tool or declares
authorization they do not have.

**Supported versions and response times:** to be set by the owner before first release.

**Use:** assess only what you are authorised to assess. A completed run is not evidence
that a system is secure. Known limits: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

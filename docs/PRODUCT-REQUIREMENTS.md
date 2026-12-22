# Product requirements
Status: Accepted at M0 (2026-12-04). Implementation status is in the table; not qualified (M1-Q) and not externally reviewed.

## Users
DevOps, SRE, cloud and security engineers assessing infrastructure they are authorised
to assess, interactively or in CI.

## Goals
- Useful baseline results from a declared scope: no credentials, no scanners.
- Provider-independent core.
- Findings with evidence, confidence, impact, remediation and verification.
- Honest coverage. Later: correlation and regression tracking.

## Non-goals
Exploitation; destructive or load testing; credential guessing; automatic remediation or
infrastructure change; automatic scope expansion; replacing scanner engines;
authenticated API authorization testing; hosted multi-tenant service; web UI;
certifying compliance or security; protection against a malicious operator; audit on
non-Linux platforms in early releases.

## Anti-goals
Pointing at third parties by accident; a green result that means "did not run"; a report
that leaks what it found; silently running with a weaker control.

## Functional requirements
| ID | Requirement | Milestone | Status |
|---|---|---|---|
| F01 | `validate`, `plan`, `doctor` without target contact | M1-A, M1-B | Implemented |
| F02 | Authorization, guarded network, engine, JSON report, audit | M1 | Implemented |
| F03 | DNS: resolution, CAA, DNSSEC record presence | M2 | Implemented |
| F04 | SPF, DMARC, DKIM for configured selectors | M2 | Implemented |
| F05 | TLS chain, name, expiry, protocol versions | M2 | Implemented |
| F06 | HTTP headers and cookie attributes | M2 | Implemented |
| F07 | Passive discovery into inventory | M3 | Partly: Shodan and Censys; subfinder and amass are not enabled |
| F08 | Sandboxed active adapters; repository scanning | M4 | Partly: code present, no scanner enabled (empty manifest) |
| F09 | Correlation, HTML; PDF only if justified | M5 | Implemented; no PDF |
| F10 | `diff` and regressions | M6 | Implemented |
| F11 | AWS, Kubernetes, Docker/host modules | M7-M9 | Implemented on exported snapshots; no live connector |

A missing header is a WARNING, not a vulnerability. An open port is an observation.

## M0 acceptance criteria
1. The brief's design points, S01-S20, B01-B07, H01-H15 and T21-T35 are each addressed or
   dispositioned.
2. Each is traceable to a control and a test in REQUIREMENTS-TRACEABILITY.
3. Alternatives and trade-offs are recorded; limitations are listed.
4. A second independent review leaves no blocking finding open.
5. The owner records GO. Until then: no code, installs, Git or assessments.

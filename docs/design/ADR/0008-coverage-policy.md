# ADR-0008: Execution, outcome and coverage are separate
Status: Accepted at M0 (2026-12-04). Resolves M0-B07.
Note (2026-12-22): adding mandatory checks is not implemented; a non-empty `additional_mandatory_checks` is refused. The shipped build now runs checks, so the clarification below applies to it.

**Decision.** Reports carry three values.

| Dimension | Values | Rule |
|---|---|---|
| execution | complete, incomplete, aborted | incomplete: any ERROR or SKIPPED. aborted: cancelled, revoked, internal failure |
| outcome | findings, no_findings, undetermined | findings: any finding. no_findings: none **and** coverage sufficient **and** execution complete. Otherwise undetermined |
| coverage | sufficient, insufficient | see below |

Conclusive = PASS, FAIL, WARNING. Applicable = all planned checks except
NOT_APPLICABLE. Coverage is sufficient only if conclusive/applicable is at least
`min_conclusive_ratio` (default 0.8), **and** every mandatory check on every target is
conclusive or NOT_APPLICABLE. No applicable checks means insufficient. NOT_APPLICABLE
needs a reason code from a closed list, and is assigned only by the check's declared
applicability rules over validated asset facts. Errors, timeouts and scanner or provider
output can never assign it.

Default mandatory checks (baseline): resolution, TLS certificate validity, TLS protocol
1.2/1.3 support, HTTP response obtained. Operators may add mandatory checks and may
lower the ratio; the report prints the policy used.

Insufficient coverage gets its own exit code, 7.

**Alternatives.** UNKNOWN means incomplete: makes ordinary limits (SSLv3 not testable)
fail every run. Reuse exit 4: CI cannot tell "broke" from "could not decide".
Maximum unknown count only: not comparable across inventory sizes.

**Residual risk.** A ratio can be met while the important unknown is not mandatory.
Exit 0 means "policy satisfied", never "secure".

## Clarification (M2-0 P9-R1, 2026-12-11; submitted for review)
The execution row "incomplete: any ERROR or SKIPPED" also includes any check whose
approved procedure did not complete (`completeness: partial`, `docs/design/RESULT-CONTRACT.md`),
mandatory or optional. A procedure that completed and could not decide (UNKNOWN,
complete) does not. Coverage is unchanged: the same ratio and mandatory rule, with
conclusive now requiring completeness. Compatibility: a run that previously could end
`complete` with exit 0 beside a partial optional check now ends `incomplete` with exit 4
(5 if findings meet the policy). Reports of schema 1.0 and 1.1 are read as before. No
shipped build is affected: it runs no check, and so was already `incomplete`.

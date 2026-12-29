# Kubernetes workload rules

Run `infraguard rules` to list the versioned workload rules, or
`infraguard rules --format json` for their metadata. The catalogue currently
covers seven existing Kubernetes workload checks. Other check families retain
their existing evaluation logic.

The [catalogue](../../internal/infra/workload_rules.go) defines the stable
finding key prefix, version, severity, evidence field, applicability,
remediation, references and limitations. Evaluation is offline. An absent
boolean is unknown. An uncollected rule is skipped. An inapplicable rule is
not applicable. Unknown rule IDs return an error. Collection completeness is
still tracked separately by the check.

[Fixture tests](../../internal/infra/workload_rules_test.go) exercise safe,
unsafe, missing and uncollected evidence and check that emitted findings agree
with catalogue severity and state. Compliance mappings remain empty until
reviewed against specific control evidence. Conflict resolution and other
provider catalogues remain open work.

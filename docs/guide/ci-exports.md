# CI and integration contracts

These are local export patterns. InfraGuard does not upload reports, send
webhooks or create tickets. Configure destination authorization, retention,
redaction review and credentials in the receiving system before enabling any
external delivery.

```sh
set +e
infraguard assess --manifest ./assessment.json --format json > assessment.json.out
status=$?
set -e
case "$status" in
  0) echo "Assessment passed" ;;
  4) echo "Assessment incomplete" >&2; exit 4 ;;
  5) echo "Policy or finding threshold exceeded" >&2; exit 5 ;;
  *) echo "Assessment failed" >&2; exit "$status" ;;
esac
```

## GitHub code scanning

Generate a SARIF file with `--format sarif` in an authorized CI job. Preserve
the scanner exit status and upload only after explicit repository approval.
GitHub code scanning requires repository file locations for actionable alerts.
Cloud-only findings lack these locations and may be rejected. Use the JSON
artifact for those findings. The repository's existing SARIF qualification
workflow remains mandatory.

## GitLab CI, Jenkins and Azure DevOps

Use the shell exit contract above for a job or pipeline step. Generate
`--format junit` for test-report publishers and `--format json` for a
restricted artifact. JUnit marks all unaccepted findings as failures, which
can be stricter than the policy severity threshold. Configure artifact access
and retention in the CI platform.

## SIEM and ticketing

`--format jsonl` produces one versioned finding event per line followed by a
versioned assessment_summary event. Consumers must require the final summary
and inspect assessment_status. Finding IDs are stable within the same source,
resource, rule and key. Deduplicate tickets on that ID and preserve acceptance
and evidence references. An absent event is not a resolved finding. Use
`--baseline` and its comparison states for review. Delivery, authentication,
retries and ticket creation belong to the approved consumer.

All examples are unverified pending Phase 18. No integration is enabled by
these instructions.

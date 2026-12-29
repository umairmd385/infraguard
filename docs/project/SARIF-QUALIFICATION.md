# SARIF qualification

The renderer is tested with empty, incomplete, accepted, hostile-text and
2,000-result synthetic reports. Validation uses the vendored
[OASIS SARIF 2.1.0 schema](https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json).
Its exact SHA-256 is checked by the validator. The schema identifies its
[OASIS errata edition](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).
All schema references must be local. The validation step makes no network requests.

Install the test dependencies in a disposable virtual environment, then run
the offline check from the repository root.

```bash
python3 -m venv /tmp/infraguard-sarif-venv
/tmp/infraguard-sarif-venv/bin/python -m pip install --only-binary=:all: -r scripts/qualification/requirements-sarif.txt
INFRAGUARD_SCHEMA_PYTHON=/tmp/infraguard-sarif-venv/bin/python bash scripts/qualification/sarif.sh
```

GitHub ingestion remains unverified. The [manual integration workflow](../../.github/workflows/sarif-integration-test.yml)
is intended only for a disposable repository with code scanning enabled.
Configure its repository variable `INFRAGUARD_SARIF_TEST_REPOSITORY` to the
exact repository name, create the `sarif-integration-test` branch and a
protected environment of the same name, and obtain approval before dispatch.
It uploads synthetic findings that may create alerts. Inspect processing
results and remove the test repository or alerts under the owner's policy.
Synthetic artifact paths may not map to repository files, so alert placement
requires separate evaluation. See [GitHub's upload guidance](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).

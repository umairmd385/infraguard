# Product operations and migration

Use the [unified assessment guide](unified-assessment.md) for local manifest
configuration and [CI exports](ci-exports.md) for integration contracts.
The existing `assess --path`, `scan` and `audit` commands remain available.
Their authorization and output contracts continue to apply.

## Installation and deployment

Use only an independently verified artifact after the mandatory qualification
and acceptance gates. The current development tree has no new qualified
release. Follow the [release preparation checklist](../project/PHASE-17-RELEASE-PREPARATION.md)
and the [administrator confinement guide](../../deploy/confinement/README.md).
See the [deployment and rollback guide](release-deployment.md) for site profiles.
Select a private report directory and approved key storage before operating
on sensitive data. Never use production credentials in demonstration files.

## Troubleshooting

- Exit 4 indicates incomplete coverage. Inspect source status, unknown checks,
  missing advisories, stale timestamps, unsupported types and omitted counts.
- Exit 5 indicates findings or a policy violation. Review accepted exceptions,
  severity thresholds and the original evidence before changing policy.
- An invalid manifest may indicate unsafe directory permissions, symlinks,
  duplicate keys, traversal or a target mismatch. Correct the input and retain
  safe permissions.
- An unsigned baseline is unverified. Compare only against an independently
  retained copy and check its scope.

## Upgrade and rollback

Keep previous binaries, configuration, policy and evidence under approved
retention. Migrate by creating a version 1 manifest that refers to copies of
the existing inputs. The original commands and reports remain unchanged.
Run the consolidated acceptance process before switching production use.
For rollback, restore the previous verified binary and compatible
configuration. Preserve historical keys and evidence. See the release
preparation guide for boundaries.

## Contribution

Add bounded parsers, stable rule IDs, negative cases and explicit incomplete
states for new checks. Update the source catalogue and task inventory.
Never execute source templates or contact infrastructure from offline
assessment. Review authorization and data handling changes with maintainers.

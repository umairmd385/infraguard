# ADR-0016: Explicit targets for live quick scans

Status: Implemented, pending Linux qualification.

Live `scan` requires `--allow-live-collection` and an explicit target for
each selected kind. Kubernetes requires `--context`, AWS requires `--account`,
and the host collector requires `--host` matching the local hostname. All
targets are checked before any collector starts. The AWS collector checks the
STS account before reading posture. Snapshot identities are checked again before
results are returned. Offline `--snapshot` remains available without acknowledgement.

This deliberately changes the previous implicit-current-context behavior. Update
automation to name its targets and acknowledge authorization, or use saved
snapshots. `audit` remains the workflow for recorded grants and tamper-evident
reports.

## Boundaries

The acknowledgement does not verify a human approval. The live collectors run
trusted local tools with the operator's credentials outside `netguard`.
Kubernetes context names identify entries in the operator's kubeconfig, not
independently verified cluster identities. Credential refresh, kubeconfig exec
plugins, custom endpoints and tool configuration remain trusted. AWS identity is
checked before collection, but separate AWS CLI invocations may obtain refreshed
credentials. Use narrowly scoped read-only credentials and protect configuration
files. No network isolation or destination pinning is promised for these tools.

Embedded Python collectors use isolated mode. The collection environment drops
dynamic loader overrides and shell/Python startup overrides. This does not make
arbitrary executables on `PATH` trustworthy.

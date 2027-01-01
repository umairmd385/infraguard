# Unified local assessment

Status is IMPLEMENTED_UNVERIFIED. Phase 18 verification has not run.
The manifest path reads explicitly selected local inputs. Use `--workers N`
to set one to four source workers. Interrupting stops traversal at a bounded
processing boundary. It makes no network
requests and never executes infrastructure definitions. Existing authorized
scan and audit commands retain their separate authorization boundaries.
For the explicitly authorized live adapter and encrypted exports, see
[authorized assessment and confidential storage](unified-live-and-vault.md).

## Quick start

See the [synthetic demonstration](../../examples/product-offline/README.md).
Run from a trusted Linux directory. Manifest and snapshot files must be owned
by the user or root, singly linked and not group/world writable. The Linux
safe-file implementation also checks directory ownership and permissions.

```sh
infraguard assess --manifest ./assessment.json
infraguard assess --manifest ./assessment.json --format html
infraguard assess --manifest ./assessment.json --baseline ./previous.json --format json
infraguard rules --provider azure --format json
```

Example manifest

```json
{
  "version": 1,
  "profile": "offline",
  "sources": [
    {"id": "repository", "kind": "files", "path": "repository"},
    {"id": "azure", "kind": "azure", "path": "azure.json", "target": "subscription-1"}
  ],
  "policy": "policy.json"
}
```

Paths are relative to the manifest directory. Absolute paths, traversal,
duplicate IDs, unknown fields and duplicate JSON keys are refused. Snapshot
targets must match exactly. At most eight sources are accepted. A snapshot
must be at most 24 hours old and no more than five minutes in the future.
The manifest is an operator selection of local evidence, not an authorization
grant or proof that a collector actually read the entire target.

Profiles are `infrastructure`, `cloud`, `kubernetes`, `application`, `iac`,
`supply-chain` and `offline`. File profiles filter findings from the shared
offline evaluator. Coverage is conservative across the selected tree.
Kinds are `files`, `aws`, `aws-posture`, `azure`, `gcp`, `kubernetes`,
`host` and `infrastructure-report` as permitted by the profile.
The last kind imports a single-target passive or baseline report. It does not
verify the original report's signature or grant. Use the existing anchor
verification workflow for independently authenticated historical evidence.

## Normalized cloud snapshots

```json
{
  "version": 1,
  "provider": "azure",
  "target": "subscription-1",
  "exported_at": "2026-01-02T12:00:00Z",
  "resources": [{
    "id": "storage-1",
    "type": "storage-account",
    "facts": {
      "public_blob_access": false,
      "secure_transport": true,
      "encryption_enabled": true
    }
  }]
}
```

Replace the example timestamp with the actual export time. Facts are booleans.
Omit a fact or use null when the collector could not establish it. Unknown
resource types and missing facts make coverage incomplete. Use
`rules --provider azure`, `aws` or `gcp` to inspect supported resource types
and required fact names. `aws-posture` uses this normalized format. `aws` uses
the existing AWS snapshot schema. The same distinction applies to the existing
Kubernetes and host snapshot evaluators. Normalized cloud facts are declared
configuration only and have no independent runtime verification. Empty
inventories are incomplete. No secret payloads are required.

The local file evaluator recognizes Dockerfiles, Kubernetes workload YAML,
Terraform HCL and JSON, `compose.yaml` / `docker-compose.yaml`, named
`*.cfn.*` and `*.cloudformation.*` documents, `*.arm.json`,
`kustomization.yaml`, `*.oci-config.json`, `*.oci-manifest.json`, and
CycloneDX 1.5 / SPDX 2.3 JSON. These are selected checks. It never renders
charts, follows remote modules, executes templates or inspects image layers.
Same-file HCL locals, literal defaults, collections and simple conditionals
are resolved within bounds. Overridable defaults make coverage incomplete.
JSON Terraform expressions and cross-file references remain unknown.
OCI manifest descriptors alone do not establish layer integrity. Unknown
expressions, unsupported sources and missing advisory data can make results
incomplete. Generic text is scanned for selected secret shapes without
validating or emitting the matched value.

## Advisory data

Set `advisories` and `advisories_sha256` in the manifest to an independently
reviewed local database and its trusted SHA-256. An optional
`advisories_not_before` timestamp rejects older datasets. Maintain this
watermark in a trusted configuration store to prevent rollback. Version 1
databases cover Go. Version 2 additionally requires an `ecosystem` on each
advisory, supporting `golang`, `npm`, `cargo`, `pypi` and `nuget`. Supported
canonical versions include selected prereleases, with inclusive `introduced`
and exclusive `fixed` bounds. Unsupported spellings and other ecosystems
remain partial. The watermark is operator maintained and is not persisted
by InfraGuard. Data older than
90 days makes coverage incomplete. A match does not establish exploitability.

## Policy

```json
{
  "version": 1,
  "extends": "base-policy.json",
  "threshold": "high",
  "require_complete": true,
  "min_complete_sources_percent": 100,
  "organization": "example",
  "project": "payments",
  "criticality": {"azure": "high"},
  "exceptions": [{
    "finding_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "approval": "CHANGE-123",
    "approved_at": "2026-01-02T12:00:00Z",
    "expires_at": "2026-01-03T12:00:00Z"
  }]
}
```

All policy paths, including `extends`, are relative to the manifest directory.
Use `infraguard policy validate --file ./policy.json` for local validation.
Use `infraguard compliance --format json` to list the current mappings.
Parents are applied first. Child scalar values, source criticality and
exceptions with the same finding ID override the parent. Inheritance is
bounded and cycles are refused. An exception requires an approval reference
and expires within 90 days of approval. Set `revoked` to true to disable it.
Approval metadata is supplied by the operator and is not a cryptographic
approval. Findings remain visible after acceptance. Criticality applies to
the named source. Coverage percentage is the fraction of complete sources,
rounded down. Incomplete assessment still exits 4 even if policy permits it.

Exit 0 means no blocking finding under the selected policy, or no findings
without a policy. Exit 5 means findings met the threshold or findings exist
without a policy. Exit 4 means coverage is incomplete or its threshold is
unmet. A policy violation takes precedence over incomplete coverage. Exit 2
indicates invalid input and exit 1 indicates an output error.

## Evidence and comparison

JSON is the authoritative local result format. Source digests bind exact
snapshot bytes. For files, the source digest covers the JSON-encoded ordered
file evidence inventory, each entry containing a path, byte count and SHA-256.
Hashes alone do not authenticate a collector or protect against replacement of
both data and digest. Store authoritative results in approved confidential
storage and use independently pinned signatures or anchors where applicable.

The graph records declared source, asset, finding and SBOM dependency relationships with
evidence references. Observed means present in the supplied evidence.
It does not establish deployed reachability or exploitation. Risk scores
show their contributions. The version 1 scale uses severity 5/20/40/60/80,
confidence 0/5/10, declared criticality 0/5/10, a maximum five-point
co-occurrence bonus and an accepted-risk reduction of up to 20 points. Scores are bounded
to 0–100. Control mappings cover a small technical subset of NIST SP 800-53
Rev. 5. They do not establish certification or organizational compliance.

`--baseline` accepts an unsigned prior unified JSON result. It marks findings
new, persistent, resolved or not_observed. Resolution requires complete
assessments with matching source kind, target and path identity. Baselines
remain unverified and cannot change policy decisions. A resolved finding
means the check was absent in the comparable assessment, not independent proof
of remediation.

## Outputs

HTML, Markdown, CSV, SARIF, JUnit and JSONL are derived presentations.
HTML is self-contained. CSV cells are neutralized for spreadsheet formula
prefixes. JUnit marks every unaccepted finding and incomplete coverage as a
failure. SARIF includes file locations only when a real relative file path is
available. Cloud findings have no fabricated repository location. JSONL
contains finding events followed by an assessment summary. Export size is
limited to 32 MiB. Treat every format as potentially sensitive.

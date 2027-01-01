# Offline assessment

Use `infraguard assess --path FILE_OR_DIR` to inspect explicitly selected local
files. Add `--format sarif` for SARIF 2.1.0. JSON is the default. The command
never executes source files, Docker instructions, Terraform providers or
external scanners, and makes no network requests.

```sh
infraguard assess --path ./manifests --format sarif
```

Exit 0 means the supported checks completed without findings, 5 means findings
were detected, and 4 means coverage was incomplete. Exit 2 indicates invalid
arguments or an unreadable input. Review the JSON `incomplete` and
`files_skipped` fields even when findings are present. Redirect output only
to a location approved for sensitive security information.

## Coverage

- Kubernetes YAML workloads include Pod, Deployment, StatefulSet, DaemonSet,
  ReplicaSet, Job and CronJob templates, including resource Lists. Checks cover explicit privileged or
  root settings, host namespaces and paths, selected added capabilities and
  missing CPU or memory limits. Admission defaults and image users are unknown.
- Dockerfiles are checked for explicit root selection and base images without
  digest pins. A bounded subset of stage inheritance, ARG, ENV, continuations
  and heredocs is supported. External image configuration remains unknown.
- Text files are checked for private-key markers, GitHub token shapes, AWS key
  identifiers and possible credential assignments. Values are never included in
  findings. Matches can be false positives and are never validated online.
- CycloneDX 1.5 and SPDX 2.3 JSON inventories are supported. Advisory matching
  covers canonical subsets of Go, npm, Cargo, Python and NuGet package URLs
  in version 2 databases, including supported prereleases. Other ecosystems,
  unsupported version spellings and missing versions remain incomplete. No
  reachability or exploitability is inferred.
- Terraform HCL and JSON support checks for explicit S3 public access settings,
  public ACLs, database exposure and encryption, internet-wide security group
  ingress and optional EC2 metadata tokens. Only statically known values are
  evaluated. Same-file HCL locals, defaults and simple conditionals are
  supported within bounds. Overridable defaults, dynamic blocks, instance
  multiplicity and modules make coverage incomplete. Modules are never downloaded or resolved.
  Select a directory to include local files within that root. Provider defaults,
  missing resources and deployed state are outside the assessment.

Traversal is bounded to 4,096 entries, 12 directory levels, 1 MiB per file and
32 MiB of input. Symlinks and oversized files make coverage incomplete.
`.git`, `node_modules` and `vendor` directories are intentionally excluded.
Binary files are skipped. YAML aliases, duplicate keys and excessive nesting
are refused. The report limits findings to 10,000 and inventories to 20,000
components across at most 128 documents.

## Offline advisories

Supply a reviewed database and its SHA-256 from an independent trusted channel.

```sh
infraguard assess --path ./bom.json --advisories ./advisories.json \
  --advisories-sha256 "$TRUSTED_SHA256"
```

The database format uses `version` set to `1` for Go or `2` for Go, npm and
Cargo with an additional `ecosystem` field per advisory. It has a UTC `generated_at`, a
`source` identifier and an `advisories` array. Each entry has an `id`,
`package`, `severity`, an optional inclusive `introduced` version and an
exclusive `fixed` version. See the [synthetic example](../../examples/phase6/advisories.json).
The digest authenticates bytes only to the extent that the expected digest is
trusted. InfraGuard does not download, authenticate or maintain feeds. Data
older than 90 days is marked stale and coverage incomplete. An empty match
cannot establish that a package is free of vulnerabilities.

Run the [offline demonstration](../../examples/phase6/README.md) for before and
after results and a separate AWS snapshot assessment.

## Terraform parser dependency

The pinned HashiCorp HCL v2.26.0 parser is distributed under MPL-2.0.
Its source is available from the Go module proxy or
[HashiCorp HCL](https://github.com/hashicorp/hcl/tree/v2.26.0).
InfraGuard uses the unmodified parser and does not load providers. Review
MPL obligations when distributing binaries, including access to covered source.
The parser accepts at most 256 KiB, 16,000 lines, 48 delimiter levels and
4,096 opening delimiters per file. These conservative limits also count
delimiters in strings. The license policy records the reviewed modules.

For combined local sources, policy and additional reports, see the [unified assessment guide](unified-assessment.md).

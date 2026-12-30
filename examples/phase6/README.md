# Offline demonstration

All files are synthetic. No credentials, image pulls or network access are needed.

```sh
infraguard assess --path examples/phase6/before --advisories examples/phase6/advisories.json --advisories-sha256 "$(cat examples/phase6/advisories.sha256)"
infraguard assess --path examples/phase6/after --advisories examples/phase6/advisories.json --advisories-sha256 "$(cat examples/phase6/advisories.sha256)"
infraguard assess --path examples/phase6/before --format sarif
infraguard scan aws --snapshot examples/phase6/aws.json --format json
```

The first assessment reports privileged and host-network workloads, a mutable
base image, root selection, synthetic token indicators and a synthetic advisory.
The second uses non-root settings, resource limits, a pinned base image and a
fixed package version. It should have no findings while the example advisory
data is current. The AWS snapshot demonstrates root and bucket findings.

The advisory is fictional and the sample database becomes stale 90 days after
its generation date. A stale database or missing database makes assessment
incomplete. The SARIF command omits the database intentionally and therefore
reports incomplete SBOM coverage. Exit 5 indicates findings, exit 4 incomplete
coverage and exit 0 a completed assessment with no findings.

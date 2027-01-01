# Proposed release package inventory

No artifacts have been built or published for this candidate. Existing
[scripts](../../scripts/release/package-release.sh) and the
[release workflow](../../.github/workflows/release.yml) define the packaging
and signature gates. Preserve those gates.

| Planned item | Source and acceptance |
|---|---|
| infraguard-linux-amd64 | Static Linux amd64 binary, exact qualified commit and native acceptance |
| infraguard-linux-arm64 | Static Linux arm64 binary, exact qualified commit and native acceptance |
| SHA256SUMS | Manifest of binary and SBOM digests, independently checked |
| Artifact signatures | Detached publisher signatures for both binaries, SBOM, checksum manifest and provenance, verified against an independently enrolled key |
| infraguard.cdx.json | CycloneDX SBOM, reviewed against binary dependencies and licenses |
| build-provenance.json | Runner-generated build metadata bound to candidate and checksums, with independent trust review |
| Qualification evidence references | Exact commit, architecture, workflow run and attempt, evidence hashes and reviewed gate decisions |
| License and third-party notices | Repository license and reviewed dependency notices, with distribution obligations checked before publication |
| Release documentation | Proposed release notes, installation, upgrade, rollback and known limitations |

The existing packaging helper produces binaries, the SBOM and checksums.
The workflow adds provenance and signatures. Evidence references, license
review and release documentation require owner review and inclusion in the
approved distribution process. Runner-generated provenance has no independent
attestation guarantee. No signing keys are generated or enrolled here.

Use the [deployment guide](../guide/release-deployment.md) and
[release key guide](RELEASE-KEY-GUIDE.md) for verification and installation.

# Installation and deployment

This is proposed operating guidance for the unverified candidate. The current
working tree has no newly qualified distribution. Apply it only after the
[acceptance gates](../project/PHASE-18A-ACCEPTANCE.md) and site approval.

## Verify and install

Obtain the architecture-specific Linux binary, SHA256SUMS, signatures,
CycloneDX SBOM and build provenance from an approved release channel. Obtain
the publisher public key and expected identity independently. Follow the
[signing guide](../project/RELEASE-KEY-GUIDE.md) using a trusted verifier. Verify
the signatures on the binary, checksum manifest, SBOM and provenance. Check the
binary against the signed checksum manifest and the provenance against the
qualified commit. Review dependency licenses and retain the verification
record. A key bundled with the download cannot establish publisher identity.

For example, after separately verifying the key and using a trusted checkout
of the verifier, the following illustrates verification. Substitute the
actual artifact names and use a private working directory.

```sh
INFRAGUARD_RELEASE_PUBLIC_KEY="$(cat /trusted/publisher-public.hex)" \
  go run ./tools/release-sign verify infraguard-linux-amd64 infraguard-linux-amd64.sig.json
sha256sum -c --ignore-missing SHA256SUMS
```

Verify every required signature and ensure the intended binary appears in the
checksum results. Install the verified binary into an administrator-controlled
location using the site package process. Do not run an unreviewed installer.
Record the installed digest and version. Use Linux amd64 or arm64 on a
qualified host with the required kernel and filesystem controls.

## Deployment profiles

- Individual engineer. Use a dedicated unprivileged account and synthetic local
  inputs first. Keep reports in an owner-only directory. Require written,
  current authorization before any live assessment.
- DevSecOps team. Use a dedicated service identity, reviewed versioned policies
  and time-limited read-only credentials restricted to the approved targets.
  Restrict configuration and evidence writes to authorized operators.
- CI/CD. Pin the binary digest and publisher key independently. Separate
  untrusted pull-request jobs from credentialed jobs. Limit job permissions,
  isolate execution, set retention and protect SARIF as potentially sensitive.
  Treat exit 4 as incomplete and exit 5 as a policy or finding failure.
  See [CI exports](ci-exports.md) for the consumer contracts.
- Internal infrastructure. Bind each target to its own approved grant and
  connection. Expire and revoke credentials promptly. Restrict cloud roles
  to documented read-only operations. Deploy administrator-owned network
  controls using the [confinement guide](../../deploy/confinement/README.md).
  Independently verify traffic and denied paths before relying on confinement.
- Confidential environments. Keep the persistent vault outside report
  directories with owner-only permissions. Separate vault access from
  evidence access where possible. Protect historical keys and independently
  retained anchors. See [vault operations](unified-live-and-vault.md) and
  [confidential reporting](confidential-reporting.md).

Application-only network guards do not establish administrator-enforced
confinement. Site deployment and independent verification are required.
Monitor denied requests, cancellation, incomplete coverage, publication
failures, storage capacity and key lifecycle events. Alert the owner and stop
on unexplained successful results or evidence failures.

## Upgrade and rollback

Stage the verified new binary and configuration in an isolated environment.
Review [configuration](../reference/CONFIG-SPECIFICATION.md), the
[CLI reference](../reference/CLI-REFERENCE.md) and [limitations](../reference/LIMITATIONS.md).
Check format compatibility and the authorized acceptance evidence before
switching a deployment. Retain the previous verified binary, configuration,
policy, publisher key identity and protected evidence.

To roll back, stop new jobs using the site procedure. Preserve reports, ledgers,
anchors and all historical vault keys. Restore the previously verified binary
and compatible configuration. Do not force an older binary to read a newer
format. Restore from a separately protected backup only after validating it in
an isolated environment. Review pending and orphan vault files using the
documented recovery procedure. Resume only after the site owner approves the
rollback and confinement remains in place.

## Backup and retention

Back up the vault and evidence separately with approved encryption and access
controls. Retain independently signed anchors and historical public verification
keys. Test restoration on isolated storage before retiring keys. Vault
retirement does not delete key files. Whole-vault rollback and host compromise
remain possible. There is no automatic escrow or historical re-encryption.

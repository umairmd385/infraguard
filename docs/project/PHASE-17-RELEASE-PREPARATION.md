# Release preparation

Status IMPLEMENTED_UNVERIFIED for new local changes. No release is approved.

## Distribution boundaries

Existing release packaging targets Linux amd64 and arm64. Linux runtime
qualification remains pending for the new candidate. macOS and Windows
compilation or portability must be evaluated independently. Manifest
assessment requires the Linux safe-file implementation. Existing platform
refusals and confinement requirements remain in force. No additional platform
is production supported by this work.

## Administrator installation

Use the existing [confinement deployment package](../../deploy/confinement/README.md)
and review its site-specific namespace, routing, identity and firewall settings.
It requires independent host-side packet verification. Installation alone
does not establish enforced confinement. Retain the mandatory application
network guard and all existing qualification gates.

Follow the repository's [release key guide](RELEASE-KEY-GUIDE.md) and
[protected export guide](../guide/protected-exports.md). Pin publisher keys
through an independent trusted channel. Verify checksums, signature,
provenance and SBOM before installation. A bundled public key is not a trust
anchor. Release signing and credential provisioning require separate approval.

## Key lifecycle

The new Linux vault persists versioned keys and atomically publishes metadata.
Rotation affects future writes; historical keys remain available until
explicit retirement. Retirement never deletes key material. The CLI supports
status, recovery and private encrypted exports. Legacy explicit key files
remain supported. See the [vault guide](../guide/unified-live-and-vault.md).

Keep the vault outside report directories. Maintain independently protected
backups and verify recovery before retirement. Local vault state does not
protect against whole-directory rollback by a compromised account. No
automatic re-encryption or escrow is provided. All new behavior is unverified.

## Rollback

Stop the service using the site-approved procedure. Preserve report directories,
audit ledgers, signed anchors and all historical keys. Verify the previous
binary against its independently trusted signature and restore the matching
configuration. Review storage format compatibility before starting it.
Do not delete evidence or downgrade mandatory network controls.

## Release acceptance checklist

- [ ] Freeze the candidate and record exact source identity.
- [ ] Complete all Phase 18 mandatory checks on that identity.
- [ ] Resolve failed checks and retain historical evidence.
- [ ] Complete independent confinement and packet review.
- [ ] Demonstrate encrypted recovery and bounded filesystem exhaustion.
- [ ] Review dependency licenses, vulnerability results and SBOM.
- [ ] Verify publisher signatures, installer and provenance independently.
- [ ] Complete native platform and hardware acceptance.
- [ ] Obtain independent security review and controlled pilot acceptance.
- [ ] Obtain separate authorization for tagging and publication.

Every unchecked item remains NOT_RUN or BLOCKED for this candidate.
Existing release workflow gates must remain unchanged.

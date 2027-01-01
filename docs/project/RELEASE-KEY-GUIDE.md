# Release signing key guide (owner)

Do these steps yourself on a trusted machine. Never paste the private key into a chat, an
issue or a file in the repository.

## Create

    umask 077
    openssl genpkey -algorithm ed25519 -out release.pem
    openssl pkey -in release.pem -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n' > release-private.hex
    openssl pkey -in release.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n' > release-public.hex

Keep `release.pem` and `release-private.hex` in your key manager or offline storage.

## Configure

    gh secret set INFRAGUARD_RELEASE_SIGNING_KEY < release-private.hex
    gh variable set INFRAGUARD_RELEASE_PUBLIC_KEY < release-public.hex

Restrict who can change repository secrets, variables, workflows and tags. Publish
`release-public.hex` through a channel independent of the repository.

## Verify an artifact

Use a trusted source checkout and the independently obtained public key, for each binary,
`infraguard.cdx.json`, `SHA256SUMS` and `build-provenance.json`:

    INFRAGUARD_RELEASE_PUBLIC_KEY="$(cat release-public.hex)" \
      go run ./tools/release-sign verify FILE FILE.sig.json
    sha256sum -c --ignore-missing SHA256SUMS

Check that `build-provenance.json` names the qualified commit. It is written by the runner;
it is not an independent build attestation.

## Rotate and revoke

Rotate by setting the new secret and variable together, and keep every old public key with
the versions it signed, so old releases stay verifiable.

InfraGuard has no revocation mechanism. If a key is exposed: remove the secret, publish the
revocation through the independent channel, name the affected versions, and release again
under a new key. Anyone who only holds the old public key will still accept old signatures.

## What the release workflow refuses

The workflow refuses a tag without successful manual qualification of that exact commit
on both architectures. It checks mandatory step outcomes and downloads the evidence
for the selected run attempt. The manifest must match the commit, architecture, run ID,
attempt, file hashes, mandatory results, mutation campaign and fuzz schedule. Missing
or altered evidence fails the gate. The workflow also verifies each artifact signature
against the enrolled publisher key.

The manifest detects corruption and mix-ups. Its authenticity depends on trusted
workflow code, runner execution, repository permissions and GitHub artifact delivery.
Use an independently retained attestation when independent build provenance is required.

# Authorized assessment and confidential storage

All functionality described here is implemented and unverified for the current
working tree. Use synthetic inputs until Phase 18 and independent acceptance
are complete.

## Unified plans

The Linux-only live-plan adapter reuses the existing audit authorization,
network guard, collectors and publication store. Each configuration selects
one target and must pass its own authorization and protection checks before
collection starts. The plan itself grants no access.

```json
{
  "version": 1,
  "sources": [
    {"id": "private-domain", "config": "domain.yaml"},
    {"id": "cluster", "config": "cluster.yaml", "previous_runs": []}
  ],
  "local_manifest": "assessment.json",
  "policy": "policy.json"
}
```

Paths are relative to the plan directory and cannot traverse outside it.
The optional local manifest must not contain a separate policy or comparison.
The optional unified policy is loaded before collection. Each source config
must enable confidential reporting. Private domain baseline, bound AWS and
bound Kubernetes collection require a valid grant with expiry. Host sources
consume an explicitly selected local snapshot. Public baseline, active,
passive and legacy collection are excluded from unified live plans. Each
configuration retains its own operation limits and timeout. Sources execute
sequentially. Plan changes, authorization revocation and cancellation prevent
further collection. Incomplete publications remain incomplete.

```sh
infraguard assess --live-plan ./plan.json --allow-live --seal-vault ./keys/vault --out ./exports/assessment.enc
infraguard vault open-export --dir ./keys/vault --in ./exports/assessment.enc --out ./private/assessment.json
```

The first command initiates authorized collection. The second creates a
plaintext presentation copy. Both destinations must be new private files
outside the vault. Protect the plaintext copy as sensitive data. The output
vault may be shared with an audit if the site's key policy permits it.

Up to four prior run IDs can be selected across the plan. They must be present
in the corresponding configured audit stores and pass local publication
integrity and scope checks. The lifecycle records derive first and last seen
from those retained publications. A missing finding resolves only when its
check was conclusively reassessed in the same scope. A local ledger is not
independent proof of publisher identity. Retain independently verified anchors
and use the existing anchor verification workflow where authenticity matters.

## Vault operation

Use an existing, owner-only Linux directory with mode 0700 on a filesystem
that supports the required locking, atomic rename and sync operations. Keep
it outside report directories. Paths in configuration are relative to the
configuration file. Do not place keys in source control.

```sh
infraguard vault init --dir ./keys/vault
infraguard vault status --dir ./keys/vault
infraguard vault rotate --dir ./keys/vault
```

For confidential audit storage, select one key source:

```yaml
reporting:
  confidential: true
  output_directory: reports
  key_vault: keys/vault
  formats: [json]
```

The existing `encryption_key_file` option remains available and is mutually
exclusive with `key_vault`. Report, history, diff, correlate and anchor accept
`--decrypt-vault DIR` or the legacy `--decrypt-key FILE`. The `protect open` command also accepts `--vault DIR` for stored files and
confidential ledgers. Existing evidence is never rewritten by rotation. The active key encrypts future writes and
retained keys decrypt historical artifacts. An active run watching changed
vault metadata is cancelled. Encrypted assessment export uses a separately
selected active key. Local manifest assessment defaults to its existing
plaintext output unless `--seal-vault` and `--out` are explicitly supplied.

## Recovery and limits

Back up the vault and audit evidence separately under approved access
controls. Preserve signed anchors, original artifacts and all historical keys.
Verify restoration in an isolated environment before retiring any key.

`vault status` lists identifiers, orphan keys and pending-file counts. After
an interrupted rotation, inspect the directory and backup state. A fully
written orphan key can be made available for historical reads with
`vault recover --dir DIR --id ID`. Recovery does not activate it. Pending
files are never automatically removed. An interrupted initial creation with
no state file requires manual investigation and restoration of a known-good
backup. Avoid editing metadata by hand.

`vault retire --dir DIR --id ID` removes a historical key from normal
selection without deleting its file. The active key cannot be retired.
Recovery can re-enable a retired key. The vault supports at most 32 retained
identifiers, including the active key. Concurrent operations fail closed if
the lock is busy. No automatic deletion, escrow, hardware-backed key storage
or re-encryption migration is provided.

Authenticated encryption binds stored artifacts to their run and filename.
Wrong keys, modified ciphertext and cross-binding substitutions fail
authentication. Local file permissions and atomic publication do not prevent
an administrator or compromised account from rolling back the whole vault.
Use independent backups and externally retained anchors. Filesystem crash
durability, exhaustion behavior and recovery still require qualification.

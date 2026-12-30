# Protected exports

`protect` creates an authenticated AES-256-GCM envelope for a snapshot or
evidence export up to 64 MiB. It preserves the original bytes. It does not
redact, validate or change a finding. The original audit run remains unchanged
and may still contain plaintext. A decrypted export is plaintext too.

## Encrypted run files

Set `reporting.encryption_key_file` to make `audit` encrypt the input snapshot
and evidence files of each run. By default `report.json` and the ledger stay plaintext;
[ADR-0022](../design/ADR/0022-encrypted-run-files.md) lists what is not covered.
Keep the key file private and outside the report directory, and back it up: a
lost key loses those files.

```bash
infraguard protect open --kind stored --in reports/<run>/input-snapshot.json.enc --out recovered/input.json --key keys/reports.hex
```

The run ID and file name are taken from the path, so decrypt the file where the
run left it, or in a copy with the same run-folder and file names.

Provision a random 32-byte key through your key management system. Put its
64 hex characters in a mode-0600 file in a separate trusted directory. Keep
keys out of reports, source control and command arguments. Back up keys in
an independent approved key store. There is no built-in key escrow or recovery.

```bash
infraguard protect seal --kind snapshot --in snapshot.json --out exports/snapshot.igp --key keys/export.hex
infraguard protect open --kind snapshot --in exports/snapshot.igp --out recovered/snapshot.json --key keys/export.hex
```

Outputs are private files created without overwriting. The key directory must
differ from the output directory. A wrong key, modified envelope or wrong kind
fails authentication without writing output. Verify the recovered original
against its recorded digest or signed anchor. Rotate keys by sealing recovered
bytes with a new key and verifying the new export before retiring the old key.
Retain old keys while their exports must remain recoverable.

Set retention and access policy in your storage system. This command does not
delete originals, enforce retention or promise secure deletion.

## Redacted copies

`protect redact` produces a separate JSON wrapper for a snapshot or evidence
document. It masks values under recognized sensitive field names and under
each explicitly selected JSON pointer. Repeat `--field` to select more paths.

```bash
infraguard protect redact --kind snapshot --in snapshot.json \
  --out exports/redacted.json --field /metadata/target
```

The wrapper records the SHA-256 of the exact source bytes and lists masked
source pointers. A source pointer such as `/metadata/target` corresponds to
`/document/metadata/target` in the wrapper. Original data and existing evidence
are unchanged. The wrapper is a transformed, non-authoritative copy and is not
an input for infrastructure evaluation. The digest alone does not authenticate
the source. Verify the original against its signed anchor where applicable.

Field classification is limited to known names. Secrets in free text, object
keys or unrecognized fields can remain. Review the entire output before sharing
it. Redaction can change value types in the copy and does not guarantee that
all sensitive information has been removed. The copy is unencrypted unless
you separately seal it. Retention and deletion remain storage policies.

For encrypted reports and audit event data, use [confidential reporting](confidential-reporting.md).

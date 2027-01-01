# Confidential reporting

Configure an existing authorized audit with the following reporting settings.
The key must be a private file containing 64 hexadecimal characters, outside
the report directory.

```yaml
reporting:
  output_directory: reports
  encryption_key_file: keys/reports.hex
  confidential: true
  formats: [json]
```

The run writes `report.json.enc`, encrypted input and evidence, and an audit
ledger with encrypted event data. Some structural metadata remains visible.
Plaintext HTML generation and passive discovery are refused in this mode.
Keep keys in an approved key store and retain the old key for historical runs.
The Linux persistent vault is an alternative to a single key file. Set
`reporting.key_vault` with `confidential: true` and omit
`encryption_key_file`. See [vault initialization, rotation and recovery](unified-live-and-vault.md).

```sh
infraguard report --input reports/RUN/report.json.enc --format html --decrypt-key keys/reports.hex
infraguard history --dir reports --decrypt-key keys/reports.hex
infraguard protect open --kind ledger --in reports/RUN/audit.jsonl --out recovered/ledger.json --key keys/reports.hex
```

For a vault-backed run, use `--decrypt-vault keys/vault` for report and
history, or `--vault keys/vault` for `protect open`. These operations can
produce plaintext. Use a private destination and protect terminal output.

Rendering and recovery produce plaintext. Protect the destination and use
private directories. See [ADR-0023](../design/ADR/0023-confidential-reporting.md)
for public metadata, recovery, rotation and limitations.

## Protection matrix

The following describes files produced by an audit. Existing files supplied by
the operator and copies made by other tools remain under the operator's control.

| Configuration | Input and evidence | Report | Audit ledger | Console and exports |
|---|---|---|---|---|
| No key | Plaintext, input unredacted. Evidence uses application redaction | Plaintext JSON, application redaction | Plaintext, bounded and redacted event values, hash chained | Summaries and requested renders are plaintext |
| `encryption_key_file` only | AES-256-GCM authenticated ciphertext in `.enc` files. Input remains unredacted inside encryption | Plaintext JSON, application redaction | Plaintext, hash chained, includes file digests and key ID | Summaries and requested renders are plaintext |
| Key and `confidential: true` | Same encrypted files | Authenticated `report.json.enc` | Event data encrypted with a derived key. Structural fields remain visible | Limited audit summary. Explicit rendering and recovery produce plaintext. HTML and passive discovery during audit are refused |

The ledger exposes run ID, UID, timestamps, event types, sequence, hashes,
file names and digests, key ID and terminal execution state where applicable.
Hashes of plaintext can reveal equality or permit guessing of low-entropy input.
The chain needs a separately retained anchor to detect a complete rewrite.
Stored ciphertext authenticates the run ID and logical file name. Wrong keys,
modified files and file substitution must fail verification.

Report rendering, history, diff, correlation, ledger recovery and protected
export operations can produce plaintext in terminal output or destination files.
`protect` authenticates the exported bytes and does not redact them or modify
the original. Legacy runs keep their original protection and are never
automatically upgraded. Keyless inspection cannot verify confidential report
contents. A single invocation accepts one decryption key.

## Host controls and rotation

Use private directories and restrict access to keys, backups, logs and
recovered files. Runtime fatal traces, process memory, swap, crash dumps,
terminal capture and host backups can expose data outside the application
boundary. Redaction is best effort and cannot recognize every secret. No
secure deletion or automatic key escrow is provided.

Rotate by selecting a new key for new runs and retaining old keys in the
approved key store for the retention period. Read runs encrypted with different
keys separately. Replacing a key file does not re-encrypt historical runs.
Historical re-encryption and automatic key selection are unsupported. Keep
publisher signing keys and independently retained evidence-anchor keys separate
from storage keys. Retain historical public verification keys with their identities
and validity records. A key ID is a lookup hint and does not authenticate data.

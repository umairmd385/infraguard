# ADR-0023: Confidential reporting

Status: Implemented, portable encryption and ledger tests passed. Native Linux
storage qualification and independent review remain open.

## Decision

With `reporting.confidential: true`, require the existing private
`encryption_key_file`. Encrypt the authoritative report as `report.json.enc`
before writing the partial file. Encrypt audit event data with an HMAC-SHA256
derived key for the audit purpose. AES-256-GCM uses random nonces and
authenticates the run ID and file or event name. Raw inputs and evidence retain
the existing authenticated file format. No historical run is rewritten.

The public ledger retains run ID, UID, timestamps, event types, sequence and
hashes, file names and file digests, and terminal execution state. These can
reveal operational metadata. The hash chain still needs an externally held
anchor to detect a complete rewrite. The key holder can decrypt report and
event content. A process with access to the key can access all run data.

Confidential mode refuses HTML during audit and passive discovery, whose
inventory is currently plaintext. Explicit report rendering and decryption
produce plaintext output under the operator's control. Console summaries
are limited in confidential mode. Snapshot files supplied by the operator,
external tools, terminal output and exported copies have their own storage
and retention requirements.

## Reading and recovery

```sh
infraguard report --input reports/RUN/report.json.enc --format sarif --decrypt-key keys/reports.hex
infraguard diff --previous reports/OLD/report.json.enc --current reports/NEW/report.json.enc --decrypt-key keys/reports.hex
infraguard history --dir reports --decrypt-key keys/reports.hex
infraguard correlate --reports reports/OLD/report.json.enc,reports/NEW/report.json.enc --decrypt-key keys/reports.hex
infraguard anchor --dir reports --run RUN --decrypt-key keys/reports.hex
infraguard protect open --kind ledger --in reports/RUN/audit.jsonl --out recovered/ledger.json --key keys/reports.hex
```

Use private output directories. Ledger export verifies the local chain and
decrypts events into a separate, non-authoritative JSON presentation. Anchor
verification still requires an independently held receipt and trusted signer
where applicable. Keyless inspection can verify the ledger structure but cannot
verify a confidential report's contents. Use `--decrypt-key` with anchor
verification as well.

Rotate by configuring a new key for new runs and retaining old keys in an
approved key store. A single command accepts one decryption key. Historical
runs with different keys must be read separately. Lost keys cannot be
recovered. No automatic migration or key escrow is provided.

## Qualification

Portable tests cover wrong keys, event substitution and ciphertext
authentication. Linux-only storage and interrupted-publication tests require
native qualification for the candidate. Hardware power-loss and independent
security review remain open.

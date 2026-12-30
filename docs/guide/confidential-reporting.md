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

```sh
infraguard report --input reports/RUN/report.json.enc --format html --decrypt-key keys/reports.hex
infraguard history --dir reports --decrypt-key keys/reports.hex
infraguard protect open --kind ledger --in reports/RUN/audit.jsonl --out recovered/ledger.json --key keys/reports.hex
```

Rendering and recovery produce plaintext. Protect the destination and use
private directories. See [ADR-0023](../design/ADR/0023-confidential-reporting.md)
for public metadata, recovery, rotation and limitations.

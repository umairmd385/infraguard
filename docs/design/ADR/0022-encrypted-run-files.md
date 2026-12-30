# ADR-0022: Encrypt the raw files of a run

Status: Implemented. Locally verified on Linux amd64. Not independently
reviewed.

## Decision

With `reporting.encryption_key_file` set, the input snapshot and the standalone
evidence files of a run are written as `*.enc`: AES-256-GCM from the standard
library, a random nonce per file, and the run ID and file name authenticated
with the header so a file cannot be moved or swapped. Plaintext of these files
is never written, including on a failed write. A configured key that cannot be
read privately, or lies inside the report directory, refuses the run; there is
no plaintext fallback.

The ledger records the digest of the bytes on disk, so a run, its anchor and its
history verify **without** the key. For the input it also records the digest of
the content, which the report names.

## Not covered

- `report.json` and `report.html` stay plaintext. They hold findings, resource
  names and the evidence fields embedded in findings. `diff`, `correlate`,
  history and anchors read them.
- `audit.jsonl` stays plaintext. It holds names of targets and hosts.
- The snapshot file the operator supplied is not touched. Native collection
  writes no snapshot outside the run folder.
- `scan` output and `--out` reports are not encrypted.
- No retention, deletion or escrow. A lost key loses the encrypted files.
- A process that can read the key file can read everything.

## Keys and existing runs

The key is 64 hex characters in a private file. The header and the ledger name
it by an identifier derived from it. To rotate, configure a new key: new runs
use it, and old keys must be kept for old runs, which are never rewritten.
Runs written without a key are unchanged and verify as before. A plaintext run
is migrated only by exporting it with `protect seal`.

[ADR-0023](0023-confidential-reporting.md) adds an opt-in confidential profile
for reports and audit event data. The default behavior above remains unchanged.

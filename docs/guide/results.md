# Read and use the results

[Getting started](getting-started.md) · [Troubleshooting](troubleshooting.md)

Each audit writes a folder `reports/<name>/<run_id>/` inside the workspace, where `<name>` is the config name (`host`, `baseline`, `aws`, ...):

- `report.html`: open it in a browser. It is not verified against anything; regenerate it from `report.json` if in doubt.
- `report.json`: the same results for tools.
- `audit.jsonl`: the log of what was authorized and done.
- `input-snapshot.json` (`cloud`, `kubernetes` and `host` audits): the snapshot the run read, **not redacted**. It lists your inventory; do not share it by accident.

## What the states mean

| State | Meaning |
|---|---|
| `PASS` | Checked, nothing found |
| `FAIL` | A problem to fix |
| `WARNING` | Worth a look |
| `UNKNOWN` | Could not be decided, often because data was not read. **Not a pass.** |
| `ERROR` | The check could not run |
| `SKIPPED` / `NOT_APPLICABLE` | Not run here, with a reason |

Also read the **coverage** line. A run can have no findings and still have checked too little.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Complete, and nothing at or above your `fail_on` level |
| `1` | Internal error, or output could not be written |
| `2` | Bad command, configuration or report file |
| `3` | Refused: not authorized or out of scope |
| `4` | Incomplete or stopped: something was not assessed |
| `5` | Findings at or above `fail_on` |
| `6` | This machine lacks something needed; run `infraguard doctor` |
| `7` | Complete, but too few checks were conclusive |

`fail_on` is set under `policy` in the config file.

## See what a finding rests on

A cloud, Kubernetes or host finding has `evidence` items in `report.json`. Each has a `pointer` into the snapshot and the values the rule read there. To print the snapshot's item, from the run folder:

```bash
python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
for p in sys.argv[2].strip("/").split("/"): d=d[int(p)] if isinstance(d,list) else d[p]
print(json.dumps(d,indent=2))' input-snapshot.json /security_groups/3
```

`scan` keeps no copy of the snapshot. With `scan --snapshot`, use your own file.

## Fix, then prove it

```bash
# fix the problem, run run.sh again, then:
infraguard diff --previous reports/aws/<old>/report.json --current reports/aws/<new>/report.json
infraguard history --dir reports/aws
```

`diff` calls a finding fixed only if the new run checked it again.

## Share or combine

`report`, `correlate` and `diff` check a report against its audit log when it is in its run folder, and refuse one that was changed. A copied file is accepted but labelled unverified. They exit `4` for an incomplete run.

```bash
infraguard report --input reports/aws/<run_id>/report.json --format html > report.html
infraguard report --input reports/aws/<run_id>/report.json --format sarif > report.sarif
infraguard correlate --reports <aws-report.json>,<k8s-report.json>
```

Reports name your real resources. Check them before sharing. SARIF output has not been validated against its schema or uploaded to GitHub code scanning.

## Accept a finding

A known finding can be accepted for up to 90 days, with a named approval, in the file named by `policy.exceptions_file` (`exceptions.yaml` in a workspace). It stays in the report, marked accepted. `audit --no-exceptions` ignores the file. See the [format](../reference/CONFIG-SPECIFICATION.md#finding-exceptions).

## Show a run was not altered

```bash
infraguard anchor --dir reports/aws --run <run_id> > run-anchor.json && chmod go-w run-anchor.json
```

Keep the receipt on another machine. Later:

```bash
infraguard anchor --dir reports/aws --run <run_id> --verify run-anchor.json
```

For authenticated receipts, generate an Ed25519 seed on a trusted machine and
keep it private. The key file contains 32 bytes encoded as 64 lowercase hex
characters. A 64-byte Ed25519 private key in hex is also accepted.

```bash
umask 077
openssl rand -hex 32 > anchor-signing.key
infraguard anchor --dir reports/aws --run <run_id> --sign-key anchor-signing.key > signed-anchor.json
```

The signing key must be owned by the current user and have no group or other
permissions. Keep it separate from reports and restrict access to the signing
host. Distribute the corresponding public key through a trusted channel. The
receipt's `public_key_hex` can be recorded during trusted key enrollment.
Verification with a pinned public key requires a valid signature from that key.

```bash
infraguard anchor --dir reports/aws --run <run_id> \
  --verify signed-anchor.json --trusted-key enrolled-public-key.hex
```

Keep the receipt and enrolled public key outside the report host. Verification
without `--trusted-key` checks the receipt's integrity but cannot establish the
signer's identity. A signature does not establish that the original assessment
was accurate or that its timestamp was trustworthy.

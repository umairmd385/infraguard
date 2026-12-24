# Check a domain

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

**Checks:** DNS (resolution, zone, CAA, DNSSEC records), email (MX, SPF, DKIM, DMARC), TLS certificate and protocol versions, HTTP headers and cookies.

## Public domains

Only name domains you own or are authorized to assess.

```bash
# A domain that sends mail
infraguard init --dir ~/ig-domain --domain example.com,api.example.com
# A website or API that sends no mail: skips the email checks
infraguard init --dir ~/ig-web --web-domain app.example.com
```

Then run the workspace's `run.sh`, for example `~/ig-domain/run.sh`.

- Name each host. Wildcards are not accepted.
- DKIM is checked only for selectors you list under `scope.dkim_selectors` in the config, at most 16 per domain.
- `--dns-resolver ADDR` uses a chosen resolver instead of the system's.

## Private hosts

Names that resolve to private addresses need the address range and an [approval](getting-started.md#approvals):

```bash
infraguard init --dir ~/ig-private --private-domain app.corp.example --cidr 10.20.0.7/32 \
  --approval-document ./ticket.pdf --approved-by "Name, role" --reference CHG-1 --valid-days 30
~/ig-private/run.sh
```

## Run the steps yourself

Inside the workspace (the config is `baseline.yaml`, `web.yaml` or `private.yaml`):

```bash
infraguard validate --config baseline.yaml   # is it accepted?
infraguard plan --config baseline.yaml       # what would run?
infraguard audit --config baseline.yaml      # run it
```

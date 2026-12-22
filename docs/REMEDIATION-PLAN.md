# Remediation Suggestions & Solution Plan

**Status:** Design / implementation checklist (advisory only). Partly implemented.

- **Done:** per-asset grouping and dependency ordering (`internal/report/correlate.go`), HTML
  output (`infraguard report --input report.json --format html`, and audit HTML output),
  `dig`/`openssl` re-check hints, some `PlatformSpecific` hints in the AWS and Kubernetes
  evaluators.
- **Not done:** text/Markdown renderer, `--show-fixes`, `report --run`, `PlatformSpecific` and
  `References` for the eleven native checks, `explain`. The sorter does not use state or
  confidence.
- **Guardrail 3 not met:** `report` and `correlate` decode and validate the file but do not
  verify its digest or ledger head with `store.Inspect`.
- **Guardrail 4:** AWS and Kubernetes commands are built only from names and IDs that are plain
  arguments; otherwise the command is left out.

Sections below are the original plan; section 1 describes the state before it.

InfraGuard currently detects and persists infrastructure weaknesses (`PASS`, `FAIL`, `WARNING`, `UNKNOWN`) and records a single-sentence `Remediation.General` string per finding inside `report.json`. This document specifies how to evolve InfraGuard into a solution-guiding tool that delivers prioritized, concrete, copy-paste remediation steps while preserving every trust, redaction, and capability boundary.

---

## 1. Current Baseline in the Codebase

Everything needed to carry rich remediation data already exists in the report schema ([FINDINGS-SCHEMA](FINDINGS-SCHEMA.md) and [internal/findings/finding.go](../internal/findings/finding.go)):

| Field / Component | Current State | Gap |
|---|---|---|
| `Finding.Remediation.General` | Populated with a 1-sentence hint in all 11 checks | Single sentence; no copy-paste config or DNS records |
| `Finding.Remediation.PlatformSpecific` | Validated by `findings.New` (up to 8 entries, 4 KiB each) | **Empty across all 11 checks** |
| `Finding.References` | Validated by `findings.New` (up to 8 entries, 256 B each) | **Empty across all 11 checks** |
| `Finding.Verification` | Populated with what was observed | Not yet turned into copy-paste re-verification commands |
| `internal/cli/audit.go` (`printSummary`) | Prints summary counts + `report.json` path/digest | Does not render findings or fixes in terminal output |

---

## 2. Design Principles & Guardrails

1. **Advisory only:** Generate configuration snippets, DNS records, and ordered steps; never mutate live infrastructure or execute remediation commands.
2. **Boundary compliant (`tools/boundarycheck`):** Any code imported under `internal/checks/` must stay pure (no `os`, `io`, `net`, `net/http`, `os/exec`, or `reflect`) and pass `go run ./tools/boundarycheck -root .`.
3. **Post-publication verification:** Terminal/Markdown readers must consume `published.Report` **after** `store.Inspect` verifies the digest and ledger head (`internal/cli/audit.go`), never raw unverified check memory.
4. **No remote-input injection or secret leakage:**
   - Never interpolate raw untrusted strings (header values, redirect URLs, `TXT` payloads, certificate subjects) into shell commands or config templates.
   - Generate DNS/config snippets from validated local constants (`CheckID`, `Key`, canonical `Asset.Name`) and explicit allowlisted enums (e.g. detected `"nginx"` prefix on `Server`).
5. **Conditional platform claims:** Per [finding.go](../internal/findings/finding.go#L64), mark platform-specific snippets (`nginx`, `Apache`, `Caddy`, `Cloudflare`, DNS providers) as conditional alternatives unless that exact technology was directly observed.

---

## 3. Implementation Roadmap (What to Build)

### Phase R1 — Terminal & Markdown Solution Output (`internal/cli`)

Make fixes immediately visible without opening raw JSON:

- [ ] **Prioritization sorter:** Sort `published.Report.Findings` by:
  1. `Severity` (`critical` > `high` > `medium` > `low` > `info`)
  2. `State` (`FAIL` > `WARNING`)
  3. `Confidence` (`high` > `medium` > `low`)
  4. Deterministic tie-breaker (`Asset.Name`, `CheckID`, `Key`)
- [ ] **Readable report renderer:** Add a pure formatter (text and Markdown) displaying each finding's title, asset, why it matters (`Impact`), concrete fix (`Remediation.General` + `PlatformSpecific`), how to confirm (`Verification`), and references (`References`).
- [ ] **CLI UX (`internal/cli`):**
  - Add `--show-fixes` / `--format summary|text|markdown` on `audit` (or print top critical/high fixes by default in `printSummary` while keeping existing exit codes `0..6` intact).
  - Add `infraguard report --config <file>` / `--run <run-id>` backed by `store.Inspect` so engineers can re-read solutions from past verified runs cleanly.

### Phase R2 — Context-Aware `PlatformSpecific` Snippets & `References`

Upgrade the 11 M2 checks from one-line hints to actionable solutions:

- [ ] **Pure remediation template catalog:** Create deterministic `(CheckID, Key)` -> `(PlatformSpecific, References)` templates with canonical `Asset.Name` substitution only.
- [ ] **Module-by-module solution templates:**
  - **DNS (`dns.caa`, `dns.zone`, `dns.dnssec`, `dns.resolution`):**
    - Generate copy-paste DNS zone records (e.g. `<target>. 300 IN CAA 0 issue "letsencrypt.org"` / `;` deny-all, `iodef`), dual nameserver/SOA timer guidance (`RFC 1912` / `RFC 2308`), and registrar DS delegation instructions.
  - **Email (`email.mx`, `email.spf`, `email.dmarc`, `email.dkim`):**
    - Provide exact DNS TXT templates (`_dmarc.<target>. IN TXT "v=DMARC1; p=quarantine; rua=mailto:..."`), SPF lookup-reduction guidance (`include` flattening / removing `ptr` / moving `~all` -> `-all`), 2048-bit RSA / Ed25519 DKIM generation hints, and null-MX (`0 .`) examples for non-mail domains.
  - **TLS (`tls.certificate`, `tls.protocols`):**
    - Give cert renewal/SAN/chain-ordering steps (`fullchain.pem`), ACME renewal health checks, and concrete listener config snippets disabling TLS 1.0/1.1 (`ssl_protocols TLSv1.2 TLSv1.3;` for Nginx, `SSLProtocol -all +TLSv1.2 +TLSv1.3` for Apache, `MinVersion = VersionTLS12` for Go/Caddy).
  - **HTTP (`http.response`):**
    - Branch cleanly when `Server` matches known prefixes (`nginx`, `Apache`, `cloudflare`, or default multi-platform alternatives) to output exact header blocks for HSTS (`max-age=31536000; includeSubDomains`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, nonce-based CSP, `frame-ancestors 'none'`, `Set-Cookie` flags (`Secure; HttpOnly; SameSite=Lax`), and stripping `Server` / `X-Powered-By` / debug headers.
- [ ] **RFC & OWASP references:** Attach standard URLs (`RFC 8996`, `RFC 8659`, `RFC 7208`, `RFC 9989`, `OWASP Secure Headers`) in `Finding.References`.

### Phase R3 — Cross-Finding Playbooks & Guided Ordering (M5 Integration)

Turn isolated findings into a dependency-ordered action plan per asset in a post-run report layer (`internal/findings` / `M5` consumer outside `netguard`):

- [ ] **Dependency-ordered remediation sequences:**
  - *TLS -> HSTS prerequisite:* Always order `cert-*` and `tls10/11` / `no-modern-tls` fixes **before** `hsts-missing` (enabling long `max-age` HSTS on a broken HTTPS endpoint locks browsers out).
  - *Email auth staging:* Order `email.spf` + `email.dkim` fixes **before** moving `email.dmarc` from `p=none` to `p=quarantine`/`p=reject`.
  - *Host consistency:* Flag `cert-differs-by-address` with instructions to inspect load balancer / CDN origin sync across all resolved IPs before renewing.
- [ ] **Pre-built verification snippets:** Emit safe, read-only re-check commands per cluster (e.g., `infraguard audit --config <path>`, `dig TXT _dmarc.<target>`, `openssl s_client -connect <target>:443 -tls1_1`) constructed strictly from validated targets.
- [ ] **Optional `explain` advisor (`M5+`):** If interactive/AI-assisted IaC patch generation (Terraform, Helm, Nginx) is added later, isolate it in an offline post-report subcommand reading only verified, already-redacted `report.json`, treating all remote-derived evidence fields strictly as untrusted data.

---

## 4. Verification & Acceptance Criteria

Before shipping any remediation phase:

1. **Boundary check:** `go run ./tools/boundarycheck -root .` passes across all targets (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`, cgo on/off).
2. **Schema & size budgets:** All populated `PlatformSpecific` and `References` entries stay within `findings.MaxEvidence` / `maxText` (`4 KiB`) and `8` entries per finding; `findings.Report.Validate()` passes.
3. **Secret isolation & sanitization:** Unit tests with planted tokens, cookie values, and injected characters (`\r`, `\n`, template delimiters) in `Server`, `Location`, `Set-Cookie`, and `TXT` prove zero secret leakage or raw interpolation into snippets.
4. **Determinism & regression:** Ordering of sorted findings and `PlatformSpecific` outputs is deterministic across repeated runs; `gofmt`, `go vet ./...`, and `-race` tests pass.

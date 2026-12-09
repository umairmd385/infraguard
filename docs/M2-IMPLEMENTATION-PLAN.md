# M2 implementation plan: native assessment modules (revision 2)
Status: **PLAN, revision 2, for independent review. Nothing in it is implemented except P1 (separately submitted).** Date: 2026-12-09.
Revision 1 (`ba648b8`) was reviewed on 2026-12-09: architecture approved in principle, plan revision required (findings
IG-M2P-01 to IG-M2P-08). This revision answers each finding, adopts the reviewer's severity calibration, and corrects
the standards it relied on. Production NO-GO. Nothing here authorises a push, merge, release, external scan, assessment of
real infrastructure, or wiring real checks into the shipped command.

Standards facts used (checked against the published texts on 2026-12-09, not recalled): RFC 9989 (May 2026) obsoletes RFC 7489
and RFC 9091, removes `pct`, adds a policy test-mode tag `t` and a DNS tree walk for policy discovery. The CA/Browser Forum
Baseline Requirements state a 200-day maximum validity for subscriber certificates (issued from 2026-03-15 to before 2027-03-15)
and 100 days for the next period. RFC 8996 deprecates TLS 1.0 and 1.1. RFC 8301 sets the DKIM RSA minimum at 1024 bits (2048 recommended).
RFC 8659 defines CAA discovery. RFC 7505 defines null MX. RFC 5321 section 5.1 defines implicit MX.

## 1. Scope and non-goals
Four modules, **dns, email, tls, http**, built only from what the accepted guard offers (and the additions in section 3, each reviewed
separately). No module opens a socket, resolves a name, executes a process or reads a file outside the guard (ADR-0002).
Not in M2: passive providers, scanners, active checks, redirects followed, SMTP, any port but 443, application data on an unverified
connection, authentication, body reading, a second path, a local DNSSEC validator, DMARC parent-domain discovery, nested SPF evaluation,
cipher enumeration, certificate transparency, history, HTML, cloud, Kubernetes. Where the guard's authorised names or operations
prevent a determination, the check **reports the limitation** instead of widening authorisation (reviewer decision).

## 2. Decisions (reviewer verdicts recorded)
| # | Decision | Verdict | Condition carried into the plan |
|---|---|---|---|
| D-M2-1 | Split catalogue into 11 checks | Approved | `dns.resolution`, `dns.zone`, `dns.caa`, `dns.dnssec`, `email.mx`, `email.spf`, `email.dmarc`, `email.dkim`, `tls.certificate`, `tls.protocols`, `http.response`. Fingerprint semantics kept; coverage tests updated; mandatory stays `dns.resolution`, `tls.certificate`, `tls.protocols`, `http.response`. Splitting optional checks must not improve the coverage score or hide an inconclusive mandatory check. |
| D-M2-2 | HTTP and certificate sub-controls as finding keys in one check | Approved | One HTTP request per target; separate keys per control. |
| D-M2-3 | Unreachable HTTPS | Approved | ERROR with a precise reason; no finding from a connection failure alone. |
| D-M2-4 | Version-pinned handshake | Conditional | Fixed supported versions, guard-owned parameters, handshake only, no application data; no weakened verification. |
| D-M2-5 | Trust store identification | Conditional | The digest identifies the actual anchors used by **both** TLS verification paths. |
| D-M2-6 | Cross-process budgets | Conditional | Locking is a mitigation. Shared budgets remain a production gate. |

## 3. Prerequisites (M2-0). Each is its own reviewed step; later steps need the earlier ones
| ID | Work and reviewer conditions | Tests |
|---|---|---|
| **P1** | **Destination policy, one authority.** Done on `m2/p1-destination-policy`, submitted for review: addresses, whole prefixes, planner and public grants share one table in `netaddr`; mapped IPv6 judged as IPv4; no enumeration in production code. See `docs/M2-P1-CLOSURE.md`. | enumerated oracle, whole-prefix table, fuzz, planner and grant regressions, mutations |
| P2 | **Fixture harness and production boundary** (IG-M2P-07). A build tag is not a boundary. Required: (a) a release-build check that fails if fixture helpers or destination-policy overrides are present (symbol scan of the release binary and a build with the tag off); (b) fixture runs only in a network namespace without egress (the existing `unshare` harness); (c) `TestShippedAuditSendsNoPacket` must pass at every step M2-A to M2-D. The unexported test settings that exist in the production guard (`permit`, `port`, resolver) get a release-time proof that nothing outside tests can set them. | seeded violation fails the release check; namespace has no route |
| P3 | **TLS and HTTP outcome audit.** An HTTPS request is three actions: TCP connection, TLS handshake, HTTP request. Each gets an intent record and an outcome record, correlated by a per-action ID; an audit-write failure must stop the next action. Records carry classes and codes, never header values or bodies. | success, failure, timeout, refusal, audit failure per action |
| P4 | **Version-pinned handshake** `HandshakeAt(ctx, h, addr, version)`. Versions are the fixed set 1.0 to 1.3; the guard owns all other parameters; the probe completes negotiation whatever the certificate says (verification is recorded, never a reason the handshake fails) and sends no application data. Result classes: `accepted`, `rejected_by_server` **only** for an attributable protocol-version alert (alert 70, or an unsupported-version server reply), `inconclusive` for reset, timeout, no shared cipher, any verification error or any other alert, `client_cannot_test`. HTTP verification is not weakened. | fixtures per version; alert versus reset versus silence; untrusted certificate still reports the version |
| P5 | **Trust store identity.** An immutable, run-local trust snapshot: read the bundle bytes once, hash them, build the pool from those bytes, record the digest and source in the report, and use that same pool in both verification paths. No silent fallback to another pool; an unreadable bundle fails the run. | digest changes with the bundle; both paths use one pool; missing bundle fails closed |
| P6 | **Run lock.** An atomic process-exclusion lock per output directory (`flock` or `O_EXCL` with owner and cleanup), contention and stale-lock tests. It cannot stop another run in another directory; it stays a documented mitigation and cross-process target budgets remain a production gate. | contention, crash cleanup, second directory not prevented (documented) |
| P7 | **Import boundary for check packages.** Beyond direct imports: indirect wrappers (a package that re-exports `net`, `net/http`, `crypto/tls`), `os`, `os/exec`, `syscall`, `unsafe`, cgo and plugin routes. The test walks the dependency graph of each check package. | seeded direct and indirect violations fail |
| P8 | **Registry and catalogue.** The planner catalogue becomes the 11 checks. `checksFor` registers real checks only in a build explicitly allowed to; **no real check is registered in the ordinary shipped command**. | planner, coverage and exit-code tests updated, none removed |
| **P9 (new)** | **Mixed and partial results** (IG-M2P-01). See section 4.2. A reviewed change to `engine.Result`, the supervisor's validation and the report, without weakening ADR-0008. | section 4.2 tests |
| **P10 (new)** | **DNS single-flight and attempt accounting** (IG-M2P-08). Identical in-flight queries share one network attempt; logical queries and physical attempts are counted separately. | concurrent misses make one attempt; both counts audited |
| **P11 (new)** | **Resolution observation API** (IG-M2P-02). A guard operation returning the structured outcome per type (answer, nodata, nxdomain, alias chain, blocked addresses) without weakening destination validation, so a valid negative answer is not an error. | NXDOMAIN, NODATA, blocked, mixed A and AAAA |

Order: P1 (submitted) then P2 to P11 in dependency order, each with test-first evidence, targeted local tests, mutations, and an independent review before the next.

## 4. Contract every check follows
### 4.1 States and findings
- `engine.Check`: `Version`, `Operations(target)`, `Run(ctx, handle, target)`. An operation outside the list is refused and fails the check (ADR-0011).
- PASS (ran fully, control met), FAIL (control violated), WARNING (needs judgement), UNKNOWN (ran, evidence cannot decide), ERROR (attempted, broke), SKIPPED (never from a check), NOT_APPLICABLE only with a reason on the closed list. Timeouts, refusals, malformed or truncated data are ERROR or UNKNOWN, never PASS and never NOT_APPLICABLE (N39).
- **Calibration rule** (reviewer): a directly observed configuration weakness is WARNING unless the control is clearly violated by the standard; severity is impact if true; confidence is independent. Every finding key documents why it is FAIL or WARNING. A dangling alias is never called a confirmed takeover.
- Findings carry a stable `Key`; the key's meaning never changes (a change takes a new check ID). One root cause yields one finding (no duplicates where a verification problem already explains another).
- New NOT_APPLICABLE reasons (ADR-0008 list change): `no_dkim_selectors_declared`, `no_zone_data_at_name` (says only that no NS or SOA was observed at this name; it does **not** assert the name is not an apex). `no_mx` is **not** used for a missing MX (see 6).

### 4.2 Incomplete observations (IG-M2P-01)
A check that samples several endpoints or controls can end with confirmed findings next to failed or untested observations. Design, for review:
1. `engine.Result` carries an **observation scope**: the list of endpoints or names the check intended, each marked `complete`, `incomplete` (with a reason) or `untested` (with the reason, e.g. a sampling rule). A check that sampled declares the sampling rule.
2. A check whose scope is entirely `complete` may be PASS, FAIL or WARNING as before.
3. If any scope member is `incomplete` or `untested`: confirmed findings are **kept** and the state is FAIL or WARNING, but the check is marked **partial**. A partial check does not count as conclusive for coverage; if it is mandatory it keeps the run's coverage insufficient and the run `incomplete` (ADR-0008 unchanged: partial maps to its ERROR/UNKNOWN treatment). Without findings a partial check is UNKNOWN, never PASS.
4. PASS and UNKNOWN results carry evidence too (the scope, the queried names, the addresses observed), not only findings; the report schema gains the scope per check (minor version).
5. The supervisor rejects a result whose claimed state contradicts its scope (PASS with a non-`complete` member; FAIL without a finding).
Tests: expired certificate on one address and a timeout on another; all `complete`; all `untested` by sampling; mandatory partial; findings kept; coverage and exit codes follow ADR-0008 unchanged.

### 4.3 Evidence and redaction (IG-M2P-06)
- Evidence is **structured and derived**, not raw: a check records parsed fields it chose, never an arbitrary header or TXT value.
- Header names that may be captured are an explicit list: `strict-transport-security`, `content-security-policy`, `content-security-policy-report-only`, `x-content-type-options`, `x-frame-options`, `referrer-policy`, `permissions-policy`, `content-type`, `server` and `x-powered-by` (product token and version only), and `location` (scheme, host, and path class only). `Set-Cookie` yields only cookie name class and attributes. Nothing else is captured, and no cookie value, authorization token or session identifier reaches evidence, the ledger, errors or logs.
- DNS: only the parsed structure of SPF, DMARC, DKIM, CAA, MX records is kept (mechanisms, tags, key size), never unrelated TXT content.
- Redirect evidence: no credentials, query or fragment, including in relative URLs; an out-of-scope host is recorded as a host name only and never contacted.
- **Truncation rule:** if any value a decision depends on is truncated, the check is UNKNOWN, never PASS.
- Every certificate and protocol observation records the **endpoint address** observed and the sampling coverage; every DNS and email observation records the queried name and the scope of the conclusion.
- Tests plant synthetic secrets (cookie values, tokens in headers, credentials and queries in redirects and TXT) and assert they are absent from every persisted artifact: report, evidence files, ledger, error text and logs.

### 4.4 Budgets (IG-M2P-08)
Each check states **logical operations** and **physical attempts** separately and the sum per target. Existing hard limits apply to both in normal and adversarial fixtures; **no limit is raised**. DNS counts include CNAME chains, TCP fallback, retries and concurrent cache misses (P10). Worst case for TLS and HTTP per target with one permitted retry per attempt (RESOURCE-LIMITS: 30 connections per target): `tls.certificate` up to 4 addresses = 4 logical, 8 physical; `tls.protocols` 4 versions on one address = 4 logical, 8 physical; `http.response` 1 connection = 1 logical, 2 physical. Total 9 logical, 18 physical, inside 30, **before** any other module's use of the same target. Each module's fixtures must reach and test its own bound.

## 5. M2-A: DNS (operations A, AAAA, CNAME, NS, SOA, CAA, DS, DNSKEY at the asset; CAA at its parents)
| Check | Behaviour | State, severity, confidence |
|---|---|---|
| `dns.resolution` (mandatory) | Uses P11 to get, per type, answer, nodata, nxdomain, alias chain, and blocked addresses. | PASS: usable addresses and no inconsistency. WARNING `no-address` (low, high) for NXDOMAIN or for NODATA on both types (the evidence says which). WARNING `dangling-alias` (medium, medium): an alias chain ends at a name that does not exist, worded as a candidate that needs verification, never as a confirmed takeover. WARNING `address-family-mismatch` (info, high): one family answers, the other is nodata. ERROR: timeout, servfail, malformed or conflicting answer, chain over 8; a destination blocked by policy is ERROR `blocked` with the address class, not a finding. |
| `dns.zone` | NS and SOA at the name. | N/A `no_zone_data_at_name` when neither exists (no apex claim). WARNING `single-nameserver` (low, high); WARNING `soa-timers` (info, medium). PASS otherwise. Nameserver targets are not queried. |
| `dns.caa` | RFC 8659 discovery (the name, then each parent, alias handling per the RFC), then property interpretation: `issue`, `issuewild`, `iodef`. | A set holding only reporting properties (`iodef`) imposes **no issuance restriction**. WARNING `no-effective-caa` (low, high): no set found, or a set with no `issue`/`issuewild` restriction. WARNING `caa-unknown-critical` (low, high). PASS: an `issue` or `issuewild` restriction is in effect (evidence lists it). ERROR: malformed record. |
| `dns.dnssec` | DNSKEY and DS observation only. No local validation; the resolver's AD bit is a claim. | WARNING `dnssec-records-absent` (info, medium). WARNING `dnskey-without-observed-ds` (low, medium). With both present the state is **UNKNOWN**, reason `records_present_not_validated`: the check cannot decide validity, and says so. It never reports "validated". Not mandatory. |
Tests per state; NXDOMAIN versus NODATA versus servfail; alias to nonexistent name; A and AAAA inconsistent; blocked addresses; CAA sets (issue, issuewild, iodef-only, `;`, unknown critical, alias, parent); DS without DNSKEY; every query outside the operations list refused. Budget: at most 8 logical queries per name (9 types/names with caching), physical per P10.

## 6. M2-B: email (MX and TXT at the asset, `_dmarc.<asset>`, declared DKIM selectors; no SMTP, no parent-domain discovery, no nested SPF)
| Check | Behaviour | State, severity, confidence |
|---|---|---|
| `email.mx` | MX at the name; null MX (RFC 7505) recognised. | PASS: valid targets, or a null MX (the evidence says the domain declares it accepts no mail). **A missing MX is UNKNOWN**, reason `no_mx_record_implicit_mx_applies`: SMTP's implicit MX (address records) may still receive mail. WARNING `mx-target-is-ip` (low, high). ERROR on malformed data. |
| `email.spf` | TXT at the name, strings joined. Parse terms, qualifiers, `redirect`. | FAIL `spf-multiple` (medium, high). FAIL `spf-allow-all` (high, high): `+all` or bare `all` (equivalent). WARNING `spf-neutral-all` (medium, high): `?all`. WARNING `spf-softfail-all` (low, high): `~all` (weaker than `-all`, not equivalent). WARNING `spf-lookup-limit` (medium, medium): more than 10 lookup-causing terms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) in the visible record, worded as a potential violation because the terms evaluated depend on the path. WARNING `spf-missing` (low, high for absence only). WARNING `spf-ptr` (low, high). PASS: `-all` with none of the above. UNKNOWN: unparseable. Nested policies are never claimed valid; the evidence states they were not evaluated. |
| `email.dmarc` | TXT at `_dmarc.<asset>` only (RFC 9989 policy discovery uses a DNS tree walk to other names, which is **not** performed). Understands `p`, `sp`, `t` (test mode), `rua`, and treats a legacy `pct` as unknown. | A record absent at the exact name is **UNKNOWN**, reason `inherited_policy_not_examined`, never a missing-policy finding. FAIL `dmarc-multiple` (medium, high). FAIL `dmarc-invalid` (medium, high). WARNING `dmarc-monitoring-only` (medium, high): `p=none`. WARNING `dmarc-test-mode` (low, high): `t=y` on a `quarantine` or `reject` policy (the policy applied is one level weaker). PASS: valid `p=quarantine` or `reject`. |
| `email.dkim` | TXT at each declared selector name only. Parse tags; decode the key; for `k=rsa` parse the SubjectPublicKeyInfo and read the modulus size, for `k=ed25519` check the key length (RFC 8463). | N/A `no_dkim_selectors_declared`. FAIL `dkim-missing` (medium, high): a declared selector with no record. FAIL `dkim-invalid-key` (medium, high): bad encoding, algorithm or length. FAIL `dkim-weak-key` (high, high): RSA under 1024. WARNING `dkim-short-key` (medium, high): 1024. WARNING `dkim-selector-revoked` (low, high): empty `p=`; a revoked key is never a usable signing key. PASS: a valid key of 2048 bits or more, or Ed25519. |
Tests: duplicate records, case, multi-string joins, 255-byte chunks, bare `all`, qualifiers, `redirect`, term counts at 9, 10, 11, `include` loops (not followed), control characters, `t=y`, legacy `pct`, malformed base64 and DER, wrong algorithm for the declared `k`, truncated records, a selector not declared is never queried, a record at a different name is never read.

## 7. M2-C: TLS (DNS A and AAAA, `tcp:443`, `tls`)
Findings that depend on trust are **gated on P5**; findings that depend on `HandshakeAt` are gated on P4.
| Check | Behaviour | State, severity, confidence |
|---|---|---|
| `tls.certificate` (mandatory) | Handshake up to 4 pinned addresses; inspect the received leaf and chain with `crypto/x509` on the received bytes only. Expiry, name, chain-building and trust are classified **separately**; one verification failure yields one finding by root-cause precedence (expired, not yet valid, name mismatch, chain or trust). | FAIL `cert-expired`, `cert-not-yet-valid`, `cert-name-mismatch` (high, high). FAIL `cert-verification-failed` (high, high): failed against the identified roots (P5), chain-building and trust errors reported by their class. FAIL `cert-weak-signature` (SHA-1, MD5) and `cert-weak-key` (RSA under 2048, ECC under 256) (high, high). WARNING `cert-expiring-soon` within 30 days (medium, high). WARNING `cert-differs-by-address` (info, high). The absence of an intermediate **alone** is not an incomplete-chain finding; a chain that cannot be built is reported as such with the cause not asserted. **Lifetime:** only when the chain verifies against public roots (P5) and the issuance date is known, flag a validity longer than the CA/B Forum maximum for that issuance period (200 days for certificates issued 2026-03-15 to before 2027-03-15, 100 days from 2027-03-15); otherwise the finding is **not produced** and the evidence says it was not evaluated. The 398-day rule of revision 1 is withdrawn. Partial scope follows 4.2 (an expired certificate on one address and a timeout on another keeps the finding and marks the check partial). |
| `tls.protocols` (mandatory) | `HandshakeAt` for 1.0 to 1.3 on the **first** address only; the evidence names the address and states "1 of N addresses sampled"; no claim about other endpoints. | Results per P4. FAIL `tls10-accepted`, `tls11-accepted` (medium, high; RFC 8996). FAIL `no-modern-tls` (high, high) only when 1.2 and 1.3 are both conclusively `rejected_by_server`. WARNING `tls13-not-supported` (low, high) only when conclusively rejected. UNKNOWN when a needed result is `inconclusive`. A negotiated legacy version is reported even when the certificate is untrusted. Cipher enumeration is out of scope. |
Tests: generated certificates (expired, future, wrong name, self-signed, SHA-1, weak keys, missing intermediate, unknown root, long lifetime inside and outside the CA/B windows, 11-certificate chain, huge extension); servers that accept one version only, send alert 70, reset, stay silent, or have no shared cipher; one address failing among several; no application data ever on an unverified connection (the fixture counts bytes); each budget bound reached.

## 8. M2-D: HTTP (DNS A and AAAA, `tcp:443`, `tls`, `http:GET`; needs P3)
`http.response` (mandatory): one `GET /` over verified-or-recorded TLS to the first address, headers only, body unread, no redirect followed (AT-11). `follow_redirects: true` stays rejected. **Not authorised:** a second path, authentication, redirect following, body inspection.
Each finding is **context-sensitive** and WARNING unless stated:
| Key | Rule | Severity, confidence |
|---|---|---|
| `response` | Status and protocol recorded. 4xx and 5xx are observations, never vulnerabilities (a server error is not a finding by itself). Connection or TLS failure is ERROR `unreachable`/`tls-failed`. | |
| `redirect-downgrade` (FAIL) | An **absolute** `Location` with scheme `http` from an HTTPS response. A relative `Location` is valid and not a downgrade. Never followed; a foreign host is recorded as a name only. | medium, high |
| `hsts-missing` / `hsts-weak` / `hsts-no-subdomains` | Absent; `max-age` under 15 552 000 s; no `includeSubDomains`. A malformed header does **not** satisfy the control (reported as invalid). | medium,high / low,high / info,high |
| `csp-missing` | Only on a `text/html` response; absent. | low, high |
| `csp-unsafe` | In an **enforced** policy only: `unsafe-eval`; `unsafe-inline` **unless** a nonce, hash or `strict-dynamic` in the same directive neutralises it; `*` or `data:` script sources. Report-only policies are recorded and never treated as enforcement. | medium, medium |
| `xcto-missing`, `framing-unprotected`, `referrer-policy-missing` | Absent `nosniff`; neither `frame-ancestors` nor `X-Frame-Options`; no `Referrer-Policy`. Framing and CSP rules apply to `text/html` only. | low, high |
| `disclosure-server-version` / `disclosure-debug` | `Server`/`X-Powered-By` carrying a product and version / clearly debug-bearing headers. | info,medium / low,medium |
| `cookie-no-secure` / `-no-httponly` / `-no-samesite` | Only for a cookie that is security-relevant (name pattern such as session, auth, token, or a `__Host-`/`__Secure-` prefix); other cookies produce no finding. Attributes and names only. | medium,high / low,high / low,medium |
Overall state: FAIL only for `redirect-downgrade`; otherwise WARNING if any finding; PASS if none and no ERROR. Header parsing: a name with whitespace before the colon is **not** the named header (LIMITATIONS); duplicates joined only where HTTP permits; conflicting security headers do not satisfy a control; values over the bound are truncated and make the check UNKNOWN for that control (4.3).
Tests: each control on and off; HTML versus JSON versus download; enforced versus report-only; nonce and hash versus bare unsafe-inline; relative versus absolute redirects; malformed HSTS; sensitive versus ordinary cookies; planted secrets in headers and `Set-Cookie` and redirects; 64 KiB header bound; CRLF injection; obs-fold; a server body ignored; HTTP/1.0 and chunked; a response after expiry discarded; a redirect to another host is never contacted (AT-11).

## 9. Integration and gates (M2-E) and qualification strategy
1. Modules are tested on loopback fixtures in a no-egress namespace (P2). The shipped `audit` stays check-less; `TestShippedAuditSendsNoPacket` passes at every step.
2. **Wiring real checks into the shipped command needs the owner's explicit authorisation** and changes decision D-1; the zero-packet test becomes a test that traffic goes only to the configured resolver and declared targets.
3. **M1-Q** is mandatory before a usable preview or any operational assessment: all M1 and M2 tests, packet qualification of the wired command, longer fuzzing of every new parser (SPF, DMARC, DKIM, CAA, headers, certificates), resource bounds (N38), and independent review.
4. Qualification per stage (reviewer): documentation: review and integrity checks; each of P1 to P11: targeted local tests, race tests, affected mutations; each module: fixtures, parser fuzzing, safety regressions; a consolidated candidate: standard CI on both architectures, batched at reviewed checkpoints; M2 integration and M1-Q: full qualification on the frozen candidate; production: final acceptance. Inherited results are never presented as tests of a newer commit.

## 10. Open items
1. Whether `HandshakeAt` and the resolution API (P4, P11) are one guard release or two.
2. How the report schema carries the observation scope (P9) and the trust digest (P5); a minor schema version.
3. Whether the "no HTTPS" expectation ever becomes a declared config input (out of M2).
4. Reviewer calibration of the severity tables is recorded above; further changes are requested before fixtures are written.
Still gated: cross-process budgets (production), M1-Q (integration), M3 onward. Production NO-GO.

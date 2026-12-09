# M2 implementation plan: native assessment modules
Status: **PLAN, submitted for independent review. Nothing in it is implemented or approved.** Date: 2026-12-09.
Authority: owner and reviewer decision of 2026-12-09 (M1-D and pre-M2 hardening accepted; M2 design, implementation and
isolated fixture testing authorised; M1-Q deferred to the integration gate). Base: code `a5fb7da`, branch `m2/plan`.
Production NO-GO. This plan does not authorise merging, releasing, running any scanner or assessing real infrastructure.

## 1. Scope and non-goals
Four modules, as in the roadmap: **dns, email, tls, http**. Each is built only from what the accepted guard offers:
`Query`, `Addresses`, `Handshake`, `Get`, `Issue`/`Release`, evidence and publication. No module opens a socket, resolves a
name, executes a process or reads a file outside the guard (ADR-0002).

Not in M2: passive providers, scanners, active checks, redirects followed, SMTP, any port but 443, application data on
an unverified connection, authentication, body reading, history, HTML, cloud, Kubernetes. Nothing here changes the
safety contract except the guard additions listed in section 3, each of which is a separate reviewed step.

## 2. Decisions the reviewer is asked to make
| # | Decision | Recommendation |
|---|---|---|
| D-M2-1 | Check granularity. The planner catalogue has five IDs. | Split DNS into `dns.resolution` (mandatory), `dns.zone`, `dns.caa`, `dns.dnssec`; email into `email.mx`, `email.spf`, `email.dmarc`, `email.dkim`; keep `tls.certificate`, `tls.protocols`, `http.response` (mandatory as today). Reason: their operations, N/A rules and budgets differ, and a single state for unrelated controls hides which failed. `email.records` and `dns.resolution`'s scope are replaced, which changes the catalogue and its tests. The fallback is to keep five IDs and use finding keys for sub-controls. |
| D-M2-2 | HTTP sub-controls (HSTS, CSP, other headers, disclosure, cookies) | One check, `http.response`, one request per address, findings distinguished by key. Separate checks would each need the response, and the supervisor has no dependency between checks. The same applies to `tls.certificate` (chain, hostname, expiry, key, signature). |
| D-M2-3 | A refused or timed-out connection to 443 | State ERROR with a reason, never NOT_APPLICABLE and never a finding (FINDINGS-SCHEMA; N39). "No HTTPS" as a finding needs a declared expectation that the config does not have; listed as an open question. |
| D-M2-4 | How a TLS version is probed (section 3, P4) | Add one guard operation that pins min and max version, so the check cannot dial or choose parameters itself. |
| D-M2-5 | Trust store identification (section 3, P5) | Hash the system bundle files, load the pool from those same bytes, and record the digest in the report. |
| D-M2-6 | Cross-process budgets | Keep the documented limitation through M2, add a per-output-directory single-run lock as the enforceable restriction, and decide at M1-Q whether a shared budget is needed. |

## 3. Prerequisites (M2-0), each its own reviewed step, before any module
| ID | Work | Why | Tests |
|---|---|---|---|
| P1 | **Planner destination-policy alignment.** The planner's special-use blocker (`netaddr.SpecialUse`) and the guard's destination table must be one decision. Make both call one function and add a table test that feeds the same fixtures to both. | Open item since M1-C; mandatory before operational use. | Agreement table; a range the guard blocks is never planned as runnable. |
| P2 | **Fixture harness.** A build-tagged package (`infraguard_fixtures`, never in release builds) that gives tests a guard pointed at loopback servers: DNS, TLS, HTTPS, with generated certificates. It uses the same unexported seams the M1-C tests use, exposed only under the tag. | Module tests in other packages cannot use `netguard`'s own test helpers. | A release build contains no fixture symbols; the tag cannot be set by config. |
| P3 | **TLS and HTTP outcome records.** `Handshake` and `Get` write an outcome audit record (version, cipher, verified, problem class, status code), as DNS and TCP already do. | LIMITATIONS: no outcome for a handshake or request; required before production, and needed by the modules' evidence. | Record present on success, failure, timeout, refusal; none carries a body or header value. |
| P4 | **Version-pinned handshake.** `HandshakeAt(ctx, h, addr, version)` sets min and max to one version, classifies the failure (accepted, protocol-version alert, other, cannot test), and shares every limit of `Handshake`. | `tls.protocols` cannot be built on a handshake that negotiates freely. | Fixtures: server accepting only 1.0, 1.2, 1.3; alert versus reset; version the build cannot offer. |
| P5 | **Trust store identification.** Record a digest of the roots used, not the word "system". | LIMITATIONS; certificate trust findings carry less confidence until it exists. | Digest changes with the bundle; two runs on one host agree. |
| P6 | **Single-run lock** per output directory and target set, or a clear refusal. | Cross-process budgets. | Second run is refused with a reason. |
| P7 | **Import rule for check packages**: they may import `engine`, `findings`, `netguard` (Handle and result types), `crypto/x509`, `encoding/*`, `strings` and the like; never `net`, `net/http`, `crypto/tls`, `os/exec`, `os`. Extend the existing source test. | ADR-0002 must hold for new code by test. | The test fails on a seeded violation. |
| P8 | **Registry and catalogue.** `checksFor` returns the real checks only for modules selected, only in a build that is explicitly allowed to (see 8). Planner catalogue per D-M2-1. | The shipped command still sends nothing until M2-E. | Planner, coverage and exit-code tests updated, none removed. |

## 4. Contract every check follows
- A check implements `engine.Check`: `Version`, `Operations(target)`, `Run(ctx, handle, target)`. Operations are listed so the
  guard issues the handle; an operation outside them is refused and fails the check (ADR-0011).
- States (FINDINGS-SCHEMA): PASS (ran fully, control met), FAIL (control violated, needs a finding), WARNING (needs
  judgement, needs a finding), UNKNOWN (ran, evidence cannot decide), ERROR (attempted, broke, with a reason), SKIPPED
  (never from a check), NOT_APPLICABLE only with a reason on the closed list. Timeouts, refusals, malformed or truncated
  answers are ERROR or UNKNOWN, never PASS and never NOT_APPLICABLE (N39).
- A check never claims more than it saw: partial data gives UNKNOWN with the reason.
- Findings: stable `Key` per control (never a time, address or rotating value); check ID and key form the fingerprint
  (v1). Severity is impact if true; confidence is independent (`high` directly observed, `medium` strong inference,
  `low` heuristic). A check whose key meaning changes takes a new check ID.
- Evidence uses the allowlisted types and fields only (section 9). Names, values and counts are bounded; bodies are never read.
- Every loop over externally supplied data is bounded by a named constant with a test at the bound.
- New NOT_APPLICABLE reasons need an ADR-0008 list change: `not_zone_apex`, `no_dkim_selectors_declared` (`no_mx` exists).
- Input text from the network (record data, header values, certificate fields) is data. It is never executed, formatted
  into a command, or logged unredacted.

## 5. M2-A: DNS (module `dns`; operations A, AAAA, CNAME, NS, SOA, CAA, DS, DNSKEY at the asset, CAA at its parents)
Budgets: at most 8 queries per name, served from the run's answer cache after the first (one query per name and type).

| Check | Mandatory | Behaviour | States |
|---|---|---|---|
| `dns.resolution` | yes | Query A and AAAA (the guard follows and bounds CNAME chains and pins addresses). | PASS: at least one address, all permitted. WARNING (`no-address`, low, high): name does not exist or has no address. FAIL (`dangling-cname`, medium, medium): an alias chain ends at a name that does not exist (a takeover candidate; verification text says so). ERROR: timeout, servfail, invalid or conflicting answer (CNAME with other data), chain over 8, destination blocked by policy (reason `blocked`, not a finding). |
| `dns.zone` | no | Query NS and SOA at the name. NS present means a zone apex. | NOT_APPLICABLE `not_zone_apex` when NS is absent. WARNING (`single-nameserver`, low, high) when fewer than two NS. WARNING (`soa-timers`, info, medium) for SOA refresh, retry, expire or minimum outside common ranges. PASS otherwise. Nameserver targets are not queried (not the asset). |
| `dns.caa` | no | Query CAA at the name and each parent (guard-permitted), apply the closest-set rule of RFC 8659. | PASS with an effective set. WARNING (`no-caa`, low, high) when no set exists up the tree. WARNING (`caa-unknown-critical`, low, medium) for an unknown tag with the critical flag. ERROR on a malformed record. |
| `dns.dnssec` | no | Query DNSKEY and DS. The resolver's AD bit is a claim, not validation. | PASS: DNSKEY and DS both present, and the evidence says validation was **not** performed locally. WARNING (`dnssec-not-enabled`, info, medium): neither. WARNING (`dnskey-without-ds`, medium, medium): signed without a delegation. UNKNOWN when the answers conflict. PASS is never reported as "validated". |

Tests: answer fixtures per state; truncated TCP fallback; case folding; 100-record cap; duplicate and conflicting CNAME;
CNAME loop; oversized TXT-like data; nxdomain versus nodata versus servfail; AD set with no DNSKEY; wildcard answers;
every query outside the operations list is refused and fails the check.

## 6. M2-B: email (module `email`; DNS MX and TXT at the asset, `_dmarc.<asset>`, declared DKIM selectors; no SMTP)
| Check | Behaviour | States |
|---|---|---|
| `email.mx` | MX at the name; null MX (`0 .`) is recognised. | NOT_APPLICABLE `no_mx` when none and no null MX. PASS (info evidence) when valid targets or a null MX. WARNING (`mx-target-is-ip`, low, high) when a target is not a name. ERROR on malformed data. Targets are not resolved (not the asset). |
| `email.spf` | TXT at the name; join multi-string records. | FAIL (`spf-multiple`, medium, high): more than one `v=spf1` record. FAIL (`spf-allow-all`, high, high): `+all`. FAIL (`spf-neutral-all`, medium, high): `?all`. FAIL (`spf-lookup-limit`, medium, medium): more than 10 mechanisms needing lookups in the visible record. WARNING (`spf-missing`, medium, medium): none. WARNING (`spf-ptr`, low, high): `ptr`. PASS: `-all` or `~all` with no above. UNKNOWN: unparseable. Nested `include` targets are not queried, so the lookup count is a lower bound and the evidence says so. |
| `email.dmarc` | TXT at `_dmarc.<name>`. | WARNING (`dmarc-missing`, medium, medium): none at the name. FAIL (`dmarc-multiple`, medium, high). WARNING (`dmarc-monitor-only`, low, high): `p=none`. WARNING (`dmarc-partial`, low, high): `pct` below 100. FAIL (`dmarc-invalid`, low, high): syntax. PASS: `p=quarantine` or `reject`. The organisational-domain fallback needs a name that is not the asset and is **not evaluated**; the evidence states it. |
| `email.dkim` | TXT at each declared selector name; parse the key. | NOT_APPLICABLE `no_dkim_selectors_declared`. FAIL (`dkim-missing`, medium, high) for a declared selector with no record. FAIL (`dkim-weak-key`, high, high): RSA under 1024 bits. WARNING (`dkim-short-key`, medium, high): 1024. INFO evidence only for a revoked key (`p=` empty). PASS: 2048 bits or more or an Ed25519 key. |

Tests: duplicate records, case, multi-string joins, 255-byte chunks, record over the DNS limit, `include` loops (not
followed), unicode and control characters, selector names with dots, mixed `v=` tags, `-all` followed by more terms,
malformed base64 and DER keys, TXT-only fixtures with no resolver answer for the wrong name, a selector not in the declared list is never queried.

## 7. M2-C: TLS (module `tls`; DNS A and AAAA, `tcp:443`, `tls`; first handshake needs P3, protocol probes need P4)
| Check | Mandatory | Behaviour | States |
|---|---|---|---|
| `tls.certificate` | yes | Handshake to up to 4 pinned addresses (verification explicit). Inspect the leaf and chain with `crypto/x509` on the received bytes only. | PASS: verified, name matches, valid, key and signature adequate. FAIL: `cert-expired` (high, high); `cert-not-yet-valid` (high, high); `cert-name-mismatch` (high, high); `cert-untrusted` (high, medium until P5, then high); `cert-self-signed` (medium, high); `cert-weak-signature` SHA-1 or MD5 (high, high); `cert-weak-key` RSA under 2048 or ECC under 256 (high, high). WARNING: `cert-expiring-soon` within 30 days (medium, high); `cert-lifetime-long` over 398 days for a leaf issued after 2020-09-01 (low, high); `cert-incomplete-chain` (medium, medium: the server sent no intermediates); `cert-differs-by-address` (info, high). ERROR: no connection (`unreachable`), handshake over 256 KiB, chain over 10, malformed certificate. Evidence: `certificate` (subject, issuer, validity, DNS names, serial, sha256) only. |
| `tls.protocols` | yes | `HandshakeAt` for 1.0, 1.1, 1.2, 1.3 against the **first** address only; at most 4 connections plus one retry each. | Per FINDINGS-SCHEMA: `accepted`, `rejected_by_server` (protocol-version alert), `inconclusive`, `client_cannot_test` (SSLv2/3 and ciphers this build cannot offer). FAIL `tls10-accepted` and `tls11-accepted` (medium, high). FAIL `no-modern-tls` (high, high): neither 1.2 nor 1.3 accepted. WARNING `tls13-not-supported` (low, high). UNKNOWN when any needed result is `inconclusive`. A failed handshake never proves a version disabled. Cipher-suite enumeration is out of scope and said to be. |

Tests: generated certificates (expired, future, self-signed, wrong name, SHA-1, 1024-bit RSA, long lifetime, missing intermediate, wildcard, IP SAN, 11-certificate chain, huge extension); servers that accept only one version; alert versus RST versus silence; handshake that never completes; one address failing among several; no data ever sent on an unverified connection (fixture counts bytes); budgets exhausted mid-check; a result after handle release is discarded (ADR-0011).

## 8. M2-D: HTTP (module `http`; DNS A and AAAA, `tcp:443`, `tls`, `http:GET`; needs P3)
`http.response` (mandatory) makes one `GET /` per check (first address), headers only, body unread, no redirect followed (AT-11).
`follow_redirects: true` stays rejected in M2.

| Control (finding key) | Rule | Severity, confidence |
|---|---|---|
| `response` | Status line and protocol recorded. 2xx or 3xx: PASS base. 4xx or 5xx: PASS (observed), with an info note. Connection or TLS failure: ERROR `unreachable` or `tls-failed`. | |
| `redirect-not-https` | A redirect to an `http://` URL. Redirects are reported, never followed; an out-of-scope `Location` host is recorded as evidence and not contacted. | medium, high |
| `hsts-missing` / `hsts-weak` / `hsts-no-subdomains` | `Strict-Transport-Security` absent; `max-age` under 15 552 000 s; no `includeSubDomains`. Only on an HTTPS response that verified. | medium,high / low,high / info,high |
| `csp-missing` / `csp-unsafe` / `csp-report-only` | No CSP; `unsafe-inline`, `unsafe-eval`, `*` or `data:` in script sources; only `Content-Security-Policy-Report-Only`. | low,high / medium,medium / info,high |
| `xcto-missing`, `framing-unprotected`, `referrer-policy-missing` | No `nosniff`; neither `frame-ancestors` nor `X-Frame-Options`; no `Referrer-Policy`. | low,high each |
| `disclosure-server-version`, `disclosure-powered-by`, `disclosure-debug` | `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via` or debug headers carrying a product and version. | low,medium (value shown only as a redacted, bounded field) |
| `cookie-no-secure` / `-no-httponly` / `-no-samesite` | From `Set-Cookie` **attributes and names only**; values are never captured. | medium,high / low,high / low,medium |

State: FAIL if any FAIL-class finding, WARNING if only judgement findings, PASS otherwise, never PASS after an ERROR.
Header-parsing rules: duplicate headers are joined only where HTTP permits; a header name with whitespace before the colon is **not**
treated as the named header (LIMITATIONS); names are compared case-insensitively; values over the bound are truncated and marked.
Tests: each control on and off; duplicate and conflicting headers; space before colon; obs-fold; huge header block (64 KiB bound); CRLF
injection attempts in values; `Set-Cookie` redaction; redirect chains to other hosts and `http://` (not followed, AT-11); a body sent
by the server is ignored and bytes read stay within bound; HTTP/1.0 and chunked responses; a response arriving after expiry is discarded.

## 9. Evidence and redaction
Existing allowlisted types suffice: `dns_record`, `http_header`, `cookie_attributes`, `certificate`, `tls_result`. P3 may add an
`http_response` type (status, protocol) and `tls_handshake` (version, cipher, verified, problem class) only with the same field
allowlist and a redaction test. Header values pass the existing secret-name and URL-query redaction; cookie values never leave the
process. Per-run and per-observation size bounds are unchanged (RESOURCE-LIMITS); a new externally influenced allocation adds a row there and a test.

## 10. Request limits and safety dependencies
Defaults from RESOURCE-LIMITS: concurrency 2; DNS 5 per second; TCP 2 per second and 1 per target; HTTP 2 per second and 1 per target; 30 connections and 10
requests per target per run; DNS 50 000 per run; operation 10 s; check 30 s; run 15 min. A target's worst case in M2: about 8 DNS queries per DNS name,
4 to 8 TLS connections, 1 HTTP request: far inside the limits. Every check depends on: authorization (`authz.Run`, scope, expiry, revocation),
the `Assessment` binding, the guard's destination policy and pinning, per-handle operation lists, the audit ledger, the supervisor's
deadlines, panic handling, concurrency slots and late-result discard, and the store's publication rules. None is modified, except for P3 and P4, which add to the guard.

## 11. Integration and gates (M2-E)
1. Modules are built and tested against loopback fixtures only (P2). The shipped `audit` command stays check-less: it still sends nothing, and the
   zero-packet test (`TestShippedAuditSendsNoPacket`) still passes.
2. **Wiring the real checks into the shipped command is a separate step needing the owner's explicit authorisation.** It changes decision D-1 (no traffic in
   the shipped build) and the zero-packet test: after wiring, a test must show traffic only to the configured resolver and the declared targets, and none
   to anything else, in the namespace harness, with a fixture network.
3. M1-Q is a gate before a usable preview release or any operational assessment: all M1 and M2 tests together, packet-level qualification of the wired
   command, longer fuzzing of the new parsers (SPF, DMARC, DKIM, CAA, headers, certificates), memory and disk bounds (N38), polling cost, and independent review.
4. Standard CI on every push; targeted qualification per module; full qualification at the integration gate only (qualification strategy proposal).

## 12. Order of work, each step reviewable on its own
M2-0 (P1 to P8) -> M2-A -> M2-B -> M2-C -> M2-D -> M2-E (integration, owner authorisation to wire) -> M1-Q. Per step: tests first and seen to fail,
targeted local tests, mutation entries for the invariants, standard CI, an independent review before the next step starts. P3 and P4 change the guard:
each gets its own red test, mutation coverage and review before any module relies on it.

## 13. Open questions
1. D-M2-1 to D-M2-6 above.
2. Is "no HTTPS" worth a finding, and if so, how does the config declare the expectation?
3. Severity and confidence defaults in sections 5 to 8 are proposals; the reviewer's calibration is wanted before fixtures are written.
4. Should `dns.dnssec` stay informational until local validation exists (the plan says yes)?
5. DMARC and DKIM org-domain fallback and nested SPF need names the guard does not permit; accept the stated limitation or extend the operations list (a contract change)?
6. TLS probes on the first address only: accept, or probe every address (more connections, more evidence)?
7. Cipher-suite enumeration and certificate transparency: out of M2?

## 14. Still open from earlier gates
Cross-process budgets (P6 is a mitigation, not a shared budget); M1-Q; IG items are all closed. Production NO-GO.

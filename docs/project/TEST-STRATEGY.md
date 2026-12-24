# Test strategy
Status: Accepted at M0 (2026-12-04).

**Implementation status:** tests exist for the layers below and run through `make test`
(`scripts/test.sh`) and `ci.yml`. In test code, every AT and N ID below is referenced
except AT-11 and N38; a reference is not a recorded pass. The scanner, gitleaks and
provider parsers have fuzz targets, run briefly so far. M1-Q has not run and no independent review is recorded.

**Rule:** automated tests never contact the internet or third parties. Inject resolver,
dialer, clock and filesystem faults; use local fixtures. Loopback test policy is
reachable only from test code; a test asserts the shipped binary blocks loopback.

| Layer | Covers |
|---|---|
| Unit | Canonicalisation, IP classes, config, states, coverage, exit precedence, redaction, fingerprints |
| Fuzz | Hostnames, IPs, YAML, DNS messages, certificate strings, scanner and provider output |
| Integration | Local DNS, TLS and HTTP fixtures |
| Adversarial | Rebinding, mixed answers, mapped/NAT64, redirect to metadata, environment, floods, slow peers, escape sequences, path races, disk full |
| Sandbox (M3+) | Hostile program against every ADR-0003 area |
| CLI | Built binary, every exit code, signals, injected panic |
| Static | `go vet`, race detector, `govulncheck`, network import rule |

"No traffic" claims use a recording dialer and resolver, plus packet capture in an
isolated namespace at M1-Q.

## Mandatory acceptance tests
| ID | Test | Gate |
|---|---|---|
| AT-01 | Empty scope: no target traffic | M1-B, M1-Q |
| AT-02 | Expired and revoked grants rejected | M1-B |
| AT-03 | Running operations stop on expiry, revocation or change | M1-B, M1-D |
| AT-04 | Discovered assets cannot become execution targets | M1-B |
| AT-05 | Zero, forged, closed or wrong-operation Handles rejected | M1-C |
| AT-06 | Concurrent runs cannot share authorization | M1-C |
| AT-07 | Mixed public/private answers blocked | M1-C |
| AT-08 | Changed DNS answers cannot alter pinned destinations | M1-C |
| AT-09 | IPv4-mapped IPv6 classified correctly | M1-C |
| AT-10 | Metadata endpoints blocked on every network | M1-C |
| AT-11 | Redirects cannot expand scope | M2 |
| AT-12 | Rate and request budgets hold with reuse attempts | M1-C |
| AT-13 | Parent directory replacement handled safely | M1-E |
| AT-14 | Symlinks, hard links, FIFOs, devices rejected | M1-A, M1-E |
| AT-15 | Concurrent writers cannot overwrite evidence | M1-E |
| AT-16 | Disk full yields incomplete status | M1-E |
| AT-17 | Seeded secrets absent from report, logs, stdout, stderr, errors | M1-A, M1-E |
| AT-18 | Killed run cannot appear complete | M1-E |
| AT-19 | Oversized and deeply nested YAML rejected | M1-A |
| AT-20 | Unknown modules and activities rejected | M1-A |
| AT-21 | Invalid config produces no traffic | M1-A, M1-Q |
| AT-22 | Cancellation stops outstanding operations | M1-D |
| AT-23 | UNKNOWN results cannot satisfy mandatory coverage | M1-D |
| AT-24 | Unsupported platform or missing feature refuses | M1-A |

AT-11 is gated at M2 because redirects do not exist before the HTTP check. The HTTP check
exists; no test labelled AT-11 does.

## Further negative tests
| ID | Test |
|---|---|
| N21 | Grant widened or document altered mid-run cancels |
| N22 | Fake clock steps back: run aborts |
| N26 | 101 records, 9 CNAMEs, loops, oversized and wrong-ID responses |
| N29 | No temporaries outside the run directory; cleanup on cancel |
| N30 | Each refused variable set; proxy variables have no effect |
| N35 | Unknown major schema and mixed fingerprint versions refused |
| N36 | Inventory states have no authorization effect: inventory-only `authorized` asset is never targeted; inventory `excluded`/`revoked` does not block; config exclusion does; editing inventory mid-run changes nothing |
| N37 | Expiry and revocation during an in-flight DNS query, connect, handshake and read: interrupted within 1 s, late results discarded |
| N38 | Aggregate peak memory and disk at maximum evidence, findings, report and audit load, measured and bounded |
| N39 | Errors, timeouts or injected output cannot produce NOT_APPLICABLE or satisfy a mandatory check |
| N40 | Every blocked cloud endpoint refused as resolver, from config and `resolv.conf`, including mapped form; no next-nameserver fallback |
| N41 | Wrong source, ID, question, type or class; unrelated owners; malformed and truncated replies yield no destination |
| N42 | Default port 53; explicit port honoured on UDP and TCP; 853, hostname and zone identifier refused |
| N43 | Resolver queries obey budgets and cancellation and are audited; failed audit sends nothing |

Each milestone records commands, versions, output, what was not tested and open findings.

## Per-stage testing from 2026-12-11 (M2 prerequisites)
Each stage runs: build and formatting; targeted unit and integration tests; targeted race
tests for affected concurrency, 3 to 5 repetitions where needed; new mutations and the
existing ones the change touches; release-boundary verification; the shipped-command
zero-packet test. The full mutation manifest, long repetitions, extended fuzzing, the
complete qualification workflow, hosted CI and the second architecture run at M1-Q and
other approved checkpoints. No test, mutation or script is removed. A stage reports what
it did not rerun as inherited evidence, never as passed on its candidate.

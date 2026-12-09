# Roadmap and gates
Status: Accepted at M0 (2026-12-04); not yet verified by implementation.

## M1 split
Order: **A, B, E, C, D, Q.** E comes before C because netguard must not send traffic
without an audit sink (S15).

| Gate | Deliverable | Depends | Acceptance (incl. negative tests) |
|---|---|---|---|
| M1-A | CLI skeleton with `version`, CI, platform probe, safe file reading, strict config, output sink and redaction, `validate`, `doctor` | M0 GO | AT-14 (inputs), 17 (errors), 19, 20, 21, 24; N30; config fixtures, N40 and N42 (config values); supported Go version and dependency maintenance verified; configuration fuzzing. No network code |
| M1-B | Canonicalisation, scope, grants, Snapshot, watcher, `plan` | A | AT-01-04; N21, N22, N36 |
| M1-E | Store, publication, audit, evidence, report schema, fingerprints | A, B | AT-13-18; N29, N35; crash-consistency and unsupported-filesystem behaviour |
| M1-C | netguard: DNS, policy, pinning, Handles, budgets | B, E | AT-05-10, 12; N26, N37, N40-N43; DNS parser and destination-policy adversarial tests; DNS library chosen |
| M1-D | Supervisor, deadlines, states, coverage, exit codes; watcher overhead and cancellation latency measured and integrated; limited module selection never reported as comprehensive | C, E | AT-03, 22, 23; N37, N39; all exit codes |
| M1-Q | Integration, packet-capture qualification, no new features | A-D | All M1 tests together; N38; independent review |

Each gate needs its own independent review before the next starts.

## Later
| M | Deliverable | Depends | Accept when |
|---|---|---|---|
| M2 | DNS, email, TLS, HTTP checks | M1-D (accepted); M1-Q is a gate before preview or operational assessment, not before development (2026-12-09 adjustment) | Fixtures per state; AT-11; first preview release only after M1-Q |
| M3-S | Sandbox mechanism chosen and qualified for offline and passive | M2 | ADR-0003 table passes; independent review |
| M3 | Passive adapters, inventory | M3-S | S14 and provider bounds |
| M4-S | Active network qualification | M3 | Address, port and packet-rate containment |
| M4 | Active and repository adapters | M4-S | Grant activity tests |
| M5 | Correlation, HTML | M2 | Injection tests |
| M6 | History, diff | M5 | Incomplete runs never reported as fixed |
| M7 / M8 / M9 | AWS / Kubernetes / Docker and host, independent | M6 | Least privilege published and tested; design first |
| M10 | Release qualification, signing, SBOM, audit anchoring, licences | shipped modules | External review |

**Every gate:** requirements, threat model update, code and tests, adversarial cases,
independent security review, evidence, limitations, owner GO/NO-GO.

# Phase 18 release acceptance matrix

All gates are mandatory for production acceptance. This matrix applies to the
proposed identity recorded in [the tracker](TRANSFORMATION-TRACKER.md).
Historical evidence remains attached to its original identity. No percentage
or local preparation status grants release approval.

| Gate | Required evidence | Current status |
|---|---|---|
| Canonical identity | Owner-approved commit, clean checkout, matching fingerprint | BLOCKED on owner approval |
| Functional correctness | Native build, vet, full unit, integration and synthetic end-to-end logs | NOT_RUN |
| Authorization | Scope, credentials, expiry, revocation and denied-traffic regression evidence | NOT_RUN |
| Native Linux amd64 | Complete mandatory qualification on native host | BLOCKED on environment and authorization |
| Native Linux arm64 | Complete mandatory qualification on native host | BLOCKED on environment and authorization |
| Race and regression | Full race suite, repeated storage and network tests | NOT_RUN |
| Fuzz | All registered targets, approved durations and retained results | NOT_RUN |
| Mutation | Full manifest with every mutation caught; no invalid or skipped cases | NOT_RUN |
| Network confinement | Independent packet evidence, denied paths, administrator review of deployed controls | BLOCKED on independent environment |
| Encrypted recovery | Rotation, historical reads, wrong-key, tamper, crash and restore evidence | NOT_RUN |
| Filesystem exhaustion | Real isolated bounded ext4 filesystem exhaustion and recovery | BLOCKED on approved environment |
| Dependencies | Pinned vulnerability database identity, scanner output and reviewed findings | NOT_RUN |
| SBOM and licenses | Candidate SBOM and independent dependency/license review | NOT_RUN |
| Publisher authenticity | Independently enrolled key, verified signatures and provenance review | BLOCKED on owner trust enrollment |
| Hosted qualification | Successful mandatory workflow on exact commit and both architectures | BLOCKED on separate dispatch authorization |
| SARIF ingestion | Controlled approved consumer accepts and rejects expected fixtures | BLOCKED on consumer authorization |
| Independent security review | Independent review, tracked findings and sign-off | BLOCKED on reviewer |
| Hardware durability | Approved power-loss protocol and recovery evidence | BLOCKED on hardware and operator |
| Performance | Native timing, CPU, RSS, allocations and correctness against approved budgets | NOT_RUN |
| Controlled pilot | Signed-off non-production pilot and stop-condition review | BLOCKED on preceding gates |
| Public release | Explicit owner authorization after all applicable gates | BLOCKED |

Use PASS only for reviewed evidence tied to the exact candidate. FAIL records
a demonstrated failure. BLOCKED records an unmet prerequisite. NOT_RUN records
an activity not attempted. Skips, missing results and incomplete campaigns
never satisfy a gate. A source change requires a new identity and appropriate
requalification. Preserve failed evidence.

The local runner reports automated activity separately and always leaves
independent acceptance blocked. Owners record external evidence and decisions
in a separately controlled acceptance record.

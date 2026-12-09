# M1-D acceptance request

> **Superseded: M1-D and the pre-M2 hardening were accepted on 2026-12-09; see `docs/MILESTONE-ACCEPTANCE-REGISTER.md`. The text below is historical.**
Date: 2026-12-09. Candidate: `39e53c12508dcb3ab7bd0af8ad9ea5629b9845f7` on `m1-d/supervisor` (pushed; later commits are documents only).
**Recommendation: do not accept yet. R1 and R1b remediation is on `m1-d-r1/remediation` (code `fe5a729`; `docs/M1-D-R1-CLOSURE.md`); it needs CI on both architectures and re-review.** M1-D is PENDING and production is NO-GO.

## Blocks acceptance
| Item | State | Needs |
|---|---|---|
| Branch pushed | Yes (owner authorised 2026-12-09) | None |
| CI on amd64 and arm64, including the two new mandatory steps | PASSED: ci 48239897767, qualify 48239997161, both architectures, 96/96 mutations, new steps ran | Reviewer check of the evidence |
| Independent review | NOT DONE | Reviewer; package to follow |
| Fixed shipped-command claims | Stated in `M1-D-REPORT.md` | Reviewer check |

## Open conditions carried
IG-M1C-F01 before M2. Planner destination alignment before operational assessment.
Trust store identification, TLS and HTTP outcome records, per-process budgets: see
`LIMITATIONS.md` and the M1-C register.

## Owner decisions on record
D-1 to D-4 (2026-12-08); linking `netguard` into the command, step 5 (2026-12-08).
No release, merge or assessment is authorised.

## Final request (2026-12-09)
Code candidate `fe5a729`; pushed head `847065b` (docs only above the code). Evidence, with its limits:
- Standard `ci`, amd64 and arm64, on `847065b`: passed (package-level; logs supplied as pasted text, no run ID).
- Local on `fe5a729`: full `-race` pass; 108/108 mutations; targeted regression on amd64 (18 named tests).
- Independent R1b source review: PASS.
- **Not done:** full hosted `qualify` on `fe5a729` (waived by the reviewer; the earlier full qualification of
  `39e53c1` stays attributed to `39e53c1`); per-test native arm64 run (owner accepted the arm64 `ci` pass instead).
- Conditions before M2: IG-M1C-F01, IG-M1D-F05. Before operational assessment: planner alignment.
Recommendation: M1-D may be accepted on this evidence only if the reviewer and owner accept the two
omissions above. Production NO-GO.

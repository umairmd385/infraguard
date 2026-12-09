# M1-D acceptance request
Date: 2026-12-09. Candidate: the head of `m1-d/supervisor` once pushed; today it is local.
**Recommendation: do not accept yet.** M1-D is PENDING and production is NO-GO.

## Blocks acceptance
| Item | State | Needs |
|---|---|---|
| Branch pushed | No | Owner authorisation |
| CI on amd64 and arm64, including the two new mandatory steps | NOT RUN | Push, then manual start of `qualify` |
| Independent review | NOT DONE | Reviewer; package to follow |
| Fixed shipped-command claims | Stated in `M1-D-REPORT.md` | Reviewer check |

## Open conditions carried
IG-M1C-F01 before M2. Planner destination alignment before operational assessment.
Trust store identification, TLS and HTTP outcome records, per-process budgets: see
`LIMITATIONS.md` and the M1-C register.

## Owner decisions on record
D-1 to D-4 (2026-12-08); linking `netguard` into the command, step 5 (2026-12-08).
No release, merge or assessment is authorised.

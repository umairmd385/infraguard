# Final acceptance record: M1-D and pre-M2 hardening

> **Decided 2026-12-09: M1-D and pre-M2 hardening accepted; M2 development authorised; M1-Q deferred to the integration gate. The "decision requested" section is answered; see the register.**
Date: 2026-12-09. Status: **for the owner's and reviewer's final decision. Not an acceptance by itself.**
M2 not started. Production NO-GO.

## Candidate
- Code: `a5fb7da0d19f53179074b8cfde7245f56d2d87bc` (branch `pre-m2/hardening`).
- Pushed and CI-tested head: `d7a9b9a8d620183f312b9478b271d67ced9fea97` (documents only above the code).
- Chain: `39e53c1` (M1-D, full dual-architecture qualification) -> `fe5a729` (R1b) -> `2ffcb66` -> `a5fb7da`.

## Remote CI on d7a9b9a (standard `ci`, not `qualify`)
Source: the two job logs were supplied by the owner as pasted text. **No workflow run ID was supplied**, and no
raw files or run metadata; the job logs do not contain it. This record is a transcription of the facts in them.
| Job | Runner | Result |
|---|---|---|
| `verify (ubuntu-24.04)` | ubuntu-24.04, go1.27.4 linux/amd64, 2026-12-09 13:03-13:23 UTC | all steps passed |
| `verify (ubuntu-24.04-arm)` | ubuntu-24.04-arm, go1.27.4 linux/arm64, 2026-12-09 13:03-13:27 UTC | all steps passed |
Both fetched `d7a9b9a8d620183f312b9478b271d67ced9fea97` (confirmed by `git log -1`) and ran: `go mod verify`, `gofmt`,
`go mod tidy -diff`, `go vet`, `go build`; `go test -race -count=1 -timeout 40m ./...` with all 15 packages `ok`
(`internal/findings` 933.9 s amd64, 1195.1 s arm64); darwin/arm64 and windows/amd64 cross-builds; `FuzzParse` 60 s and
`FuzzCanonical` 30 s PASS; `govulncheck` v1.10.0 "No vulnerabilities found".
Limits: package-level results only, so skipped tests are not visible; the run ID is not recorded; the logs are not
authenticated files. This CI does **not** authenticate the earlier M1-D CI result on `847065b`, which stays recorded as
reported but not independently authenticated.

## Evidence by candidate (attribution preserved)
| Candidate | Evidence |
|---|---|
| `39e53c1` | full dual-architecture hosted qualification (ci 48239897767, qualify 48239997161), digests in `evidence/previous-39e53c1` |
| `847065b` | standard ci, both architectures, reported (pasted logs, no run ID) |
| `fe5a729` | local full `-race`, 108/108 mutations, amd64 targeted regression, independent source review PASS |
| `2ffcb66` | local full `-race`, 112/112 mutations |
| `a5fb7da` | local targeted `-race` (4 packages), amd64 targeted regression (18 tests), 21 selected mutations caught |
| `d7a9b9a` | standard ci on both architectures (above) |
The catalogue holds 115 mutations; not all were run against the final candidate. The full hosted `qualify` workflow was
not run for `fe5a729` or later (waived by the reviewer). The per-test native arm64 run was not done (owner accepted the arm64 ci pass).

## Findings
All four M1-D review findings, R1-01, R1-02, IG-M1C-F01 and IG-M1D-F05: closed by the independent reviewer (IG-M1C-F01 and
IG-M1D-F05 in the pre-M2 R2 review). The store contract change (`!= "aborted"`) was approved.

## Still open
Planner destination-policy alignment (before operational assessment). TLS and HTTP outcome auditing, trust store
identification, cross-process resource budgets (before production). M1-Q extended qualification. The unauthenticated
M1-D CI claim and missing run IDs (a run ID for `d7a9b9a` would close the gap for this candidate).

## Decision requested
Owner and reviewer: accept M1-D and the pre-M2 hardening on this evidence, and decide whether M2 may start.

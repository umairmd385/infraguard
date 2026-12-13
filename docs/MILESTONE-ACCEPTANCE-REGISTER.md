# Milestone acceptance register

## Current status (supersedes every earlier "pending" or "not accepted" line below; 2026-12-09)
| Milestone | Status | Basis |
|---|---|---|
| M0 design | Accepted | owner, 2026-12-04 |
| M1-A, M1-B, M1-E | Accepted | independent review and owner decisions recorded below |
| M1-C network guard | Accepted (owner, 2026-12-08); IG-M1C-F01 closed | pre-M2 R2 review |
| M1-D assessment supervisor | **Accepted** (independent review, 2026-12-09), code `a5fb7da` | final acceptance; CI of the documentation successor `d7a9b9a` on both architectures is owner-reported (job logs pasted, **no workflow run ID, no raw files**; not independently authenticated remote CI) |
| Pre-M2 hardening | **Accepted**; IG-M1D-F05 closed | pre-M2 R2 review |
| M2 native modules | Design, implementation and isolated fixture testing **authorised**; plan submitted (`docs/M2-IMPLEMENTATION-PLAN.md`); no module implemented | owner and reviewer, 2026-12-09 |
| M1-Q | Deferred: mandatory before a usable preview release or any operational assessment | sequencing adjustment, 2026-12-09 |
| Production | **NO-GO** | |
Findings closed: IG-M1D-F01 to F05, IG-M1D-R1-01, IG-M1D-R1-02, IG-M1C-F01. Not authorised without separate approval: merging PRs, releasing,
running external scanners, assessing real infrastructure, wiring real checks into the shipped command. Open for later gates: planner destination
alignment (M2-0 step P1), TLS and HTTP outcome auditing (P3), trust store identification (P5), cross-process budgets (P6, M1-Q).
Evidence attribution stays with each original commit; the full hosted `qualify` workflow ran only for `39e53c1`.

This register exists because the per-milestone self-verification reports
(`docs/M1-A-R1-REPORT.md`, `docs/M1-B-R1-REPORT.md`, `docs/M1-E-REPORT.md`)
each say "not accepted" or "awaiting independent review" in their own
header, even for milestones a later independent review and owner decision
did in fact accept. Those reports are preserved unedited as a historical
record of the author's state *at the time they were written* — this
register is the single place that records what was actually decided
afterward, and distinguishes a reviewer's recommendation from the owner's
own explicit acceptance.

Source for every entry below is `docs/M0-REVIEW-TRACKER.md`, the only
document in this repository recording owner decisions as they happened. No
date, commit or approval is stated here that is not already in that file;
where the tracker does not state one, this register marks it **pending
confirmation** rather than inventing it.

## M0 — design

**Status: GO, design approved.**

- Design-level closure (`M0-B01`–`M0-B07` closed at design level; H01–H14
  accepted at design level). Design closure is explicitly **not**
  implementation correctness — the tracker states "all acceptance tests
  remain mandatory."
- Owner confirmation: tracker records "the owner **explicitly confirmed**
  M0 approval, including O-1 to O-9... ADR-0012 is approved," dated
  2026-12-04 in the tracker's own section heading.
- Authorized by this acceptance: M1-A.

## M1-A — implementation

**Status: accepted within its implementation scope**, per
`docs/M0-REVIEW-TRACKER.md` ("M1-A closure"):

- Baseline `43145d9`, verified code `cb0ae32`, report `6ab6e62`.
- Findings: B01 closed; B02 closed within documented filesystem
  assumptions; H01, H03 closed; H02 accepted with measured resource
  limitations; H04 closed for M1-A configuration validation; M01 accepted
  with residual redaction limitations; M02, M04 accepted; M03 deferred to
  M1-E; E01 correction accepted, CI remains unverified.
- Caveat the tracker itself states: the reviewer verified the archive
  checksum and all 131 manifest entries and inspected relevant source, but
  **did not rerun the Go tests**; arm64, macOS, Windows, old kernels and
  unqualified filesystem types were not runtime-qualified at that point.
- `docs/M1-A-R1-REPORT.md`'s own header ("M1-A is not accepted; awaiting
  focused independent closure") reflects the author's self-verification
  *before* the above tracker entry — superseded by it, not contradicting
  it. Both documents are kept; this register is what resolves which one is
  current.
- Authorized by this acceptance: M1-B.

## M1-B — implementation

**Status: accepted**, per `docs/M0-REVIEW-TRACKER.md` ("M1-B acceptance"):

- **M1-B accepted at verified commit `903d452`.**
- Owner approved ADR-0013 and gave conditional acceptance on two named
  items, both the tracker states were met: copied `Run` values share one
  lifecycle, and `validate`/`plan` release output only after a final
  check.
- Verification the tracker records: unit, race, vet, and "29 authorization
  plus 9 M1-A mutations passed."
- Findings: B01, M01 closed; B02 closed after copy tests; H01 closed after
  the CLI final check; H02 accepted, qualification deferred to M1-D; M02
  accepted, report enforcement deferred to M1-D/M2; E01 CI remains
  unverified; E02 sanitization required before public release.
- `docs/M1-B-R1-REPORT.md`'s own header ("M1-B is not accepted: awaiting
  focused independent closure") again reflects the pre-acceptance
  self-verification snapshot — superseded, not contradicted.
- M1-B is accepted within its reviewed implementation scope.
  Authorization to implement subsequent milestones is recorded separately
  through explicit owner decisions: the tracker states M1-E, M1-C, M1-D,
  M1-Q and later were explicitly **not** authorised at that point. (This
  wording deliberately avoids conflating "M1-B is accepted" with "the next
  milestone is authorised" — acceptance of one milestone and authorization
  to implement the next are different decisions, and M1-E implementation
  did subsequently take place under a later, separate authorization.)

## M1-E-R1 — implementation

**Status: SUPERSEDED by M1-E-R2 below.** (Qualification evidence in this
section is historical: it describes `4334ab1`, not the current candidate.)

- **Note on the qualified-code vs. documentation commit distinction an
  independent review asked to be made explicit**: the qualification run
  cited below tested `4334ab1`, the code candidate. `9ecb1cb`, cited as
  "final" in an earlier revision of this section, added only this
  register's own prose on top of `4334ab1` — no source, test or workflow
  changes. The two should never have been conflated as one "final
  candidate"; `4334ab1` was, and remains, the actual qualified code for
  everything described below it.
- **Qualification candidate: `4334ab1`**, `remediation/m1-e-r1`, PR
  #1 (draft). This candidate includes a merge of `origin/main`
  (`2d615b1`, resolving the `qualify.yml` add/add conflict — see below),
  the authz watcher-test race fix (`7f6d18e`), and the 8-mutation
  catalogue (`4334ab1`).
- **Full qualification run, both architectures, green**:
  [run 47639203086](https://github.com/umairmd385/infraguard/actions/runs/47639203086)
  (`ubuntu-24.04` 25m15s, `ubuntu-24.04-arm` 27m16s). Covers: build/vet,
  `-race` unit suite; repeated storage/authorization tests
  (`-count=20 -race`); opt-in real-filesystem, crash-kill and
  cross-process qualification; pinned `govulncheck`; mutation
  qualification (8/8 `CAUGHT`); all 6 full fuzz campaigns; qualification
  evidence preserved as a CI artifact.
- **ext4 confirmed**, not inferred: `.github/workflows/qualify.yml`'s
  `findmnt -o FSTYPE` check against a dedicated `TMPDIR` passed on both
  runners in the run above (`INFRAGUARD_QUALIFIED_FSTYPE: ext4` in the
  job logs).
- **Mutation qualification**: 8 mutations, all `CAUGHT` on real Linux —
  M1E-H02-DEPTH, M1E-H02-TOKENS, M1E-H02-DUPDETECT, M1E-H03-BYTEBUDGET,
  M1E-H04-AUDITHEAD, M1E-B02-CANCELGUARD, M1E-B01-FIELDALLOWLIST,
  M1E-B03-COMMITPOINT. This is an initial catalogue, not full coverage of
  every M1-A/M1-B/M1-E invariant (B02's original fail-closed check beyond
  the cancellation exception, H01, M01 beyond the ext4 check itself, and
  M02/M03 beyond what the full suite's own real-filesystem/cross-process
  steps already exercise are not separately mutation-tested).
- **JSON recursion DoS (M1E-H02) closed**: see
  `docs/DEFECT-JSON-RECURSION-DOS.md` — both mutations it previously
  flagged as open coverage gaps are now `CAUGHT` via deterministic
  boundary tests (`TestDuplicateKeyDepthBoundary`,
  `TestDuplicateKeyTokenBudgetBoundary`), not the timeout-based test that
  could not isolate them.
- **Authorization lifecycle hang investigated and closed**: a real,
  rare (1-in-~300) hang in `internal/authz`'s
  `TestWatchCancelsAndNeverSleepsPastExpiry`, found during this
  milestone's qualification, was reproduced in isolation
  ([run 47638170545](https://github.com/umairmd385/infraguard/actions/runs/47638170545)),
  root-caused to a test-synchronization gap (the test advanced its fake
  clock right after sending a tick, with no guarantee the watcher's
  `Check()` for that tick had finished reading it, occasionally racing
  it into seeing an already-expired clock mid-flight), and fixed in
  `7f6d18e`. **Disposition: test-only defect; production authorization
  behavior is unaffected** — the watcher ending the run on what it reads
  as an expired clock is the correct, intended security behavior, not a
  bug. Verified with 3000 repeated repetitions, zero failures
  ([run 47638708159](https://github.com/umairmd385/infraguard/actions/runs/47638708159)),
  and confirmed again inside the full qualification run above.
- **`qualify.yml` / `main` integration conflict resolved**: `main`'s only
  divergent commit (`d851bb1`) was byte-identical to `e7ec037`, the very
  first version of this file on this branch, before any of this
  session's fixes; `remediation/m1-e-r1`'s version is a strict superset,
  so nothing from `main` needed preserving beyond what was already
  improved here. Resolved with a normal, history-preserving merge
  (`2d615b1`), not a rebase.
- No independent-review archives from earlier InfraGuard development
  cycles exist on this machine (confirmed via a full filesystem search);
  historical mutation-count claims from earlier milestones remain
  self-reported, not independently recoverable here.
- **This register does not and cannot grant acceptance.** M1-E-R1 remains
  pending independent review and explicit owner acceptance, exactly as
  the restrictions already in force for this branch require (PR #1 stays
  a draft; it is not to be merged; M1-C is not to be started).

## M1-E-R2 — focused remediation

**Status: PENDING. Not accepted.**

An independent source-level review of candidate `4334ab1` found two
blocking defects passing CI and mutation testing had not caught, plus five
secondary findings. This section records their disposition.

### Blocking findings

- **B01-R2 — evidence sanitization bypass.** `Evidence.Verify` exempted
  truncated evidence from its general sanitization re-check entirely;
  `Truncated` is caller-writable, so a hand-built record claiming
  truncation, with a matching digest, skipped sanitization regardless of
  actual content. **Fixed**: `Verify`'s exemption is removed entirely.
  *Correction (2026-12-07):* this entry first said `NewEvidence` re-cleans
  after truncating. Commit `0bdb5d9` removed that step, so legitimate
  truncated evidence could be refused (C-1). It is restored in a bounded
  form; see "M1-E-R2 closure follow-up". Regression: the unsafe-truncated case added to
  `TestPolicyInvalidButCorrectlyHashedEvidenceFailsVerify`. Mutation:
  `M1E-B01-R2-SANITIZATION`.
- **B02-R2 — JSON validation fails open on resource exhaustion.**
  `duplicateOrAliasedKey` aborting on its depth/token budget was treated
  by `Decode` as "no duplicate found," falling through to
  `json.Unmarshal`'s silent last-write-wins handling — resource
  exhaustion was being read as successful validation. The qualification
  suite's own documented largest legitimate report (`maxChecks` = 30,000
  checks, ~15.8 MB) already exceeded the original 20,000-token budget,
  so simply failing closed on exhaustion without raising it would have
  broken that report. **Fixed**: `duplicateOrAliasedKey` now returns an
  explicit `incomplete` outcome, which `Decode` rejects exactly like an
  actual duplicate; `maxWalkTokens` raised from 20,000 to 4,000,000,
  derived from and documented against the 30,000-check/2,000-finding
  report (see `docs/DEFECT-JSON-RECURSION-DOS.md`). Regression:
  `TestDecodeFailsClosedOnValidationBudgetExhaustion` (fails closed) and
  `TestDecodeAcceptsMaximumSizedLegitimateReport` (end-to-end
  compatibility with the maximum documented report size). Mutation:
  `M1E-B02-R2-FAILCLOSED`.

### Secondary findings

- **R2-H01 — cancellation cutoff precision.** Reviewed: `Publish`'s
  pre-announcement check and the durable `report-publishing` append are
  two separate statements, not one atomic operation, so a cancellation
  landing in the narrow window between them would not be caught by this
  check. Not fixed: closing this fully would require restructuring how
  cancellation interacts with `r.mu` well beyond this check's scope, for
  a window on the order of nanoseconds. Documented here as a known,
  accepted limitation rather than fixed with a disproportionate,
  untested concurrency change.
- **R2-H02 — partial-write disk accounting.** Reviewed; not independently
  re-verified beyond R2-H03 and the existing reservation/budget
  regression tests below M1-E-R1. No source change made.
- **R2-H03 — evidence writes after cancellation.** `AddEvidence`'s
  fail-closed switch checked `r.closed`, `r.published` and `r.err`, but
  not `r.ctx.Err()` — `Audit` already checked all four. An already
  -cancelled run (cancelled via its parent context, which does not
  necessarily set `r.err`) could still accept ordinary evidence writes.
  **Fixed**: added the same `r.ctx.Err()` case `Audit` already has.
  Regression: `TestAddEvidenceRefusesAfterCancellation`.
- **R2-M01 — audit lifecycle between announcement and completion.**
  Investigated, **not reproducible**: `Publish` holds `r.mu.Lock()` for
  its entire body, from the pre-announcement check through `run-end`, so
  no scheduling window exists for a concurrent `Audit` call to interleave
  between the announcement and run-end records — the mutex already fully
  serializes this. No source change made.
- **R2-M02 — omission counter overflow.** `r.omitted` is a plain `int`
  (64-bit on this project's exclusively amd64/arm64 targets), incremented
  without bound once the evidence limit is reached; overflowing it would
  need roughly 9.2×10^18 calls, far beyond any realistic resource budget.
  **Hardened anyway** with a cheap, low-risk saturating increment
  (`if r.omitted < math.MaxInt`), since the fix costs almost nothing even
  though the practical risk is negligible.
- **R2-M03 — documentation accuracy.** Fixed: the qualified-code vs.
  documentation-commit distinction is now explicit in the M1-E-R1 section
  above; `docs/DEFECT-JSON-RECURSION-DOS.md`'s superseded "known coverage
  gap" section (describing the depth/token mutations as open, when they
  had already been closed by a different mechanism than it proposed) is
  corrected, and the B02-R2 fix is documented there too.

### This register does not and cannot grant acceptance

M1-E-R2 remains pending independent review and explicit owner acceptance.
PR #1 stays a draft; it is not to be merged; M1-C is not to be started.

## M1-E-R2 closure follow-up (2026-12-07)

**Status: PENDING. Not accepted.** Details: `docs/M1-E-R2-CLOSURE.md`.

- **C-1** truncated evidence refused: fixed (bounded re-clean; construction now
  applies `Verify`).
- **C-2** inaccurate register entry and comments: corrected.
- **C-3** `Publish` could write a report that `Decode` rejects (unbounded
  reference count against the token budget): fixed by decoding before writing.
- R2-H02, R2-M01, R2-M02, R2-H01: now have deterministic tests; dispositions
  still need independent review and owner acceptance.

## M1-E-R2 owner acceptance (2026-12-07)

**Status: ACCEPTED by the owner. M1-C authorised.** This supersedes the PENDING statuses
and the "M1-C is not to be started" restriction above.

- Owner decision, given in the working session: "Accept, start M1-C".
- Accepted code: `6261e90` (documents only up to `275e859`).
- Open when accepted, as put to the owner just before the decision; none is claimed as done:
  CI result for `6261e90` not recorded; `qualify.yml` not run (arm64 unqualified);
  no independent review of the IG-R2-01 to 03 fixes recorded.
- Limitations put to the owner with the decision and carried forward: the cancellation
  window (R2-H01) and uncounted short-write bytes (R2-H02).
- Not covered by this decision: merging PR #1, which stays a draft.

## M1-C step 0 approval (2026-12-07)

Owner decision: "Approve all", for ADR-0014 and destination changes D-1 to D-4. Step 1
authorised. M1-C itself is not accepted.

## M1-C step 2 authorisation (2026-12-07)

Owner decision: "Start step 2". Step 1 was reported to the owner as committed; no
acceptance of M1-C or of any step is recorded.

## M1-C step 3 authorisation (2026-12-07)

Owner decision: "Start step 3". No acceptance of M1-C or of any step is recorded.

## M1-C step 4 authorisation (2026-12-07)

Owner decision: "Start step 4". No acceptance of M1-C or of any step is recorded.

## M1-C step 5 authorisation (2026-12-07)

Owner decision: "Start step 5". No acceptance of M1-C or of any step is recorded.

## M1-C step 6 authorisation (2026-12-07)

Owner decision: "Start step 6". **M1-C status: PENDING. Not accepted.** Evidence:
`docs/M1-C-REPORT.md`.

## M1-C final qualification (2026-12-07)

Candidate `79ce787`, qualified locally on linux/amd64. CI, arm64 and independent review:
NOT RUN. **M1-C status: PENDING. Not accepted.** See `docs/M1-C-ACCEPTANCE-REQUEST.md`.

## M1-C independent review and M1-C-R1 (2026-12-08)

An independent review of `79ce787`, supplied by the owner, held M1-C with findings
IG-M1C-IR-01 to 06. Remediation candidate `f6cf0f9`, qualified locally on linux/amd64.
CI and arm64: NOT RUN. **M1-C status: PENDING. Not accepted.** See `docs/M1-C-R1-CLOSURE.md`.

## M1-C re-review and final corrections (2026-12-08)

The re-review of `f6cf0f9`, supplied by the owner, raised IG-M1C-R1-01 to 03. Final
candidate `e261a8f`, focused local checks only; full qualification on both architectures is
to run in CI. CI and arm64: NOT RUN. **M1-C status: PENDING. Not accepted.**

## M1-D start (2026-12-08)

Owner decision: start M1-D on a separate branch while M1-C qualification runs, and merge it
later. This lifts the earlier hold on beginning M1-D only. **M1-C: PENDING. M1-D: not
accepted.** Plan: `docs/superpowers/plans/2026-12-08-m1d-supervisor-plan.md`.

## M1-D decisions (2026-12-08)

Owner decision: "Approve all four": D-1 no network traffic in M1-D; D-2 narrow
`Guard.AddEvidence` and `Guard.Publish`; D-3 no `audit --activity`; D-4 `audit` refuses an
unusable report directory. Step 2 authorised. No acceptance is recorded.

## M1-D step 3 authorisation (2026-12-08)

Owner decision: "Start step 3". No acceptance of M1-D or of any step is recorded.

## How to keep this current

When the owner records a new acceptance decision (in a form equivalent to
the "M1-B acceptance" tracker entry above), add an entry to this register
naming the exact verified commit and the findings disposition, and update
this file's milestone status. Do not infer acceptance from a self-report's
own tone, from CI passing, or from this agent's own verification — only
from an explicit owner decision.

## M1-C CI qualification (2026-12-08)

`a45c846`: `ci` and `qualify` passed on amd64 and arm64
(runs 48028662122 and 48033565502). **M1-C status: PENDING. Not accepted.**

## M1-C final independent review (2026-12-08)

Reviewer recommends GO for implementation-level acceptance of `a45c846`, with IG-M1C-F01
(low) to be resolved before M2. Owner acceptance has **not** been given.
**M1-C status: PENDING. Not accepted.** Production NO-GO.

## M1-C acceptance (2026-12-08)

**M1-C status: ACCEPTED by the owner** ("Accept M1-C"), at implementation level. This
supersedes the PENDING statuses above.

- Qualified code candidate: `a45c8461725979ed94f8737e7f70449ad5377ea4`. Later commits on
  `m1-c/network-guard` change documents only and were not separately qualified.
- Condition: IG-M1C-F01 (low, audit accounting) resolved before M2 networking integration.
- M1-D steps 1 to 3 may resume on `m1-d/supervisor`, reviewed first against this baseline.
- Not authorised: merging PR #1, linking networking into the shipped command, external
  scanners, assessment of real infrastructure. **Production: NO-GO.**

## M1-D step 5 authorisation (2026-12-08)

Owner decision: "Start step 5", given after being told that this step links the network
guard into the shipped command and that this needs the owner's authorisation. It covers
that linking on `m1-d/supervisor` only: no traffic, no merge, no release. **M1-D status:
not accepted. Production: NO-GO.**

## M1-D CI result (2026-12-09)

`ci` run 48239897767 and `qualify` run 48239997161 passed on `39e53c1` on amd64 and arm64;
96 of 96 mutations caught; `notraffic` and `shutdown` ran. Evidence digests:
amd64 sha256:f059112d…79d4a1, arm64 sha256:99487c28…22eda3f. **M1-D status: PENDING. Not
accepted; awaiting independent review.** IG-M1C-F01 remains mandatory before M2. Production:
NO-GO.

## M1-D independent review and R1 remediation (2026-12-09)
Independent review: evidence and CI accepted as valid for `39e53c1`; M1-D HOLD, four findings
(IG-M1D-F01 to F04). Owner relayed authorisation for R1 remediation only. Remediation is on the
local branch `m1-d-r1/remediation`, not pushed; see `docs/M1-D-R1-CLOSURE.md`.
**M1-D status: PENDING. Not accepted.** IG-M1C-F01 remains a gate before M2; planner alignment
before operational assessment. Production: NO-GO.

## M1-D R1b (2026-12-09)
Re-review of `34cb523`: store contract change approved; two further blockers (R1-01 asynchronous
cancellation forwarding, R1-02 watcher race). Corrected on `m1-d-r1/remediation`, code `fe5a729`:
108/108 mutations, local full `-race` pass. Not pushed, no CI. **M1-D status: PENDING. Not
accepted.** IG-M1C-F01 before M2. Production: NO-GO.

## M1-D R1b review outcome and push (2026-12-09)
Independent R1b review: PASS for the current CLI path; all four original findings and both R1
findings accepted as resolved; store contract change and partial-write accounting approved. Push
for CI authorised after the repository was made private (confirmed: anonymous API request
returns 404). `m1-d-r1/remediation` pushed at `847065b` (code `fe5a729`). No PR, no merge.
**New condition, IG-M1D-F05 (medium, before M2):** `netguard.OpenIn(ctx, run, root)` relies on
the caller passing a context derived from `run.Context()`. The CLI does. Make the relationship
hold by construction, or check both authorization and assessment cancellation at the boundaries,
and add a negative test. Not a bypass of the shipped CLI.
Gates before M2: IG-M1C-F01 and IG-M1D-F05. Planner alignment before operational assessment.
**M1-D status: PENDING, awaiting CI and qualify on both architectures.** Production: NO-GO.

## Revised acceptance strategy and waiver (2026-12-09)
The independent reviewer revised the qualification strategy and **waived the repeat of the full
GitHub-hosted `qualify` workflow for this M1-D candidate** (code `fe5a729`). It was **not run** on
`fe5a729`. The earlier full dual-architecture qualification of `39e53c1` (ci 48239897767, qualify
48239997161) stays attributed to `39e53c1`; it is not a qualification of `fe5a729`.
Required instead: standard `ci` on the pushed commit `847065b` (both architectures); targeted native arm64
regression of the remediation; the independent R1b source review (PASS); local full `-race` and
108/108 mutations on `fe5a729` (local runs). Proposal for the long-term strategy:
`docs/QUALIFICATION-STRATEGY-PROPOSAL.md` (branch `qualification/targeted-regression`).

## Standard CI on 847065b (recorded 2026-12-09)
Job logs for `verify (ubuntu-24.04)` and `verify (ubuntu-24.04-arm)` were supplied by the owner as
pasted text (run ID not given; raw files not yet collected). Both show: checkout of
`847065b4619758db6fe02ca283bbabf69342919f`, Go 1.27.4 (linux/amd64 and linux/arm64), `go mod verify`,
`gofmt`, `go mod tidy -diff`, `go vet`, `go build`, `go test -race -count=1 ./...` with all 15 packages
`ok` (internal/findings 1143 s amd64, 1190 s arm64), darwin/arm64 and windows/amd64 cross-builds, both fuzz
targets PASS, `govulncheck`: No vulnerabilities found. Package-level results only: they do not show
individual test names. This is standard CI, not `qualify`. Targeted native arm64 per-test regression
(`scripts/qualification/targeted-regression.sh fe5a729`): amd64 run done locally; arm64 run NOT done.

## Owner decision on arm64 evidence (2026-12-09)
Owner decision: "Accept ci arm64 pass". The per-test native arm64 run of
`scripts/qualification/targeted-regression.sh` was **not performed**; the arm64 `ci` job (whole suite under
`-race`, package-level results) is accepted in its place. The amd64 targeted run was done locally.
Full hosted `qualify` on `fe5a729`: not run (waived by the reviewer). **M1-D status: PENDING final
independent acceptance.** IG-M1C-F01 and IG-M1D-F05 before M2. Production: NO-GO.

## Pre-M2 hardening (2026-12-09)
Owner decision: "Start pre-M2 fixes". IG-M1C-F01 and IG-M1D-F05 are corrected on the local branch
`pre-m2/hardening` (code `2ffcb66`); see `docs/PRE-M2-HARDENING-CLOSURE.md`. Local only: 112/112 mutations,
one full `-race` pass. **Not pushed, no CI, no independent review, so both items stay open until the
reviewer closes them.** M2 not started. M1-D status: PENDING. Production: NO-GO.

## Pre-M2 review outcome and second round (2026-12-09)
Review of `2ffcb66`: IG-M1D-F05 accepted and closed; IG-M1C-F01 needed a small ordering correction, made at
`a5fb7da` (see the closure document). Reviewer authorised the push of `pre-m2/hardening` for standard CI after
targeted checks, which passed locally. No full hosted `qualify`. M2 not started until the final pre-M2
acceptance decision. M1-D: final evidence pending (CI run IDs to be recorded). Production: NO-GO.

## Standard CI on d7a9b9a (recorded 2026-12-09)
Both `verify` jobs passed (amd64 and arm64) on `d7a9b9a8d620183f312b9478b271d67ced9fea97`; details and limits in
`docs/FINAL-ACCEPTANCE-RECORD-M1D-PREM2.md`. Workflow run ID not supplied. Final milestone decision pending.
M2 not started. Production: NO-GO.

## M2 plan review and P1 (2026-12-09)
Independent review of the M2 plan at `ba648b8`: architecture approved in principle; plan revision required; package integrity verified; M1 production
code unchanged. Decisions: D-M2-1 (11 checks), D-M2-2, D-M2-3 approved; D-M2-4, D-M2-5, D-M2-6 conditionally approved. Design findings IG-M2P-01
to IG-M2P-08 recorded (plan-level, not defects in accepted M1 code): incomplete observations, DNS semantics, email semantics (RFC 9989), TLS
classification and certificate lifetime (CA/B Forum), HTTP context, evidence and redaction, fixture isolation, resource budgets. Revision 2 of
`docs/M2-IMPLEMENTATION-PLAN.md` answers each and adds P9 (partial results), P10 (DNS single-flight and attempt accounting) and P11 (resolution
observation API). RFC 9989 and the CA/B Forum 200 and 100 day limits were checked against the published texts.
Owner relayed authorisation for the plan revision and **P1 only**. P1 is implemented on `m2/p1-destination-policy` (`docs/M2-P1-CLOSURE.md`),
submitted for independent review, not pushed, no CI. P2 to P11 and M2-A to M2-E are pending and not started. M1-Q remains the integration gate.
Production: NO-GO.

## M2-0 P1 review and P1-R1 (2026-12-09)
Independent review of P1 (`82bdc4d` code, `7a0754e` docs): archive and Git integrity verified; the destination range-table correction **accepted**; M2 plan revision 2 **conditionally accepted**. Finding **IG-M2-P1-01** (medium, P1 blocker): the prefix check excluded ISATAP, so `2606:4700::5efe:a00:0/120` and `2606:4700::200:5efe:a00:0/120` (every address refused at runtime) were accepted by grants and the planner. No runtime bypass. Review conditions IG-M2P-R2-01 to -07 are recorded in section 11 of `docs/M2-IMPLEMENTATION-PLAN.md` with their closing stages.
P1-R1 authorised, P2 not: remediation on `m2/p1-destination-policy` (`docs/M2-P1-R1-CLOSURE.md`), **submitted for independent review**, not pushed, no CI. IG-M2-P1-01 stays open until the reviewer closes it. P2 to P11 and M2-A to M2-E pending. Production: NO-GO.

## M2-0 P1-R1 accepted; P2 conditionally authorised (2026-12-09)
Independent review of `264efbd` (documentation `b4269d3`): package integrity verified (ZIP, 20/20 checksums, bundle, exact archive and diff equality); ISATAP prefix classification **correct**; an offline interval-arithmetic comparison passed 130,161 cases with no mismatch. **P1-R1 ACCEPTED; IG-M2-P1-01 CLOSED.** M2 prerequisites accepted: 1 of 11 (P1). Two minor documentation items (IG-M2-P1R1-L01 wrong allowed example; IG-M2-P1R1-L02 scope versus grant versus planner versus runtime) corrected in `docs/M2-P1-R1-CLOSURE.md` and `docs/CONFIG-SPECIFICATION.md`. The reviewer's observation that the 12 mutation survivors share a runner weakness (IG-Q-01, medium) is addressed in P2.0.
P2 conditionally authorised in two parts: P2.0 qualification integrity, P2.1 fixture isolation (`docs/M2-P2-CLOSURE.md`). P3 to P11 blocked. Production: NO-GO.

## M2-P2 review: revision required; P2-R1 submitted (2026-12-10)
Independent review of P2 (`7d17868` code, `df9a34c` documentation): package integrity verified (123/123); production Go unchanged; **P2.0 diagnosis of the 12 historical survivors ACCEPTED** (skips on an unqualified filesystem); isolation architecture accepted in principle; **P2 NOT accepted**. Findings: IG-M2-P2-H01 to H05 (high), M01, M02 (medium), L01 (low). P1-R1 stays accepted and is not reopened. The disclosure that P1 and P1-R1 integration passes contained skipped tests remains permanently on record.
P2-R1 authorised, P3 not. P2-R1 candidate `6b932ad` (`docs/M2-P2-R1-CLOSURE.md`): all eight addressed; local `make test` on a clean checkout and 168/168 mutations. **Submitted for independent review**, not pushed, no hosted CI; the findings stay open until the reviewer closes them. M1-Q pending and mandatory. Production: NO-GO.

## M2-P2-R1 review: substantially accepted; P2-R2 submitted (2026-12-10)
Independent review of `6b932ad` (documentation `a64cf2a`): 731/731 checksums, bundle, source archive and 336 logs verified; 57 Python tests rerun by the reviewer; Go runtime qualification not independently rerun. **Accepted:** the 12-survivor diagnosis; the corrected pre-M2 forged-assessment test; crashes do not count as caught; qualified ext4 and isolated test prerequisites; the unified entrypoint and namespace preparation on disposable hosted runners only; the build matrix, constructor checks, repetition accounting and hygiene (original H03, H04, M02, L01 closed). Remaining: IG-M2-P2R1-H01 (Python errors counted), H02 (inconsistent streams), H03 (gate by position), M01 (discovery outside isolation).
P2-R2 candidate `db424c2` plus test-only `5324505` (`docs/M2-P2-R2-CLOSURE.md`): all four addressed. **Submitted for independent review**, not pushed, no hosted CI; items stay open until the reviewer closes them. P3 not started. M1-Q mandatory. Production: NO-GO.

## M2-P2 ACCEPTED; P3 authorised (2026-12-10)
Independent review of P2-R2 (`db424c2`, test-only `5324505`, documentation `08c1792`): 745/745 checksums, bundle and source archive verified; the reviewer reran 58 + 16 Python tests, replayed 688 archived logs with no difference, and independently reproduced the 14 affected mutations. Go runtime qualification was not rerun by the reviewer. **P2 ACCEPTED. IG-M2-P2R1-H01, H02, H03 and M01 CLOSED.** Accepted evidence is combined, not one run: 175/176 on `db424c2` plus 14/14 affected on `5324505`. A single complete manifest run remains required at M1-Q. Earlier failing evidence, disclosures and residual-risk statements are preserved. M2 prerequisites accepted: 2 of 11 (P1, P2).
**M2-P3 (TLS and HTTP outcome auditing) authorised for development; P4 onwards not.** M1-Q open items: hosted CI; Linux arm64 runtime; complete final mutation manifest; extended fuzzing; vulnerability assessment; remaining storage and shutdown qualification; CI timeout measurement; integrated release qualification. Production: NO-GO.

## M2-P3 submitted (2026-12-10)
P3 candidate `47cd642` plus test-only `ca0b98f` (`docs/M2-P3-CLOSURE.md`). On `47cd642`: local `make test` on a clean checkout and 189/189 mutations in one run; `ca0b98f` verified by its affected suites only. **Submitted for independent review**, not pushed, no hosted CI. P4 not started. M1-Q open items unchanged. Production: NO-GO.

## M2-P3 review: revision required; P3-R1 submitted (2026-12-10)
Independent review of P3 (`47cd642`, test-only `ca0b98f`, documentation `c42c5b9`): 820/820 checksums, bundle, source archive and 378 logs verified; Go runtime qualification not rerun by the reviewer. **Accepted:** the separate audited TCP, TLS and HTTP actions, identifiers, bounded fields, verified TLS before HTTP, authorization and budgets, sequential packet fail-stop, release boundary, `ca0b98f`, and the three retargeted M1-C mutations. **P3 NOT accepted.** Findings: IG-M2-P3-H01, H02 (high), M01, M02 (medium). An unmatched intent is an accepted, explicitly unknown outcome.
P3-R1 candidate `6458fd4` (`docs/M2-P3-R1-CLOSURE.md`): all four addressed. **Submitted for independent review**, not pushed, no hosted CI; the findings stay open until the reviewer closes them. P4 not authorised or started. Qualified on Linux arm64 only. M1-Q mandatory. Production: NO-GO.

## M2-P3-R1 ACCEPTED; P4 authorised (2026-12-10)
Independent review of `6458fd4` (documentation `347ee22`): 883/883 checksums, source tree, release binary hash and 404 mutation logs verified; Go runtime qualification not rerun by the reviewer. Accepted as local Linux arm64 evidence. **IG-M2-P3-H01, H02, M01, M02: CLOSED.** P4 only is authorised. Not pushed, no hosted CI. M1-Q mandatory. Production: NO-GO.

| Follow-up (non-blocking) | Disposition |
|---|---|
| IG-M2-P3R1-L01: the bundle needed `ef67665`, beyond the reviewer's history | the next review bundle starts at `c42c5b9` |
| IG-M2-P3R1-L02: unmatched intents | Run-level audit failure, distrust, cancellation, expiry or revocation: the run is publishable only as aborted. An individually abandoned operation: its outcome stays unknown, its check is an error or incomplete observation, never PASS; this alone does not abort the run. Supervisor and report enforcement: **P8/P9, before any native check is wired** |
| IG-M2-P3R1-L03: VM restoration had no command output | the output is included in the P4 review package |

P4 candidate `2759fc2` (`docs/M2-P4-CLOSURE.md`): **submitted for independent review**, not pushed, no hosted CI. P5 not started.

## M2-P4 ACCEPTED; P5 authorised (2026-12-11)
Independent review of `2759fc2` (documentation `229f11f`): 939/939 checksums, bundle, source, diff, release binary identity and 428 mutation logs verified; Go runtime qualification not rerun by the reviewer. Accepted as submitted Linux arm64 evidence. **P4 ACCEPTED; IG-M2P-R2-01 satisfied; IG-M2-P3R1-L01 and L03 CLOSED.** IG-M2-P3R1-L02 documentation accepted, enforcement at P8/P9. New non-blocking: IG-M2-P4-L01 (retry accounting wording), IG-M2-P4-L02 (deadline versus cancellation accounting; P8/P9), both documented in `docs/M2-P4-CLOSURE.md`. The default-cipher-suite limitation is accepted; an inconclusive legacy probe is never a claim that a version is disabled. **P5 only authorised.** M1-Q mandatory. Production: NO-GO.

Between the reviews, `m2/p1-destination-policy` and other branches were pushed to origin at the owner's request, each head marked `[skip ci]`; for this branch the P3-R1 and P4 push is `da6d982`.

P5 candidate `59ee836` (`docs/M2-P5-CLOSURE.md`): **submitted for independent review**, not pushed, no hosted CI. Qualified on Linux amd64 only. P6 not started.

## M2-P5 conditionally accepted; P6 authorised; per-stage testing reduced (2026-12-11)
Independent review of `59ee836` (documentation `664c266`): 1,033/1,033 checksums, bundle, source, diff, 230 mutation entries and 460 logs verified; Go runtime qualification not rerun by the reviewer. Accepted as Linux amd64 evidence. Snapshot architecture, schema 1.1, shared pool and no fallback accepted.

| Item | Disposition |
|---|---|
| IG-M2-P5-M01 (medium): a malformed opening PEM block before a valid one was accepted | corrected in `a90b13b`; **open until the reviewer closes it** |
| IG-M2-P5-L01: exported mutable trust-source list | replaced by `findings.ValidTrustSource` in `a90b13b` |
| IG-M2-P5-L02: RHEL, SUSE and Alpine runtime compatibility unqualified; a link in a higher-priority path refuses the run | carried to M1-Q; filesystem rules unchanged |

Per-stage testing is now targeted (`docs/TEST-STRATEGY.md`). P6 authorised, P7 not. P6 submitted with the P5 correction (`docs/M2-P6-CLOSURE.md`), not pushed, no hosted CI. M1-Q mandatory. Production: NO-GO.

## M2-P5 and P6 ACCEPTED; P7 authorised (2026-12-11)
Independent review of `a90b13b`, `b5c07de`, `98ed6b8` (documentation `09f25b4`): 44/44 checksums, ZIP hash, bundle, source and diff verified; Go tests not run by the reviewer. **P5 ACCEPTED. P6 ACCEPTED. IG-M2-P5-M01 and L01 CLOSED; L02 deferred to M1-Q.** The directory-descriptor lock is accepted with its limitations: advisory; inode, not pathname; replacement by owner or root outside the guarantee; other directories independent; shared target budgets remain a production gate. Split mutation evidence accepted (16 on `b5c07de`, 1 on `98ed6b8`; not a single 17/17 run).

P7 submitted (`docs/M2-P7-CLOSURE.md`, `docs/CHECK-BOUNDARY.md`), candidate `599f49f`, not pushed, no hosted CI. P8 not started. M1-Q mandatory. Production: NO-GO.

## M2-P7 conditionally accepted; P8 authorised (2026-12-11)
Independent review of `dcaaea8`, `599f49f` (documentation `d56ad18`): 35/35 checksums, ZIP hash, bundle, source and diff verified; Go tests not run by the reviewer. Allowlist architecture accepted in principle.

| Item | Disposition |
|---|---|
| IG-M2-P7-H01: not every write form to another package's variable was refused | corrected in `603cf38`; open until the reviewer closes it |
| IG-M2-P7-M01: a shadowing local name hid a `Verify` selector | corrected in `603cf38`; open |
| IG-M2-P7-M02: directory ancestry, links and boundary existence | corrected in `603cf38`; open |
| IG-M2-P7-L01: `go.mod` replacements, vendor, external dependency sources not examined | limitation retained; review at M1-Q |

P8 submitted with the corrections (`docs/M2-P8-CLOSURE.md`, `docs/CHECK-REGISTRY.md`), candidate `194a6ba`, not pushed, no hosted CI. P9 not started. M1-Q mandatory. Production: NO-GO.

## M2-P7 corrections and P8 ACCEPTED; P9 authorised (2026-12-11)
Independent review (documentation `d86d788`): ZIP hash, 37/37 checksums, bundle, source and diff verified; the 45/45 and 68/68 mutation results accepted as submitted, not reproduced. **IG-M2-P7-H01, M01, M02: CLOSED.** P8 accepted with follow-ups. Dependency provenance and build-source integrity carried to M1-Q.

| Follow-up | Disposition |
|---|---|
| IG-M2-P8-L01: typed-nil registrations, named map, slice, func and chan included | corrected with a test in P9 |
| IG-M2-P8-L02: exported `Supervisor.Checks` bypasses the registry | **open**: before any production check is registered, the production supervisor must take only validated registrations |
| IG-M2-P8-L03: a check in the namespace delegating to outside callbacks | **open**: explicit registration and implementation review before production wiring |

P9 submitted (`docs/M2-P9-CLOSURE.md`, `docs/RESULT-CONTRACT.md`), candidate `f886ebb`, not pushed, no hosted CI. P10 not started. M1-Q mandatory. Production: NO-GO.

## M2-P9 provisionally accepted; P9-R1 required (2026-12-11)
Accepted at the architectural level; final acceptance pending. The review did not verify the evidence package.

| Item | Disposition |
|---|---|
| IG-M2-P9-H01: a check's "observed" claim completed coverage | corrected `126f8bd`; open until the reviewer closes it; per-member evidence is a P11 prerequisite |
| IG-M2-P9-H02: a partial optional check could end exit 0, no findings | corrected; ADR-0008 clarification submitted; open |
| IG-M2-P9-M01: findings discarded at a check deadline | documented: **blocking prerequisite before any native check is registered** |
| IG-M2-P9-M02: scope and sampling integrity | corrected; endpoint population is a P11 prerequisite; open |
| IG-M2-P9-M03: persisted report consistency | corrected; open |
| IG-M2-P8-L01 | addressed, regression tested |
| IG-M2-P8-L02, L03 | open until production registration and implementation review |

P9-R1 submitted (`docs/M2-P9-R1-CLOSURE.md`), candidate `e7495e7`, not pushed, no hosted CI. P10 not started. Production: NO-GO.

## M2-P9-R1 ACCEPTED at design and submitted-evidence level; P10 authorised (2026-12-11)
The 72/72 and targeted results are acknowledged as submitted, not reproduced. **ADR-0008 clarification ACCEPTED:** partial execution cannot be an unconditional success; optional partial checks make execution incomplete; sufficient coverage does not imply complete execution; exit 4 accepted; complete UNKNOWN stays distinct; 0.8 unchanged. This approves no production check registration.

| Item | Status |
|---|---|
| IG-M2-P9-H01 | accepted, with a mandatory P11 observation-evidence dependency |
| IG-M2-P9-H02 | CLOSED |
| IG-M2-P9-M01 | **open**: blocking prerequisite before native check registration |
| IG-M2-P9-M02 | accepted, with a mandatory P11 authoritative-population dependency |
| IG-M2-P9-M03 | accepted |
| IG-M2-P8-L01 | CLOSED |
| IG-M2-P8-L02, L03 | open |
| IG-M2-P4-L02 | open |

P10 submitted (`docs/M2-P10-CLOSURE.md`, `docs/DNS-ACCOUNTING.md`), candidate `61a5cc8`, not pushed, no hosted CI. P11 not started. M1-Q mandatory. Production: NO-GO.

## M2-P10 accepted at design and submitted-evidence level; P11 authorised (2026-12-13)
The 57/57, 115 netguard and release-boundary results are acknowledged as submitted, not reproduced. **Accepted:** per-run DNS coordination; independent authorisation and cancellation for each caller; shared resolver failures stay failures; a caller's cancellation or loss of authority gives no result to another; the physical-attempt ceiling unchanged; totals stay in the ledger, and a cancelled or distrusted run may lack them, which is never zero.

| Follow-up | Disposition |
|---|---|
| IG-M2-P10-L01: logical, cached and shared operations outside the attempt ceiling | open; aggregate consumption and ledger growth at M1-Q |
| IG-M2-P10-L02: a shared answer has no direct reference to its originating attempt | open; provenance not to be described more strongly than the evidence |
| IG-M2-P10-L03: reconcile final totals against isolated fixtures | open; M1-Q |

Not reopened for these.

P11 submitted (`docs/M2-P11-CLOSURE.md`, `docs/RESOLUTION-OBSERVATION.md`), candidate `d58941b`, with `docs/M2-FOUNDATION-STATUS.md`; not pushed, no hosted CI. **Proposed for closure by the reviewer, on the guard side only:** IG-M2-P9-H01 (guard-recorded evidence replaces the check's word) and IG-M2-P9-M02 (guard-derived population; `all` only for a known one). Both depend on wiring that does not exist, so neither is closed here. IG-M2-P9-M01, IG-M2-P8-L02, L03 and IG-M2-P4-L02 stay open. No further milestone started. M1-Q mandatory. Production: NO-GO.

## M2-P11 conditionally accepted; M2-F0 authorised (2026-12-13)
Reviewed production candidate `d58941b`, documentation `64f91f0`. ZIP hash, 61/61 checksums verified; 66/66 mutation and 123-pass netguard logs read; runtime tests and mutations not reproduced; the incremental bundle against the baseline was not confirmed. **Accepted as foundation design:** typed resolution results separating absence from failure; guard-owned evidence; conservative handling of missing evidence; per-handle isolation; immutable returned data; procedure completeness distinct from endpoint coverage; observation-dependent non-applicability; the shipped command's zero packets. The foundation is not production-qualified. IG-M2-P9-H01 and M02 stay conditionally open.

M2-F0 submitted (`docs/M2-F0-CLOSURE.md`, `docs/M2-PRE-REGISTRATION-GATE.md`, `docs/M1-Q-QUALIFICATION-CHECKLIST.md`), candidate `59f5bd0`; not pushed, no hosted CI; M1-Q not executed; M2-A not started. Production: NO-GO.

## M2-F0 conditionally accepted; M2-F0-R1 (2026-12-13)
ZIP hash, 64/64 checksums, bundle against `64f91f0`, source archive and diff verified; runtime tests not reproduced. **Accepted:** guard-backed population validation; separation of local validation from network evidence; the four report-assurance levels; production registry enforcement at the current static boundary; a caller's deadline classified `timeout`; the documented audit-classification limits; the pre-registration gate; the M1-Q checklist. **IG-M2-F0-H02 CLOSED. IG-M2-P4-L02 accepted as a documented limitation** (no future finding may claim a distinction the records cannot make). Per-check delegation review and registration approval remain mandatory.

M2-F0-R1 submitted (`docs/M2-F0-R1-CLOSURE.md`), candidate `9a0d3da`: IG-M2-F0-R1-H01 (acceptance point) corrected; M01 (deadline wording) corrected, IG-M2-P9-M01 stays open; M02 (scope limits) documented and non-applicability evidence made exact. Not pushed, no hosted CI. Production: NO-GO.

## M2-F0-R1 accepted; M2-F1 authorised (2026-12-13)
Reviewed production `9a0d3da`, documentation `601dee6`; ZIP hash, 80/80 checksums, bundle against `75b212b`, source archive and diff verified; runtime tests not reproduced. **CLOSED:** IG-M2-F0-R1-H01 (acceptance point, with its documented non-atomic boundary); IG-M2-F0-R1-M01 (at the specification level); IG-M2-F0-R1-M02 (within its scope). **Accepted:** pre-issue deadline calculation; exact non-applicability basis; mutation-control retargeting. The missing intermediate mutation log is an acknowledged limitation.

M2-F1 submitted (`docs/M2-F1-CLOSURE.md`, `docs/M2-FOUNDATION-FREEZE.md`), production `c4ad896`, in a clean worktree on `m2/f1-freeze`; not pushed, no hosted CI. **IG-M2-P9-M01 proposed CONDITIONALLY_ACCEPTED, not closed.** Uncommitted changes by another session in the shared checkout are outside it (NOT_VERIFIED). Production: NO-GO.

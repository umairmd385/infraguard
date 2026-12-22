# Expiring Finding Exceptions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an operator accept one exact finding for a limited time so that CI fails only on what is not accepted.

**Architecture:** `config` parses `exceptions.yaml`, `authz` loads and verifies it once at run start and hands a `findings.ExceptionSet` to the run, and `findings.Collector` marks matching findings before any limit applies. Every consumer (exit code, report, diff, correlate) reads `Finding.Acceptance`.

**Tech Stack:** Go 1.27.5, standard library and the already vendored `go.yaml.in/yaml/v3`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-22-finding-exceptions-design.md` (approved 2026-12-22). Read it first.

## Global Constraints

- Lifetime: `not_after` is after `not_before` and at most 90 days later. Times are `2006-01-02T15:04:05Z`.
- At most 200 entries; no duplicate `id` or `fingerprint`. One bad entry rejects the file.
- Eligible check IDs start with `aws.`, `k8s.`, `host.`, `dns.`, `email.`, `tls.` or `http.`. Everything else is refused.
- An approval `document` and matching `document_sha256` are required.
- Limits: unaccepted 200 per check and asset, 2,000 per run; accepted 200 per run, no evidence kept.
- Expiry warning window: 14 days.
- Report schema becomes `1.4`. 1.0 to 1.3 reports stay readable.
- Accepted findings are never removed from `findings[]`.
- Do not add imports to a package listed under `Pinned` in `tools/boundarycheck/checks.go`, and do not widen that list. `findings` may not import `cmp`; `hostname` may not import `slices`.
- Per task: build, vet, gofmt and the affected packages' tests, plus `go test ./tools/boundarycheck`. The full `scripts/test.sh` and release boundary run once, in Task 6.
- Set `TMPDIR="$HOME/.cache/infraguard-tmp"` for tests. `go build ./...` fails in this checkout because of `evidence/`; use `./cmd/... ./internal/... ./tools/...`.
- Commit messages carry no `Co-Authored-By` trailer.

## Review Focus

- A finding's severity rises above `max_severity` between runs: it must be live again, and `diff` must call it a regression.
- A run finds 200 accepted items and then a new critical: the critical must be kept and must fail the run.
- A check that sets `Acceptance` on its own finding: the collector must clear it.
- The same finding accepted in an old report and live in a new one, given to `correlate` in either order: it must show as live.
- `exceptions.yaml` lists a fingerprint copied from a different cluster: `validate` accepts the file (it is self-consistent) and `audit` reports the entry as unused.

## File Structure

| File | Responsibility |
|---|---|
| `internal/findings/exceptions.go` (new) | `Exception`, `Acceptance`, `ExceptionSet`: eligibility, fingerprint check, matching |
| `internal/findings/finding.go`, `report.go` | Collector limits, report validation, schema 1.4 |
| `internal/config/exceptions.go` (new) | Strict YAML parsing |
| `internal/config/config.go` | `policy.exceptions_file` |
| `internal/authz/exceptions.go` (new) | Safe loading and document verification |
| `internal/engine`, `internal/cli`, `internal/netguard`, `internal/audit` | Injection, exit code, output, ledger |
| `internal/history`, `internal/report` | diff, HTML, correlate |

## Before starting

The working tree holds roughly 75 uncommitted files from earlier work. Ask the owner to commit them (or to approve committing them) before Task 1, so each task's commit contains only its own changes. Do not start on a mixed tree without their answer.

---

### Task 1: Exception set and matching

**Files:**
- Create: `internal/findings/exceptions.go`, `internal/findings/exceptions_test.go`

**Interfaces:**
- Consumes: `Fingerprint(checkID, assetKind, assetName, key string) string`, `severities` (ordered most severe first).
- Produces:

```go
const MaxExceptions = 200
const MaxExceptionLifetime = 90 * 24 * time.Hour
const ExceptionWarnWindow = 14 * 24 * time.Hour

type Exception struct {
	ID, Activity, Fingerprint, CheckID, AssetKind, Asset, StableKey, MaxSeverity string
	ApprovedBy, Reference, DocumentSHA256 string
	NotBefore, NotAfter time.Time
	Revoked bool
}
type Acceptance struct {
	ExceptionID string `json:"exception_id"`
	NotAfter    string `json:"not_after"`
	ApprovedBy  string `json:"approved_by"`
	Reference   string `json:"reference"`
}
type ExceptionSet struct{ /* unexported; the zero value accepts nothing */ }

func NewExceptionSet(list []Exception, activity string, at time.Time) (ExceptionSet, error)
func (s ExceptionSet) Accept(f Finding) Finding                // always clears f.Acceptance first
func (s ExceptionSet) Applied(found []Finding) []Exception     // entries that accepted something, by ID
func (s ExceptionSet) Unused(found []Finding) []string         // IDs of the rest, sorted
func (s ExceptionSet) Warnings() []string                      // "exception EX-1 expired 2026-..", "... expires ..", "... is revoked"
```

`Finding` gains `Acceptance *Acceptance` with JSON tag `acceptance,omitempty`.

- [ ] **Step 1: Write the failing tests**

A helper `entry(f Finding) Exception` builds a matching entry from a finding made with `New` (activity `kubernetes`, check `k8s.workloads`, max severity `critical`, window `at-1h` to `at+30d`).

```go
func TestExceptionAppliesOnlyWhenEverythingMatches(t *testing.T) // table; want Acceptance != nil only for "matches"
// cases: matches; severity above max_severity ("high" max, critical finding); not yet valid (NotBefore = at+1h);
// expired (NotAfter = at, the bound is exclusive); revoked; activity "cloud"; different asset
func TestExceptionSetRefusesBadEntries(t *testing.T) // NewExceptionSet returns an error for each:
// stable_key edited so the recomputed fingerprint differs; check_id "active.vuln-check"; check_id "repo.secrets";
// window of 90 days + 1s; NotAfter == NotBefore; duplicate id; duplicate fingerprint; 201 entries; max_severity "urgent"
func TestAcceptClearsAnAcceptanceTheCheckSetItself(t *testing.T) // zero set: f.Acceptance = &Acceptance{ExceptionID: "x"} -> nil
func TestWarningsCoverExpiredRevokedAndExpiringWithin14Days(t *testing.T) // NotAfter at+13d warns, at+15d does not
```

- [ ] **Step 2: Run** `go test ./internal/findings -run 'Exception|Accept|Warnings'`. Expected: build failure, `undefined: Exception`.
- [ ] **Step 3: Implement.** `ApprovedBy` and `Reference` pass through `clean` before they enter an `Acceptance`. Sort without `cmp`.
- [ ] **Step 4: Run** the same command (PASS), then `go test ./tools/boundarycheck` (PASS).
- [ ] **Step 5: Commit** `feat(findings): expiring finding exception set`

---

### Task 2: Collector limits and report schema 1.4

**Files:**
- Modify: `internal/findings/finding.go` (`Collector`), `internal/findings/report.go` (`SchemaVersion`, `consistent`)
- Test: `internal/findings/exceptions_test.go`; update the literals `"1.3"` in `findings_test.go`, `observation_test.go`, `trust_test.go`

**Interfaces:**
- Consumes: Task 1.
- Produces: exported field `Collector.Exceptions ExceptionSet`; `Collector.Add` applies it; `SchemaVersion = "1.4"`.

- [ ] **Step 1: Write the failing tests**

```go
func TestAcceptedFindingsNeverCrowdOutLiveOnes(t *testing.T)
// 200 accepted + 200 live on one check: all 400 kept, Omitted().Findings == 0; live finding 201 is omitted
func TestAcceptedFindingsKeepNoEvidence(t *testing.T)
func TestReportValidatesAcceptance(t *testing.T)
// valid: acceptance + Digests["exceptions"]; refused: missing digest, empty exception_id, unparseable not_after,
// 201 accepted findings, 201 unaccepted findings for one check
```

- [ ] **Step 2: Run** `go test ./internal/findings`. Expected: FAIL.
- [ ] **Step 3: Implement.** `Add` calls `c.Exceptions.Accept(f)` after `validate`, then keeps separate per-check and per-run counts. In `consistent`, the `len(r.Findings)` bound becomes `MaxFindings + MaxExceptions`. Run `grep -rn "MaxFindings\b" internal` and adjust any other reader of that bound.
- [ ] **Step 4: Run** `go test ./internal/findings ./internal/history ./internal/store ./internal/engine ./tools/boundarycheck`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(findings)!: report schema 1.4 with accepted findings`

---

### Task 3: File format, configuration and loading

**Files:**
- Create: `internal/config/exceptions.go`, `internal/config/exceptions_test.go`, `internal/authz/exceptions.go`, `internal/authz/exceptions_test.go`
- Modify: `internal/config/config.go` (`Policy`, the `policy` key list), `internal/authz/authorize.go`, `internal/authz/snapshot.go`, `internal/authz/guard.go`

**Interfaces:**
- Consumes: `findings.NewExceptionSet`.
- Produces: `config.Policy.ExceptionsFile string`; `config.ParseExceptions(data []byte) ([]config.Exception, error)` (fields of the spec's YAML); `func (r *authz.Run) Exceptions() findings.ExceptionSet`; `Digests()["exceptions"]` when a file is configured.

- [ ] **Step 1: Write the failing tests**

```go
func TestParseExceptionsIsStrict(t *testing.T)   // unknown key; each required key removed; time without Z; two docs
func TestExceptionsFileIsLoadedForEveryActivity(t *testing.T) // host (no grant) and kubernetes (grant): set accepts, digest present
func TestExceptionsFileProblemsRefuseTheRun(t *testing.T)
// missing file; mode 0666; document digest mismatch; invalid entry — Open returns an error in each case
func TestEditingExceptionsMidRunDoesNotAbort(t *testing.T) // rewrite the file after Open: run.Check() == nil, set unchanged
```

- [ ] **Step 2: Run** `go test ./internal/config ./internal/authz`. Expected: FAIL.
- [ ] **Step 3: Implement.** `policy.exceptions_file` must satisfy `isLocalFilePath`, as `infra.snapshot_file` does. Read with `safefile.Read`, paths relative to the config directory, the same limits as grants (`maxGrants`, `maxDocument`) and the same `fileError` / `refuse` mapping. Do **not** append to `snapshot.files`. Call the loader before the activity branches that return early. `at` is `s.wall0`.
- [ ] **Step 4: Run** `go test ./internal/config ./internal/authz ./tools/boundarycheck`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(authz): load verified finding exceptions at run start`

---

### Task 4: Apply during audit, exit code, ledger and output

**Files:**
- Modify: `internal/engine/supervisor.go`, `internal/engine/policy.go`, `internal/cli/{cli.go,audit.go,infra_cmd.go,active_repo.go,passive.go,docs.go}`, `internal/audit/audit.go`, `internal/netguard/guard.go`
- Test: `internal/engine/policy_test.go`, `internal/cli/exceptions_test.go` (new)

**Interfaces:**
- Consumes: `run.Exceptions()`, `Collector.Exceptions`.
- Produces: `Supervisor.Exceptions findings.ExceptionSet`; `ExitCode` skips findings with `Acceptance != nil`; audit ledger type `"exception"`; `func (g *netguard.Guard) RecordExceptions(applied []findings.Exception) error` writing `exception_id`, `fingerprint`, `document_sha256`, `not_after`; flag `audit --no-exceptions`.

The supervisor needs the set in **both** places: `s.collector` and the trial collector in `validate`. The four `findings.Collector` values in `cli` need it too.

- [ ] **Step 1: Write the failing tests**

```go
func TestExitCodeIgnoresAcceptedFindings(t *testing.T) // accepted critical + complete run -> ExitOK; same, incomplete -> ExitIncomplete
func TestAuditWithExceptions(t *testing.T) // end to end on a host snapshot, as in m7_9_test.go:
// 1. without exceptions: exit 5
// 2. copy each finding's fingerprint, check_id, asset, stable_key from report.json into exceptions.yaml: exit 0,
//    output contains "accepted: N", report outcome is still "findings", ledger has "exception" records
// 3. audit --no-exceptions: exit 5
// 4. one extra entry that matches nothing: output contains "exception EX-9 was not applied to any finding"
```

- [ ] **Step 2: Run** `go test ./internal/engine ./internal/cli`. Expected: FAIL.
- [ ] **Step 3: Implement.** `--no-exceptions` is parsed for `audit` only; the file is still loaded and validated, but an empty `ExceptionSet` is passed to the collectors. Record exceptions before `guard.Publish`; a ledger failure there is handled like any other. `validate` and `plan` print `Warnings()`; add `"exceptions"` to the digest names `plan` prints. `audit` prints `accepted: N`, the warnings and the unused IDs. Update the exit-code text in `docs.go`.
- [ ] **Step 4: Run** `go test ./internal/engine ./internal/cli ./internal/audit ./cmd/infraguard ./tools/boundarycheck ./tools/clidoc`. Expected: PASS. If `clidoc` reports `docs/CLI-REFERENCE.md` out of date, regenerate it with that tool.
- [ ] **Step 5: Commit** `feat(cli): honour finding exceptions during audit`

---

### Task 5: diff, HTML report and correlate

**Files:**
- Modify: `internal/history/diff.go`, `internal/report/correlate.go`, `internal/report/html.go`, `internal/report/attackpath.go`
- Test: `internal/history/history_test.go`, `internal/report/report_test.go`, `internal/report/attackpath_test.go`

**Interfaces:**
- Consumes: `Finding.Acceptance`.
- Produces: `PersistentFinding.AcceptanceLapsed bool`; `Summary.Accepted int` and `Summary.Lapsed int`.

- [ ] **Step 1: Write the failing tests**

```go
func TestDiffTreatsAcceptedNewAsNoRegressionAndLapsedAsRegression(t *testing.T)
// new+accepted -> Regression false, Accepted 1; persistent accepted->live -> Regression true, Lapsed 1;
// accepted in previous, still accepted -> no regression; an accepted finding is never listed in Fixed
func TestHTMLListsAcceptedSeparately(t *testing.T) // "Accepted" section with approver and not_after; not in the remediation order
func TestCorrelatePrefersTheLiveCopy(t *testing.T) // both input orders give the same, unaccepted, result
```

- [ ] **Step 2: Run** `go test ./internal/history ./internal/report`. Expected: FAIL.
- [ ] **Step 3: Implement.** `Regression` is true when any new finding is unaccepted or any acceptance lapsed. Text and HTML renderers show the two new counts and mark lapsed rows. `Correlate` returns accepted findings outside the action groups. `AnalyzeAttackPaths` keeps the unaccepted copy of a duplicate ID and marks accepted evidence in chain output.
- [ ] **Step 4: Run** `go test ./internal/history ./internal/report ./internal/cli`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(report): show accepted and lapsed findings`

---

### Task 6: Documentation and full verification

**Files:**
- Modify: `docs/CONFIG-SPECIFICATION.md`, `docs/FINDINGS-SCHEMA.md`, `docs/LIMITATIONS.md`, `docs/RESOURCE-LIMITS.md`, `README.md`
- Modify: the design document's status line

- [ ] **Step 1:** Document the YAML format, schema 1.4, the separate limits, and every bullet under the spec's "Limits of this design". State that `--no-exceptions` still validates the file.
- [ ] **Step 2:** Run in a clean copy of the tree (the `evidence/` directory breaks package discovery): `bash scripts/test.sh`. Expected: `ALL TESTS PASSED`.
- [ ] **Step 3:** In the same copy: `bash scripts/release/verify-boundary.sh`. Expected: `RELEASE BOUNDARY VERIFIED`.
- [ ] **Step 4:** `GOOS=darwin GOARCH=arm64 go build ./... && GOOS=windows go build ./...`. Expected: no output.
- [ ] **Step 5: Commit** `docs: finding exceptions`

# Proposal: a sustainable qualification strategy
Status: PROPOSAL, for the owner and the independent reviewer. Nothing here is adopted until they say so.
Date: 2026-12-09. Production NO-GO.

## Problem
The `qualify` workflow takes about 1.5 hours per architecture on hosted runners and was run after each
remediation round even where most components were unchanged. `ci` itself already runs `go test -race ./...`
natively on amd64 and arm64 (about 20 minutes each), so the hosted minutes are dominated by repeating
the same slow suites.

## Three levels
| Level | When | Where | Content |
|---|---|---|---|
| 1 Fast CI | every push | GitHub-hosted | gofmt, vet, build, unit tests of changed and dependent packages, the named regression tests, cross-builds, govulncheck. Target 5 to 10 minutes. Today `ci` runs the whole `-race` suite and two fuzz targets; moving the slow `internal/findings` race run to level 3 would reach the target. |
| 2 Targeted qualification | after a security fix or a change to a safety boundary | local Linux, or a self-hosted runner, on each architecture | `scripts/qualification/targeted-regression.sh CANDIDATE_SHA`: the named regression tests with `-race -v` on the real store; the mutations that name those invariants; the relevant fuzz target. |
| 3 Full qualification | milestone integration, release candidate, change to the safety contract | dedicated amd64 and arm64 runners | everything in `qualify.yml`: all mutations, full race suite, extended fuzzing, packet counter, storage crash recovery, cancellation and revocation timing. |

## Rules that do not bend
1. **Exact attribution.** Every result carries the commit SHA, architecture, Go version and kernel; a
   result for commit A is never presented as qualifying commit B. The targeted script tests a clean detached
   worktree of the named commit and records it.
2. **No silent skipping.** A named test must report PASS; SKIP, a missing test or a filesystem that would
   make the real-store tests skip is a failure (exit 2), not a pass.
3. **Evidence integrity.** Logs and artifacts are kept as produced, with checksums; archives keep the digests
   GitHub reports for hosted runs.
4. **Waivers are recorded, never implied.** A waived level is named in the acceptance request with who
   waived it, for which candidate, and on what evidence.
5. **Scope follows the change.** A change to a safety contract or to the qualification scripts themselves is
   level 3.

## Self-hosted runners
Hosted runs use billable minutes; self-hosted runners do not (the machine and its upkeep are the cost).
Proposed: one amd64 and one arm64 Linux VM, each dedicated to InfraGuard, on ext4, with
`kernel.apparmor_restrict_unprivileged_userns` handled as `qualify` does today. A Mac with Apple silicon can
host the arm64 Linux VM. Do not use production EKS nodes, the production CI server or any machine that holds
production credentials: a self-hosted runner can keep a compromise between jobs. Use the repository
private, restrict who can trigger workflows, run jobs in ephemeral VMs or reset them between runs, and keep
the runner token out of the VM image. Secrets are not needed for qualification.

## Reusable scripts
`scripts/qualification/*.sh` already run outside Actions (they write their evidence to a directory). Add:
a single `qualify-local.sh LEVEL SHA` wrapper (levels 2 and 3), a manifest of the named regression tests per
milestone so the list lives with the code that earned it, and a check that the manifest names tests that exist.
`targeted-regression.sh` is the first of these. It has run on amd64 for `fe5a729` (this branch); its arm64 run
needs an arm64 Linux host.

## What this does not change
Mutation counts show tested controls, not a security guarantee. IG-M1C-F01 and IG-M1D-F05 stay mandatory
before M2. Planner alignment stays mandatory before operational assessment.

## Decisions needed
1. Adopt the three levels (and which workflows become which level).
2. Where the arm64 and amd64 runners will live, and who can trigger them.
3. Whether `internal/findings` race moves out of `ci`.

# M1-A implementation report
Date: 2026-12-04. Author's self-verification. **Awaiting independent review and owner
decision. M1-B is not authorised.**

## Commits
| Commit | Content |
|---|---|
| `f90c0ba` | Approved M0 documentation (baseline) |
| `6367460` | Config, hostname, resolver, safe file and output packages |
| `51b3153` | Platform probes, CLI |
| `5c4e182` | CI, licence, README, example; reject bare tags and directives |
| `230b810` | Resolve report output directory (code verified at this commit) |

This report is committed after `230b810`. Full diff: `git diff f90c0ba HEAD`.

## What was built
`version`, `validate --config FILE`, `doctor`, `help`. No `audit` or `plan`.

| Path | Responsibility |
|---|---|
| `cmd/infraguard` | Wiring |
| `internal/cli` | Commands, exit codes, panic handling |
| `internal/config` | Strict YAML, schema, defaults, limits |
| `internal/hostname` | Canonicalisation |
| `internal/netaddr` | Resolver value and blocked-address rules (no I/O) |
| `internal/safefile` | `openat2` input reading; refuses off Linux |
| `internal/output` | Redacted, bounded, single-line output |
| `internal/platform` | Host probes and environment refusal |

## Traceability
| Requirement | Code | Tests |
|---|---|---|
| S02 | `hostname.Canonical` | `TestCanonical*`, `FuzzCanonical` |
| S09 | no `os/exec` | `TestShippedBinaryHasNoNetworkOrExecCapability` |
| S11 | `output`, fixed error texts | `TestRedact*`, `TestLine*`, `TestErrorsNeverEcho*` |
| S13, ADR-0005 | `config/yaml.go`, `decode.go` | `TestYAMLStrictness`, `TestBareTags*`, `TestTypesAreNotCoerced`, `TestSpecificationFixtures` |
| S16 (Go only) | `go.mod`, `go.sum` | `go mod verify` |
| S17 (input limits) | `config`, `output`, `safefile` | `TestLimits*`, `TestReadRejectsUnsafeInputs` |
| ADR-0007 inputs | `safefile` | `safefile_linux_test.go` |
| ADR-0010 values | `netaddr.ParseResolver` | `netaddr_test.go` |
| O-7, PLATFORM-SUPPORT | `platform` | `platform_test.go` |
| CLI exit codes | `cli` | `TestExitCodes`, `TestBinaryExitCodes*` |

## Acceptance (M1-A portions only)
| Item | Result | Not covered |
|---|---|---|
| AT-14 | Pass | Foreign-owner case tested on the check function, not a real file |
| AT-17 | Pass for stdout, stderr, errors | Reports and audit logs do not exist yet |
| AT-19 | Pass | |
| AT-20 | Pass | |
| AT-21 | Pass: binary imports no `net`, `crypto/tls`, `os/exec` | Packet capture is M1-Q |
| AT-24 | Pass with injected failures | Not run on an old kernel; other systems only cross-compiled |
| N30 | Pass | |
| N40 | Pass for configured values | `resolv.conf` source: M1-C, **not run** |
| N42 | Pass for configured values | Transport behaviour: M1-C, **not run** |

## Verification results
| Check | Result |
|---|---|
| Toolchain | go1.27.4 linux/amd64, user-local; SHA-256 matched go.dev listing |
| `go test -race -count=1 ./...` | 53 passed, 0 failed, 0 skipped (top-level tests) |
| `go vet` (amd64, arm64) | Clean |
| `gofmt`, `go mod tidy -diff`, `go mod verify` | Clean |
| `go build` darwin/arm64, windows/amd64 | Compiles |
| `FuzzParse` | 300 s, 10.4M executions, no failure; 60 s again on final code, 3.4M, no failure |
| `FuzzCanonical` | 120 s, 16.4M executions, no failure |
| `govulncheck` v1.10.0 | No vulnerabilities found (database as of the run) |
| Statement coverage | cli 93, config 97, hostname 96, netaddr 100, output 93, platform 86, safefile 83 (%) |
| CI workflow | **Written, never run** (no remote); not linted |
| arm64 tests | **Not run** (compile and vet only) |

Raw logs: `evidence/m1-a/` (git-ignored, local only).

## Test-first discipline
Failing runs were observed for `output`, `hostname`, `netaddr`, `safefile`, `config`,
`platform` (compile failures: functions absent) and for each later fix (redaction of own
messages, bare tags, output path). The `cli` and binary tests were written before their
code, but their failing run was cut off in the captured output, so it is not evidenced.

## Defects found and fixed during M1-A
- Redaction masked InfraGuard's own `authorization:` messages.
- The YAML library applies a bare `!` tag without recording it, and accepted `%TAG`;
  both passed validation. Detection now relies on source positions, so non-UTF-8 input
  and unusual line breaks are refused.
- `reporting.output_directory` stayed relative after loading.

## Scope check
No `audit`, DNS query, socket, TLS, HTTP, adapter, grant verification, cloud or
Kubernetes code. No scanner installed or run. No assessment. No remote repository or push.
`internal/netaddr` and resolver parsing handle configuration values only.

## Dependencies
| Module | Version | Licence | Note |
|---|---|---|---|
| go.yaml.in/yaml/v3 | 3.0.6 | MIT and Apache-2.0, has NOTICE | Upstream active, not archived. v4.0.0 exists since 2026-11; not evaluated. `goccy/go-yaml` not evaluated |
| golang.org/x/net | 0.63.0 | BSD-3-Clause | `idna` only |
| golang.org/x/sys | 0.50.0 | BSD-3-Clause | |
| golang.org/x/text | 0.44.0 | BSD-3-Clause | indirect |

Latest versions per the module proxy on 2026-12-04. Licence types for `x/` modules are
from their Go Authors licence files and background knowledge of that licence. Binary
distribution must carry these notices. CI actions are pinned by commit.

## Deviations and interpretations (need reviewer and owner acceptance)
G1-G10 are in the [plan](superpowers/plans/2026-12-04-m1a-cli-and-config.md). G6 is a
**deviation**: `validate` refuses off Linux instead of running unprotected. Also:

| ID | Item |
|---|---|
| G11 | Environment refusal happens before usage checks, so it exits 6 where the documented precedence would give 2 |
| G12 | Private CIDRs are accepted under `network: public`; destination policy is enforced from M1-C |
| G13 | No binary dependency manifest; `doctor` reports none declared |

## Known limitations and open findings
| ID | Finding | Proposed |
|---|---|---|
| L1 | Parent directories of the config file are not checked; a user who can write one can replace the file | Decide before M1-B, which reads grants |
| L2 | With umask 002, new or cloned config files are refused until `chmod go-w` | Documented |
| L3 | A failed write to stdout does not change the exit code | Fix in M1-E |
| L4 | Output filesystem type is not probed | M1-E |
| L5 | Redaction is pattern-based and incomplete | By design |
| L6 | Fatal Go runtime errors bypass the exit-code mapping | Documented |
| L7 | `64:ff9b:1::/48` embedded forms are not decoded in the resolver denylist | M1-C |
| L8 | Blocked address list not yet checked against provider documents | M1-C |
| L9 | Go download verified by checksum from the same origin, not by signature | Accept or add |

## Proposed decision
**M1-A: GO for independent review.** Proposed GO only if the reviewer accepts G1-G13 and
L1 gets a decision. CI and arm64 results are still missing. M1-B and later: NO-GO.

---
## Correction and status, added 2026-12-04 (the text above is unchanged)
- **Repository.** The statement "No remote repository or push" was true when written.
  Afterwards, on the owner's instruction, `main` at `43145d9` was pushed to
  `github.com/umairmd385/infraguard`. No remediation commit has been pushed.
- **CI.** The push should have triggered the workflow. **No result is available:** the
  local `gh` account and unauthenticated API both return "not found". CI is neither
  passed nor failed as far as this record knows.
- **Independent review of `43145d9`: M1-A acceptance NO-GO.** The reviewer verified the
  archive checksum and inspected source, but could not run the Go suite because the
  toolchain was unavailable in their environment.
- **L1** was worded too broadly, and **L10** (`link/..`) was found after this report.
- **M0 approval** was recorded from a pasted prompt. The reviewer notes that explicit
  owner confirmation must come from the owner; **it is still outstanding**.

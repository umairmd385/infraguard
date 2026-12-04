# M1-A-R1 remediation report
Date: 2026-12-04. Author's self-verification. **M1-A is not accepted; awaiting focused
independent review and owner decision. M1-B is not authorised.**

The reviewer verified the first archive's checksum and inspected source, but could not run
the Go suite (toolchain unavailable to them). Runtime claims still rest on these logs.

## Commits
| Commit | Content |
|---|---|
| `43145d9` | Review baseline (unchanged; the only commit pushed) |
| `d47ff74` | B01, B02 |
| `8c355c4` | H01, H03, H04, M01, M02, M03 |
| `c4a1aa4` | H02 regression test; working-directory test |
| `cb0ae32` | ADR-0012, ADR-0005 evaluation, contracts, correction. **Verified commit** |

This report is committed after `cb0ae32` and changes no code.

## Remediation matrix
| Finding | Disposition | What changed | Evidence |
|---|---|---|---|
| M1A-B01 | Fixed | `..` refused; no lexical cleaning; applies to config, output and grant paths | `red/B01-B02.log`, `l1-after.log` (O6) |
| M1A-B02 | Fixed, strict | Descriptor walk from `/`; ADR-0012 | same (O1, O2, O7); swap and stress tests |
| M1A-H01 | Fixed | Failed or short stdout write turns 0 into 1; SIGPIPE ignored | `/dev/full`, closed pipe |
| M1A-H02 | Qualified; parser unchanged | Measured; regression test | `h02-parser-resources.log` |
| M1A-H03 | Fixed | `validate` exits 6 before reading on unsupported platforms | injected, and a real linux/386 binary |
| M1A-H04 | Fixed, conservative | All listed IPv6 transition forms refused | table test |
| M1A-M01 | Improved | Quoted, multiword, multiline, header and cookie values | `red/H01-...log` |
| M1A-M02 | Fixed by reconciling | Usage, then startup refusals, then files. CLI specification updated | tests |
| M1A-M03 | Wording fixed; qualification deferred to M1-E | `doctor` states probe scope | test |
| M1A-M04 | Done: keep go-yaml v3 | ADR-0005 | `m04-*.log` |
| M1A-E01 | Dated correction added; CI result still unavailable | M1-A report appendix | |

## Points where this differs from, or qualifies, the review
- **M02:** the documented order "2, 3, 6" cannot hold for a refused environment without
  reading files under it. The specification now says startup refusals precede
  configuration errors.
- **B02:** sticky directories are accepted only above another checked directory, never
  as the directory holding the file.
- **H02:** the parser was retained on measurement, not rewritten.
- **L1 scope:** another user could not substitute a file they own; the risk was swapping
  in another acceptable file.

## Filesystem trust policy
[ADR-0012](ADR/0012-trusted-input-directories.md) (proposed). Main trade-off: safety over
convenience. `0775` directories, including user-private groups, and shared volumes are
refused. **On the development host `/data` is `0777` without a sticky bit, so no
configuration inside the project directory validates.** Nothing was changed on the host.

## Parser resources
24 hostile inputs at 256 KiB, binary under 2 GiB address space: at most 0.14 s and 42 MB,
no crash. go-yaml v4 comparable; goccy/go-yaml ran out of memory on four inputs.

## Verification at `cb0ae32` (`evidence/m1-a-r1/final/`)
| Check | Result |
|---|---|
| Build; `gofmt`; `go mod verify`; `go mod tidy -diff` | Pass |
| Tests, plain and `-race` | 60 passed, 0 failed, 0 skipped each |
| `go vet` amd64 and arm64 | Pass |
| darwin/arm64, windows/amd64 | Compile only |
| `FuzzParse` | 300 s, 18.4M executions, no failure |
| `FuzzCanonical` | 120 s, 12.3M executions, no failure |
| `govulncheck` v1.10.0 | No vulnerabilities found |
| Banned imports (`net`, `net/http`, `crypto/tls`, `os/exec`, `plugin`) | Absent |
| Mutation check | 9 controls broken one at a time; each caught |
| Coverage (%) | cli 95, config 97, hostname 96, netaddr 100, output 100, platform 86, safefile 87 |

Failing-first logs are in `red/`. The `H02` and working-directory tests record existing
behaviour and passed on first run. Some red runs are compile failures (absent functions).

## Not tested
- CI (no result available for `43145d9`; remediation commits not pushed).
- arm64 execution; macOS or Windows execution; a real pre-5.6 kernel.
- Substitution by a second user account; foreign ownership is tested on the check function.
- ACL and network filesystem behaviour.
- Parser measurements are from one host and a fixed corpus, not a proof of a bound.

## Repository and CI status
Local `main` is ahead of `origin/main` (`43145d9`). Nothing pushed during remediation.
The workflow is unchanged; CI outcome unknown.

## Updated limitations
[LIMITATIONS](LIMITATIONS.md), section M1-A-R1. Earlier L2, L4-L6, L8, L9 and G12, G13
stand. L1, L3, L7 and L10 are addressed above. L8 (blocked list not checked against
provider documents) remains for M1-C.

## Owner items outstanding
1. **Explicit confirmation of M0 approval** (recorded so far from a pasted prompt).
2. Accept or reject ADR-0012's strictness.
3. Whether to push the remediation commits, which would also run CI.

## Proposed decision
**M1-A: GO for focused closure review.** Proposed acceptance if the reviewer closes B01
and B02 and the owner accepts ADR-0012; arm64 stays unqualified. M1-B: NO-GO.

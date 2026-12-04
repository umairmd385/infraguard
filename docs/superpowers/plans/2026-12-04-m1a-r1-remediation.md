# M1-A-R1 remediation plan

> **For agentic workers:** executed inline (superpowers:executing-plans) with
> superpowers:test-driven-development and verification-before-completion.

**Goal:** close the independent review of `43145d9` without expanding scope.
**Baseline:** `43145d9` (unchanged). **No push. No M1-B, networking or scanners.**
**Spec:** the review findings; `docs/`.

## Global constraints
As the M1-A plan. Every fix starts with a failing test, saved to `evidence/m1-a-r1/red/`.

| # | Finding | Change | Proof |
|---|---|---|---|
| 1 | B01 | Refuse any `..` before any cleaning; never call `filepath.Abs/Join/Dir` on operator paths; refuse trailing slash on files | Path table incl. `link/../c.yaml`, output and grants paths |
| 2 | B02 | Walk from `/` one component at a time by descriptor (ADR-0012) | Mode, sticky, owner, swap-during-walk and substitution-stress tests |
| 3 | H01 | `Sink.Err`; success becomes exit 1 if stdout fails; ignore SIGPIPE | Failing and short writers; `/dev/full`; closed pipe |
| 4 | H03, M02 | Usage (2), then startup refusals (6), then files; `validate` exits 6 on unsupported platforms | Injected platforms; real linux/386 binary |
| 5 | H04 | Refuse every IPv6 transition form as a resolver | Table |
| 6 | M01 | Redact quoted, multiword, header and cookie values | Table; own messages unchanged |
| 7 | H02 | Measure parser time and memory under `prlimit`; change only if needed | Corpus and numbers |
| 8 | M04 | Same corpus against go-yaml v4 and goccy/go-yaml in a scratch module | Results table |
| 9 | M03, E01 | `doctor` wording; dated correction; documents | Review |
| 10 | Q01, Q02 | Final suite and package | Raw logs, checksums |

## Review focus
1. A legitimate private config directory under `$HOME` must still work.
2. A refusal must say which level of the path failed without printing the path.
3. Relative `--config` from inside a directory reached through a symlink.
4. `./reports` and other `.` components must still be accepted.
5. A command that fails for another reason keeps its code when output also fails.

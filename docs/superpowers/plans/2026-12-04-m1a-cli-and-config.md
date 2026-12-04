# M1-A: CLI and strict configuration, implementation plan

> **For agentic workers:** executed inline (superpowers:executing-plans) with
> superpowers:test-driven-development. The owner authorised M1-A to run without a separate
> plan approval and requires a stop for independent review at the end.

**Goal:** `infraguard version | validate | doctor`, fail-closed, offline.
**Spec:** `docs/` (M0 baseline commit), mainly CONFIG-SPECIFICATION, RESOURCE-LIMITS,
ADR-0005, ADR-0007, ADR-0010, SAFETY-CONTRACT, PLATFORM-SUPPORT.

## Global constraints
- Module `example.invalid/infraguard`; Go 1.27.4; dependencies only
  `go.yaml.in/yaml/v3`, `golang.org/x/net` (idna), `golang.org/x/sys`.
- The shipped binary must not import `net`, `net/http`, `crypto/tls` or `os/exec`.
- Exit codes: 0, 1, 2, 3, 6. Errors never echo configuration values or paths.
- Tests offline. No `audit`, no DNS, no scanner code, no empty packages.

## Tasks (each: failing test, run, implement, run, commit)
| # | Package and interface | Tests prove |
|---|---|---|
| 1 | `internal/output`: `Redact(string) string`, `Clean(string) string`, `New(w) *Sink`, `(*Sink).Line(format, args...)` | AT-17: secrets redacted, control characters stripped, 1 KiB bound |
| 2 | `internal/hostname`: `Canonical(string) (string, error)` | S02 table and fuzz |
| 3 | `internal/netaddr`: `ParseResolver(string) (netip.AddrPort, error)` | N40, N42 (config values) |
| 4 | `internal/safefile`: `Read(path string, max int64) ([]byte, error)`, `CheckNoSymlinks(path string) error` | AT-14 inputs, size limit |
| 5 | `internal/config`: `Parse([]byte) (*Config, error)`, `Load(path) (*Config, error)`, `*Error{Kind, Field, Line, Msg}` | AT-19, AT-20, every CONFIG fixture, defaults and limits, fuzz |
| 6 | `internal/platform`: `Probe(Env) []Result`, `Supported(os, arch) error` | AT-24 with injected failures |
| 7 | `internal/cli` + `cmd/infraguard`: `Run(args, stdout, stderr, Env) int` | exit codes, N30, AT-17 on built binary, panic to 1, AT-21 import check |
| 8 | CI workflow, `LICENSE`, `README.md`, dependency review, evidence, report | build, race, vet, govulncheck, fuzz |

## Review focus
1. Config created with umask 002 (mode 0664) must be refused with a message saying how to fix it.
2. A config that needs a grant must never validate successfully.
3. YAML type coercion (`name: 123`, `yes`, quoted numbers) must be rejected.
4. A very large CIDR or many CIDRs must not overflow the target count.
5. Unknown keys that contain secret-looking text must not be echoed.

## Interpretations and design gaps (for the reviewer)
| ID | Gap in the approved design | M1-A choice (fail closed) |
|---|---|---|
| G1 | "Modules must be implemented in this build": none is until M2 | Accept the four baseline module names; reject all others |
| G2 | Modules are defined only for `baseline` | `passive`, `active`, `repository` rejected as not available (exit 2) after combination checks |
| G3 | Grants cannot be verified before M1-B | Any config needing a grant exits 3; the grants file is not opened |
| G4 | "Zero is an error" conflicts with `retries: 0` default | `retries`, `dns_retries` allow 0 |
| G5 | "Targets per run" not defined for CIDRs | Names plus addresses covered by `cidrs` |
| G6 | PLATFORM-SUPPORT lets `validate` run unprotected off Linux, which conflicts with no silent fallback | Refuse with exit 6. **Deviation; needs owner decision** |
| G7 | Resolver denylist checks only `::ffff:` mapped forms | Also refuse blocked IPv4 embedded in `64:ff9b::/96`, `::/96` and `2002::/16` |
| G8 | No check IDs exist yet | `additional_mandatory_checks` must be empty |
| G9 | `follow_redirects` is an M2 feature | `true` rejected |
| G10 | No external dependencies are declared yet | No binary manifest; `doctor` reports none |

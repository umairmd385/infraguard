# M1-E: evidence and secure storage, implementation plan

> **For agentic workers:** executed inline (superpowers:executing-plans) with
> superpowers:test-driven-development and verification-before-completion. Stop for
> independent review at the end.

**Goal:** a run directory that records an audit trail and evidence and publishes a report,
such that nothing incomplete can be read as complete.
**Spec:** ADR-0007, 0008, 0012; SAFETY-CONTRACT; RESOURCE-LIMITS; FINDINGS-SCHEMA.
**Constraints:** no network, no new dependency, no new CLI command (no run exists before
M1-D). Linux only. Limits are the fixed RESOURCE-LIMITS values.

## Packages
| Package | Contents |
|---|---|
| `internal/findings` | states, evidence capture and redaction, finding validation, fingerprint v1, collector limits, report schema |
| `internal/audit` | bounded hash-chained JSON-lines ledger: writer and verifier |
| `internal/store` | output root, run directory, evidence files, publication, inspection |
| `internal/safefile` | adds opening or creating a verified output root |

Tasks, each failing test first (logs in `evidence/m1-e/red/`): findings; audit; store;
fault injection, process-kill and limit tests; documents, verification, package.

## Conflicts and gaps found, and their resolution
None changes a security contract; each is the same or stricter.
| ID | Issue | Resolution |
|---|---|---|
| E1 | FINDINGS-SCHEMA puts evidence inside findings; the brief asks for evidence files | Both: each item is persisted when collected, and embedded in its finding |
| E2 | ADR-0007 preallocated reserve | One 1 MiB reserve file, released before the final writes. Freed space can still be taken by others |
| E3 | `validate` accepts an existing report directory with mode 0755; ADR-0007 requires 0700 | Unchanged in `validate`; the store refuses. Documented |
| E4 | ADR-0007 parent rule versus ADR-0012 | ADR-0012 walk; then the root must be owned by the user, mode exactly 0700 |
| E5 | Missing output directories | Created 0700, one verified step at a time |
| E6 | "Local filesystem" is not defined | Only the ext2/3/4 family is accepted. tmpfs, overlay, XFS, btrfs, network and FUSE are refused until qualified |
| E7 | ADR-0007 says only `report.json` counts | Stricter: complete only if the audit chain also holds the report digest and a following `run-end` |
| E8 | Coverage and outcome computation | M1-D computes; M1-E rejects inconsistent reports |
| E9 | Exit code for low disk space | The store returns an error; mapping arrives with the run command at M1-D |
| E10 | Mid-run persistence failure must stop traffic | The store's context is cancelled with the first failure; netguard must derive from it (M1-C) |

## Review focus
1. A crash at every step of publication.
2. A report that claims `complete` or `no_findings` while checks failed or were omitted.
3. Secrets arriving in header values, URLs, titles or error strings.
4. A run directory or audit file replaced while the run holds it open.
5. A second run with the same identifier.

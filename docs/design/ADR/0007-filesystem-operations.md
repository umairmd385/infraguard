# ADR-0007: Directory-handle filesystem operations
Status: Accepted at M0 (2026-12-04). Resolves M0-B06.

**Decision (Linux).**
- Open the output root once, refusing symlinks in every component
  (`openat2` with `RESOLVE_NO_SYMLINKS`). Keep the descriptor; all later operations are
  relative to it, so renaming or replacing the path cannot redirect writes.
- Each parent must be owned by the user or root and not group/world writable (sticky
  directories excepted). The root must be owned by the user, mode 0700. An existing
  root with other ownership or mode is refused, never silently changed.
- Run directory: `mkdirat`, 128-bit random run ID, fails if it exists.
- Files: `O_CREAT|O_EXCL|O_NOFOLLOW`, 0600. After open, `fstat`: regular file, expected
  owner, link count 1.
- Input files: open with `O_NONBLOCK|O_NOFOLLOW`, require a regular file, link count 1,
  not group/world writable, within size limit; read once.
- Publication: write `report.json.partial`, `fsync`, rename without replacing
  (`renameat2 RENAME_NOREPLACE`), `fsync` the directory. Only `report.json` counts.
- Space: reserve room for the terminal audit record and an incomplete-report summary
  by preallocating at start.
- Cleanup: only this run's temporaries. Leftover directories are never deleted
  automatically.

**Alternatives.** `lstat` then open (v1 wording): time-of-check race. Go `os.Root`:
portable and prevents escaping the root, but follows symlinks inside it and does not
cover parent ownership; may be used underneath where it meets these rules. SQLite
store: unnecessary before M6.

**Residual risk.** Root or the same user can still alter files. Network and FUSE
filesystems may not honour `fsync`, rename or permissions; unsupported. Deleted data is
not securely erased.

**Amendment (M1-A-R1).** Input paths and parent directories follow ADR-0012.

**Implementation (M1-E).** A report is complete only if the audit ledger also records its
digest and a following `run-end` (stricter than "only `report.json` counts"). The root
must be the user's with mode exactly 0700 and is never changed; missing directories are
created 0700. `validate` still accepts a wider mode on an existing directory; creating a
run does not.

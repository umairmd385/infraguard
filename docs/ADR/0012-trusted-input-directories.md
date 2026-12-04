# ADR-0012: Path contract and trusted directory chain for input files
Status: Accepted by the owner 2026-12-04. Resolves M1A-B01 and M1A-B02. Extends ADR-0007.

**Path contract.** Operator paths containing a `..` component are refused. Paths are never
cleaned with `filepath.Abs`, `Join` or `Dir`; only empty and `.` components are dropped.
A relative path starts at the kernel's working directory. A file path may not end in `/`.

**Directory trust.** Starting at `/`, each component is opened relative to the held
descriptor of its parent (`openat2`, `RESOLVE_NO_SYMLINKS`) and checked on that
descriptor:
- a directory, owned by the effective user or root;
- not group or world writable, **except** that a sticky directory is accepted when it is
  not the final directory. There, others cannot rename or remove the next entry, and that
  entry's own owner and mode are then checked;
- the directory holding an input file, and the last existing directory of an output path,
  may not be group or world writable at all, sticky or not.

The file is opened relative to the held parent and keeps the same-descriptor checks.
POSIX ACL write grants appear in the group mode bits (the mask) and are therefore refused.
Applies to configuration and the output path now; grants and approval documents (M1-B)
must use the same functions. Repositories (M4) need their own review: their contents are
untrusted by design.

**Refused layouts and operator action.**
| Layout | Action |
|---|---|
| umask 002 directories (`0775`), including user-private groups | `chmod g-w` on your own directory, or keep configs elsewhere |
| A shared parent such as a `0777` data volume | Keep configs under a private chain, for example below your home directory |
| Config directly in `/tmp` | Use a `0700` subdirectory |
| Directory owned by another account, or unmapped owner in a container | Copy to a directory you own |

InfraGuard never changes ownership or permissions.

**Alternatives.** Check only the immediate directory: a writable ancestor can still rename
it. Accept user-private group writes: group membership cannot be established reliably.
Trust any sticky ancestor without checking the child: rejected. Expected digest on the
command line: useful later, not a default protection. A `--insecure` override: rejected.

**Residual risk.** The operator's own processes and root are not defended against. ACL
types not reflected in mode bits (such as NFSv4) are not seen. The output check is point
in time; holding the descriptor is M1-E. Strictness will refuse some legitimate setups.

# ADR-0015: `scan` may run the built-in collector scripts
Status: Accepted 2026-12-24. Implemented.

**Decision.** One package, `internal/collect`, may import `os/exec`. It runs `bash` with a
script embedded in the binary, and nothing else. This is a narrow exception to the rule in
`netguard/boundary_test.go`, to `TestShippedBinaryNetworksOnlyThroughNetguard` in
`cmd/infraguard/main_test.go` and to SAFETY-CONTRACT S09; it covers `scan` only. The second
test checks the packages linked into the binary: of those outside the standard library, this
module's and its dependencies', only `internal/collect` may import `os/exec`. `plugin` stays
refused, and the networking checks are unchanged.

- `bash` is resolved to an absolute path and started with `--noprofile --norc`.
- No user text is placed in the argument list. Choices such as the kubectl context are
  passed in the environment.
- Variables that make a shell or Python load other code (`BASH_ENV`, `ENV`, `SHELLOPTS`,
  `BASHOPTS`, `BASH_FUNC_*`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`) are removed, and
  the script runs in a private temporary directory.
- `kubectl`, `aws` and `python3` are found through the user's `PATH`, as with `run.sh`.
- The user can print the script with `infraguard scan --show-script KIND`.

**Alternatives.** Print the script for the user to pipe into `bash`: no rule change, but
collecting is then not one command. Call cloud and cluster APIs from Go: large
dependencies, and a second set of collectors to keep in step with the first.

**Consequences.** The binary now starts other programs when asked to scan live. Those
programs open their own connections with the user's credentials, outside `netguard`; `scan`
claims no scope control, approval or tamper evidence. `audit` is unchanged and still starts
no collector.

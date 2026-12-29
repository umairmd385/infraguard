# Running the tests (M2-0 P2)
```bash
make test
```
That runs `scripts/test.sh`, the same entrypoint CI uses. Do not use `go test ./...`: the `internal/netguard` fixtures replace the destination policy and **fail** (by design) wherever the machine has a network.

## Prerequisites
| Need | Why | Set up |
|---|---|---|
| Linux, `go`, `python3`, `iproute2`, `util-linux` (`unshare`), `findmnt`, `tar`, `jq`, `git` | harness and qualification scripts | distribution packages |
| `TMPDIR` on **ext4**, every directory in its path writable only by you or root | the report store refuses other filesystems; elsewhere its tests would skip | `mkdir -p -m 700 ~/.cache/infraguard-tmp && export TMPDIR=~/.cache/infraguard-tmp` |
| Unprivileged user, network, mount and pid namespaces | fixture isolation | Ubuntu 24.04+: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (disposable or development machines only) |
| A clean checkout | Go files left under the ignored `evidence/` directory break package discovery, and that error is not bypassed | `git clone` or `git worktree add` |

A missing prerequisite ends with `BLOCKED` (exit 3); an unexpected skip with `INCOMPLETE` (exit 5). Neither is a pass.

`make test` includes the collector tests; `python3 scripts/infra/test_collectors.py` runs them alone.
After changing commands or flags, regenerate the reference with
`go run ./tools/clidoc -out docs/reference/CLI-REFERENCE.md`.

## Other entrypoints
| Command | What |
|---|---|
| `make release-boundary` | release-boundary verification of the shipped command |
| `bash scripts/fixture/run-fixture-tests.sh --run '^TestName$' ./internal/netguard` | one netguard test |
| `bash scripts/qualification/run-mutations.sh [--id ID] [--milestone M]` | mutation qualification (no selector: the whole manifest) |
| `bash scripts/qualification/packet-capture.sh` | packet-level qualification |

Review artifacts and evidence belong in `evidence/` of a working copy that is not used for qualification, or outside the repository; never put Go files there in a checkout you test from.

## Releases

`scripts/release/package-release.sh` builds static `linux/amd64` and `linux/arm64` binaries, inspects them and writes `infraguard.cdx.json` and `SHA256SUMS`. The release workflow requires qualification of the tagged commit and a matching release key pair. It signs and verifies the artifacts and runner-generated build metadata before publishing a pre-release. See [Production readiness](PRODUCTION-READINESS.md) for key setup and open gates.

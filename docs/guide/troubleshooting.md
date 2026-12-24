# Troubleshooting

[Getting started](getting-started.md)

Start with `infraguard doctor`, and `infraguard help <command>` for a command's flags.

| You see | Why | What to do |
|---|---|---|
| `command not found: infraguard` | `~/.local/bin` is not on your `PATH` | `export PATH="$HOME/.local/bin:$PATH"` and add it to your shell's startup file |
| `a directory in the path is writable by other users` | InfraGuard will not use files others could change | `chmod go-w` that folder, or work under your home folder |
| `file is group or world writable` | Same, for a file | `chmod go-w FILE` |
| `refusing to start: ... GODEBUG` | `GODEBUG` is set | Run with `env -u GODEBUG infraguard ...` |
| `these files already exist and are never overwritten` | The workspace already exists | Use a new `--dir` |
| `... is not authorized to run` | The approval expired or its document changed | Run `init` again in a new `--dir` with a current approval |
| `UNKNOWN snapshot_incomplete` | The collector could not read something | Read its `WARNING` lines and grant that access |
| `SKIPPED snapshot_stale` | The snapshot is older than allowed | Collect again, or run `run.sh` |
| `ERROR snapshot_target_mismatch` | The snapshot is of another account, cluster or host | Check your credentials or context |
| AWS run incomplete for one region | That region is unreachable or denied | See [regions](aws.md#regions) |
| `SKIPPED binary_unavailable` (web scan) | Nuclei is missing or is another version | See [web scan](web-scan.md) |
| `name not found` or timeouts on domain checks | The resolver cannot answer | Try `dns.resolver` in the config |

Still stuck? Open an issue with the command and its output, after removing names and addresses. Report security problems as described in [SECURITY.md](../../SECURITY.md).

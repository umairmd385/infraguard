# Check a Linux or Docker host

[Getting started](getting-started.md) · [Results](results.md) · [Troubleshooting](troubleshooting.md)

**Checks:** Docker daemon exposure and risky containers (running and stopped), kernel settings (sysctl), SSH server settings.

No approval is needed for the machine you are on.

```bash
infraguard init --dir ~/ig-host
~/ig-host/run.sh
```

It needs `python3`; `docker` and `sshd` are read where present. To read everything, you may need to run as a user who can see the SSH and Docker settings. What cannot be read is reported as `UNKNOWN`, not as passed.

## Another machine, or a mounted filesystem

Copy `collect/collect-snapshots.sh` to that machine, run it, and put the output in the workspace as `snapshots/host.json`, or point it at a mounted filesystem:

```bash
INFRAGUARD_HOST=web-1 INFRAGUARD_HOST_ROOT=/mnt/web-1 bash collect/collect-snapshots.sh snapshots/host.json
infraguard audit --config host.yaml
```

The name in `INFRAGUARD_HOST` must match the one in `scope.hosts`, and the snapshot must be less than an hour old.

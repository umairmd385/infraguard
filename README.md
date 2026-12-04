# InfraGuard (working name)

Status: **pre-release, milestone M1-A.** It validates configuration and checks the host.
**It performs no assessment and has no network or program-execution capability.**

```bash
make build
```

```bash
./bin/infraguard doctor
```

```bash
chmod 600 configs/example.yaml
```

```bash
./bin/infraguard validate --config configs/example.yaml
```

Requires Go 1.27.4 and Linux (amd64 or arm64). Configuration files must be regular files
owned by you or root, without group or world write permission, with no symlink in the
path. With a umask of 002, new files need `chmod go-w`.

Exit codes in this build: 0 ok, 1 internal error, 2 invalid configuration or usage,
3 authorization not established, 6 host requirement unmet.

A valid configuration is not an authorization, and nothing here says a system is secure.

Design: [docs/](docs/). Limits: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
Security: [SECURITY.md](SECURITY.md). Licence: [Apache-2.0](LICENSE).

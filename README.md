# InfraGuard (working name)

Status: **pre-release, milestone M1-E (awaiting review).** It validates configuration and
grants, plans offline and checks the host. Audit and report storage exists as a library;
no command uses it yet.
**It performs no assessment and has no network or program-execution capability.**

```bash
make build
```

```bash
./bin/infraguard doctor
```

Requires Go 1.27.4 and Linux (amd64; arm64 is not yet runtime-qualified). A configuration
file must be a regular file owned by you or root, not group or world writable, with no
symlink or `..` in its path, and **every directory above it** must also be owned by you or
root and not writable by others
([ADR-0012](docs/ADR/0012-trusted-input-directories.md)). A `0775` checkout or a shared
volume is refused; copy the file to a private directory, for example:

```bash
install -D -m 600 configs/example.yaml "$HOME/infraguard-config/example.yaml"
```

```bash
./bin/infraguard validate --config "$HOME/infraguard-config/example.yaml"
```

Print an offline plan:

```bash
./bin/infraguard plan --config "$HOME/infraguard-config/example.yaml"
```

A private network needs a grant: see [configs/private-baseline](configs/private-baseline/)
(example values only) and [AUTHORIZATION-MODEL](docs/AUTHORIZATION-MODEL.md).

Exit codes in this build: 0 ok, 1 internal error, 2 invalid configuration or usage,
3 authorization not established, 6 host requirement unmet.

A valid configuration is not an authorization, and nothing here says a system is secure.

Design: [docs/](docs/). Limits: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
Security: [SECURITY.md](SECURITY.md). Licence: [Apache-2.0](LICENSE).

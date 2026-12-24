# Check catalogue and registry (M2-0 P8)

## Catalogue
`internal/planner` holds it, in output order (D-M2-1). Mandatory per ADR-0008.

| Check | Module | Mandatory |
|---|---|---|
| `dns.resolution` | dns | yes |
| `dns.zone`, `dns.caa`, `dns.dnssec` | dns | no |
| `email.mx`, `email.spf`, `email.dmarc`, `email.dkim` | email | no |
| `tls.certificate`, `tls.protocols` | tls | yes |
| `http.response` | http | yes |

All eleven are registered by `internal/cli/wire.go`. `internal/planner` also holds
separate passive, active, repository, AWS, Kubernetes and host catalogues; those are not
run through this registry.

Planned is not implemented. Each selected module's checks are planned for each authorized
domain; address ranges have none, as before. What a check may do is still decided by the
guard from its module (ADR-0011). `email.records` no longer exists.

## Registry
`engine.NewRegistry(registrations...)` is the only way to register. One bad registration
refuses all of them (`engine.ErrRegistration`):
- an identifier not in the catalogue, or registered twice;
- no implementation (nil, or a nil pointer);
- a type not from a package under `internal/checks/` (unnamed types included);
- an empty version.

Nothing registers itself and no environment variable is read. The shipped `audit`
registers the eleven checks through `registerChecks` in `internal/cli/wire.go`, the only
file outside the namespace that may import a check package (`docs/design/CHECK-BOUNDARY.md`).
A planned check that is not registered is `SKIPPED not_implemented`.
The supervisor takes its checks from `Supervisor.Registry`, the validated set, and from no
other production source. The fixture build supplies inert checks by setting
`Supervisor.Checks` from its own approved file through the `checksFor` hook, which the
release boundary keeps out of ordinary builds. Giving the supervisor both is refused, and
`tools/boundarycheck` refuses production code that sets `Checks` by literal or assignment
(IG-M2-P8-L02).

## Since P9
- The observation scope is supplied by `expectWithGuard` in `internal/cli/wire.go`, and
  `no_dkim_selectors_declared` and `no_zone_data_at_name` exist
  (`docs/design/RESOLUTION-OBSERVATION.md`).

## Requirements carried from P9 planning (not re-verified here)
- An individually abandoned operation leaves an intent without outcome: its check must be
  error or incomplete, never PASS (IG-M2-P3R1-L02).
- Caller deadline, operation deadline, cancellation, and run expiry or revocation must be
  told apart or the semantics accepted (IG-M2-P4-L02).

# M2-0 P2: fixture capability inventory
Taken at the start of P2.1 on `m2/p1-destination-policy` (base `c07773b`). Method: `grep` for build tags, `os.Getenv`/`LookupEnv`, unexported override fields and package-level hooks, then confirmed by reading each site. "In the release build" means compiled into `go build ./cmd/infraguard` with no tags.

## Build tags
| Tag | File | In the release build | Effect |
|---|---|---|---|
| `infraguard_testchecks` | `internal/cli/checks_testhook.go` (the only file) | **No** | Replaces `checksFor` with checks that send nothing; reads `INFRAGUARD_TEST_CHECK`; under mode `slow-publish` replaces `during`. Used by `withTestChecks` in `cmd/infraguard/*_linux_test.go`, which builds a separate binary with `-tags infraguard_testchecks`. |
| `linux`, `!linux` | store, safefile, platform | Yes (OS selection, not fixtures) | Not a fixture capability. |
| `linux && !infraguard_testchecks` | `internal/cli/audit_linux_test.go` | test file | Keeps the tagged build from compiling tests that assume no checks. |

## Environment variables read by non-test code
| Variable | Where | Meaning |
|---|---|---|
| `INFRAGUARD_TEST_CHECK` | `checks_testhook.go` only (tag-gated) | Selects the fixture check behaviour. **Absent from the release binary** (checked: string search, `go version -m`, structural scan). |
| `GODEBUG`, `SSL_CERT_FILE`, `SSL_CERT_DIR` | `internal/netguard/guard.go` `open` | **Refused**: if set, `Open` fails with `ErrEnvironment`. They are not switches. |
| the config's own lookup | `cmd/infraguard/main.go` passes `os.LookupEnv` | Secret references by name (never values). Not a fixture switch. |

`INFRAGUARD_QUALIFY`, `INFRAGUARD_REAL_FS`, `INFRAGUARD_CROSS_PROCESS` appear only in `_test.go` files and scripts; they gate whether qualification tests run, and cannot change production behaviour.

## Unexported fixture settings in production types
| Setting | Type | Production value (`open`) | Who may assign it |
|---|---|---|---|
| `Guard.permit` | `func([]netip.Addr) bool` | `run.ScopePermitsAll` | production: only `open`; tests: in-package `_test.go` files |
| `Guard.port` | `uint16` | `443` | same |
| `Guard.roots` | `*x509.CertPool` | `nil` (system trust store) | same |
| `Guard.resolver` | `netip.AddrPort` | the validated configuration value, else the system resolver | production: only `open`; tests: `dial_test.go`, `inflight_linux_test.go`, `pace_test.go` |
| `Guard.rates` | pacing settings | from the validated assessment settings | tests set `unpaced`; not a destination or trust bypass |

These are compiled into the release binary (a struct field cannot be tag-gated without a second `Guard` type) but are unreachable from it: no production code assigns them outside `open`. P2.1 proves that **structurally** (`tools/boundarycheck`, see the contract) instead of by absence of symbols.

## Package-level hooks
| Hook | Package | Default | Assigned by |
|---|---|---|---|
| `checksFor` | `internal/cli` | no checks (D-1) | `checks_testhook.go` (tag-gated) and tests |
| `during` | `internal/cli` | no-op | `checks_testhook.go` (tag-gated) and tests |
| `duringAudit` | `internal/cli` | no-op | tests |

## Destination-policy overrides
There is **no** override of the destination policy in production code (P2-R1 inventory of every sensitive test override is at the end): `PublicDestination` and `PrivateDestination` take no switch, and `Guard.permit` is the only seam. Fixtures that replace it (permit every address, so a loopback listener can be dialled): `dial_test.go`, `r1_test.go`, `review_test.go`, `ledger_linux_test.go`, `inflight_linux_test.go` in `internal/netguard`. Before P2.1 these ran in the ordinary network namespace; any bug in a fixture could have reached an external host. After P2.1 each calls `requireIsolatedFixture(t)` first.

## Helpers that start network listeners
`internal/netguard` (`newServer` DNS server, TLS targets, `silent`/`hang` servers on loopback), `internal/engine/netguard_linux_test.go` (a UDP listener standing in for a resolver). Engine uses the production policy with a loopback resolver and sets no override.

## Result of the inventory
1. Exactly one fixture build tag, one fixture file, one fixture environment variable, and all three are absent from a release build.
2. Three unexported destination/trust fields and three hooks exist in release code; none is assignable from production source outside the constructor and the tag-gated file.
3. Five test files replace the destination policy; they now run only in a verified no-egress namespace.

## P2-R1: every sensitive override, and its gate (IG-M2-P2-H05)
`tools/boundarycheck` requires `requireIsolatedFixture(t)` earlier in the same top-level function than any assignment to `permit`, `port`, `roots` or `resolver` (or a `Guard` literal naming one) in `internal/netguard/*_test.go`.
| Override | Test files |
|---|---|
| `permit` (all addresses) with `port`, `roots` | `dial_test.go`, `r1_test.go`, `review_test.go`, `ledger_linux_test.go`, `inflight_linux_test.go` |
| `permit` (counted or production function), `port` | `dial_test.go` |
| `roots` only | `dial_test.go`, `packet_linux_test.go` |
| `resolver` | `dial_test.go`, `inflight_linux_test.go`, `pace_test.go` |

The submitted P2 left the `resolver` overrides and the packet test's root override without the gate. The packet test keeps its own capture namespace (`packet-capture.sh`), which now mounts `/proc`, runs the verifier inside the finished root and uses the same gate. A fixture resolver supplied through the **configuration** (loopback, used by most netguard and engine tests) goes through the production validation path and is not an override; netguard tests run in the namespace regardless, engine's use the production destination policy.

## Residual risk
- Syntactic checks only: reflection, `unsafe`, method values, aliases of `Guard`, wrapper packages and writes through a pointer to a field are not seen (P7).
- `engine` and `cli` tests run outside the namespace with the production destination policy and a loopback resolver.
- The verifier shows the state of one namespace at one moment; it is not a defence against a kernel or namespace-escape fault.
- The harness trusts the tools on `PATH` (`mount`, `unshare`, `go`, `python3`); a hostile build machine is out of scope.
- `FIXTURE_EVIDENCE_DIR` (output location) is the only environment input of the fixture runner besides `TMPDIR`; neither affects what counts as a pass.


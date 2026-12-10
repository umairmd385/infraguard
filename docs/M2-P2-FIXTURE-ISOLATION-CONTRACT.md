# M2-0 P2: production and fixture capabilities; isolation contract
Closes the P2 part of IG-M2P-07 (structural enforcement and positive controls, not symbol scanning alone). P7 (import and network boundaries, including wrapper packages) is separate and is not done here.

## Separation
| Capability | Production build | Fixture | Enforced by |
|---|---|---|---|
| Check supplier, hooks | `checksFor` = none; `during` = no-op | only under build tag `infraguard_testchecks`, only in `internal/cli/checks_testhook.go` | `boundarycheck`: tag adds only the approved file; the file is absent from every default build; no production assignment to a hook |
| Fixture environment switches | none are read | `INFRAGUARD_TEST_CHECK` in the tagged file | `boundarycheck`: no fixture-switch string and no `os.Getenv`/`LookupEnv`/`Environ` outside two approved files; release run with the switches set still exits 4 and sends nothing |
| Destination and trust overrides | `permit`, `port`, `roots` set only by `open` | tests set them | `boundarycheck`: no assignment or `Guard{...}` literal naming them outside `open` in non-test code |
| Testing packages | not linked | tests | `boundarycheck` and `go list -deps ./cmd/infraguard`: no `testing`, `net/http/httptest`, `testing/*` |
| Network | the shipped command sends nothing | fixtures talk to loopback only | no-egress namespace (below) |

## Isolation contract for fixtures that replace the destination policy
1. A fixture that replaces `permit`, `port` or `roots` calls `requireIsolatedFixture(t)` first. It reads the process's own `/proc/net/dev`, `/proc/net/route`, `/proc/net/ipv6_route` and **fails** (never skips) unless only loopback exists and no route leaves it. It does not read sysfs (which lists the host's interfaces from inside a new namespace; found and fixed during P2.1) and does not trust an environment variable.
2. Such tests run through `scripts/fixture/run-fixture-tests.sh`: the test binary is built outside, then run in a new user, network, mount and pid namespace on a tmpfs root holding a copy of the source tree, a bound qualified ext4 report directory, `/usr` and the system certificates. Before anything runs, `scripts/fixture/verify-no-egress.sh` checks: interfaces (loopback only), IPv4 main table (empty), IPv6 routes (none off loopback), and three UDP-connect probes to documentation addresses (must find no route).
3. Fail closed: no namespaces, no ip, no ext4 report directory, no `/proc` mount, loopback not up: **exit 3 BLOCKED**, nothing runs. Verifier fails: **exit 4 REFUSED**, nothing runs. Zero tests in the stream, or a skip not on the allow-list (`FIXTURE_ALLOWED_SKIPS`, default only the gated qualification and helper-process tests): **exit 5 INCOMPLETE**. A failure: exit 1.
4. The mutation runner runs netguard detecting tests through the same harness.

## Invariants
| ID | Invariant | Where it is established |
|---|---|---|
| P2-I01 | Production builds cannot activate fixture-only behaviour | `boundarycheck` (tag gate, approved-file list); `inspect-binary.sh` on the release build; positive control: the same inspection fails on a `-tags infraguard_testchecks` build |
| P2-I02 | Fixtures cannot override the production destination policy | no production assignment outside `open` (`boundarycheck`); `requireIsolatedFixture` gates every test that does override |
| P2-I03 | Fixture network environments have no external egress | `verify-no-egress.sh`; `test-isolation.sh` builds a deliberately leaky namespace from a veth pair between two namespaces we create and shows the verifier refuses it and that the leak is real (datagram counted at the other end) |
| P2-I04 | The ordinary shipped command stays network-silent | `binary-no-traffic.sh` on the actual release binary (sha256 recorded), packet counter unchanged, control datagram counted; `TestShippedAuditSendsNoPacket` executes and passes |
| P2-I05 | Environment variables cannot activate test-only behaviour in production builds | the same run with `INFRAGUARD_TEST_CHECK=pass INFRAGUARD_FIXTURE_NETWORK=1` still exits 4 and sends nothing; no production code names the switches |
| P2-I06 | Skipped or unavailable qualification tests are reported as incomplete | mutation runner: `TEST_SKIPPED`; fixture runner: exit 3, 4, 5 |
| P2-I07 | Fixture and production identities cannot be interchanged | the fixture build is a different binary (different sha256, build settings, symbols, switch string); `inspect-binary.sh` identifies it |
| P2-I08 | Release-boundary tests detect deliberately introduced violations | 16 synthetic-violation cases for `boundarycheck`; 11 P2 mutations of the checker and the egress logic (all caught); each check of the shell verifier has its own control and 6 verifier mutations are all detected |

## Limits (stated, not hidden)
- The verifier proves the absence of a path out of **this** namespace at this moment, by interfaces, routes and probes. It is not a proof against a kernel or namespace-escape bug (out of scope; SAFETY-CONTRACT already treats the harness as a development safeguard).
- The structural checks are syntactic (Go AST), not type-checked: a field named `permit` on an unrelated type inside `internal/netguard` would be flagged (a false positive, the safe direction); a hook assigned through reflection or `unsafe` would not be seen (P7 covers `unsafe` and wrapper packages).
- `Guard.permit`, `port` and `roots` remain compiled into release code, unreachable by construction as checked above.
- Plain `go test ./internal/netguard` now fails (by design) wherever the host has a network. `make test` and the qualification workflow run the package through the harness; the netguard steps for the ledger, cancellation and packet-capture qualification in `.github/workflows/qualify.yml` still call plain `go test` and **must be migrated before M1-Q**. The edited workflow lines are unverified (no hosted run was authorised).

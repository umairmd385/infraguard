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

## Isolation contract for fixtures that replace the destination policy (revised by P2-R1)
1. Every test that overrides `permit`, `port`, `roots` or `resolver` executes `requireIsolatedFixture(t)` first. `boundarycheck` enforces a deliberately restrictive pattern (P2-R2): the gate is a plain call statement directly in a function body (the test function or a function literal) that also encloses the override, before it. A conditional, loop, block, `defer`, `go` or sibling-closure gate does not count. It is a pattern, not control-flow analysis (P7 covers more). It **fails**, never skips, unless the process's own `/proc/net` state is readable, well formed, shows only loopback and no route leaving it. A missing or empty IPv6 table is accepted only when the kernel says IPv6 is disabled and no IPv6 address exists. No sysfs, no environment variable.
2. Such tests run through `scripts/fixture/run-fixture-tests.sh` (options only, no environment switches): binary built outside and **executed only inside the verified root, test discovery included**; new user, network, mount and pid namespace; `scripts/fixture/verify_no_egress.py` before the root is built **and again from inside the finished root**; every mount, copy and setup step checked; the binary's exit status and the event converter's status both checked.
3. The verifier decides **ALLOW** (0), **REFUSE** (1: an interface, route or reachable probe address) or **BLOCKED** (3: anything unreadable, empty, malformed, or a probe failing for any reason but "network unreachable"). It takes no argument or override; synthetic input enters only through its unit tests.
4. Accounting is per execution: a skipped execution is never masked by a failed one; each package has exactly one end, after its tests, agreeing with its own results. The tests are listed from the binary and each must run exactly `--count` times, every execution starting and ending, the package ending afterwards, and the exit status agreeing. The only tolerated skips are exact names (`TestQualifyCancellationRepeated`, `TestQualifyPackets`); a `--require`d test may not skip.
5. Exit: 0 pass; 1 failed; 3 BLOCKED; 4 REFUSED; 5 INCOMPLETE. `mandatory.sh` maps 3, 4 and 5 to qualification INCOMPLETE.
6. The mutation runner runs netguard detecting tests through the same harness.

## Invariants
| ID | Invariant | Where it is established |
|---|---|---|
| P2-I01 | Production builds cannot activate fixture-only behaviour | `boundarycheck` (tag gate, approved-file list); `inspect-binary.sh` on the release build; positive control: the same inspection fails on a `-tags infraguard_testchecks` build |
| P2-I02 | Fixtures cannot override the production destination policy | no production assignment outside `open` (`boundarycheck`); `requireIsolatedFixture` gates every test that does override |
| P2-I03 | Fixture network environments have no external egress | `verify_no_egress.py`; `test-isolation.sh` builds a deliberately leaky namespace from a veth pair between two namespaces we create and shows the verifier refuses it and that the leak is real (datagram counted at the other end) |
| P2-I04 | The ordinary shipped command stays network-silent | `binary-no-traffic.sh` on the actual release binary (sha256 recorded), packet counter unchanged, control datagram counted; `TestShippedAuditSendsNoPacket` executes and passes |
| P2-I05 | Environment variables cannot activate test-only behaviour in production builds | the same run with `INFRAGUARD_TEST_CHECK=pass INFRAGUARD_FIXTURE_NETWORK=1` still exits 4 and sends nothing; no production code names the switches |
| P2-I06 | Skipped or unavailable qualification tests are reported as incomplete | mutation runner: `TEST_SKIPPED`; fixture runner: exit 3, 4, 5 |
| P2-I07 | Fixture and production identities cannot be interchanged | the fixture build is a different binary (different sha256, build settings, symbols, switch string); `inspect-binary.sh` identifies it |
| P2-I08 | Release-boundary tests detect deliberately introduced violations | synthetic-violation tests of `boundarycheck` (build matrix, constructor, hooks, gates, tags, imports, switches); 44 P2-R1 mutations over the checker, the classifier and accounting, the verifier and the Go egress parser; harness failure-injection controls in `test-isolation.sh` |

## Limits (stated, not hidden)
- The verifier proves the absence of a path out of **this** namespace at this moment. It is not a proof against a kernel or namespace-escape bug.
- The structural checks are syntactic (Go AST), not type-checked; reflection, `unsafe`, aliases and wrapper packages are P7.
- `Guard.permit`, `port`, `roots` and `resolver` remain compiled into release code, assigned only by the constructor's literal as checked above.
- Plain `go test ./internal/netguard` fails by design where the host has a network. `make test` (`scripts/test.sh`) is the entrypoint; `docs/DEVELOPING.md` lists prerequisites. No hosted run of the workflows has been made.

## Detection evidence (P2-R2)
Only a failed assertion counts. In Python detecting tests an unexpected exception or unexpected success is a crash, a skip or expected failure is a skipped execution; in Go a panic or fatal error is a crash.

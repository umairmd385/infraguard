# M2-P7: capability boundary of check packages

Branch `m2/p1-destination-policy`. Accepted baseline: `09f25b4`. Implementation `dcaaea8`; final candidate `599f49f` (one test). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P8 not started. No check implemented or wired; nothing assessed. No production (`cmd`, `internal`) code changed. Production NO-GO.

Specification: `docs/CHECK-BOUNDARY.md`.

## Inventory at `09f25b4`
| Item | Found |
|---|---|
| `TestOnlyNetguardImportsNetworking` | direct imports only, a denylist, outside `netguard`; unchanged |
| `tools/boundarycheck` | fixture, constructor and test-seam rules for four targets, cgo on and off; no import graph |
| Release verification | runs the checker and lists the shipped command's dependencies; `ci.yml` runs it |
| Check packages | none; the contract is `engine.Check` |
| Capability holders in the module | `netguard` (network), `store` and `safefile` (filesystem), `platform`, `cli`, `output` (writers) |
| Seams | `Guard` fields and `createStore`, `trustSources` in netguard; hooks in `cli`; covered by existing rules or tests |

## Requirements
| Requirement | Test |
|---|---|
| direct, aliased, blank, dot, cgo, `unsafe`, plugin imports | `TestDirectCapabilityImportsAreRefused` |
| wrappers, several deep, with the chain; re-exported functions and types | `TestWrappersAreFollowedAndTheChainIsNamed` |
| tags, architectures, systems, cgo, native files, linkname | `TestEveryBuildVariantIsExamined` |
| approved names only; trust pools; privileged guard methods | `TestOnlyTheApprovedNamesOfABoundaryPackageMayBeUsed`, `TestVerifyCannotBeReachedByInference`, `TestEveryGuardMethodIsClassified` |
| names do not decide; nested and misplaced checks | `TestNamesDoNotDecide` |
| fail closed | `TestIncompleteDiscoveryFailsClosed` |
| approved paths pass; real pure packages; standard-library transitive imports | `TestACheckUsingOnlyApprovedPathsPasses`, `TestRealPureParsingPackagesAreAcceptable` |
| earlier boundary protections | existing checker tests, isolation self-tests |

## Evidence (go1.27.4 linux/amd64)
On a clean checkout of `599f49f` (`evidence/`): build, vet, `mod verify`, gofmt, `diff --check`; boundary checker tests with `-race`; ADR-0002 import test; release boundary including the shipped-command zero-packet test (binary sha256 `b689ec5dcb49f2c6ea231b9531d14bb4904e9f818bec43eac0c9c6269734512d`); isolation self-tests.

Mutations: all 39 whose file is in the checker (16 new `M2-0-P7`) on `dcaaea8`: 38 CAUGHT, 1 SURVIVED (`P7-FAIL-PARSE`). `599f49f` fixes the test; that one then CAUGHT. No single 39/39 run.

Red first (`evidence/red/`): against an empty `checkPackages`, seven new tests failed and the approved-path test passed. `TestVerifyCannotBeReachedByInference` failed before its rule was added. `TestRealPureParsingPackagesAreAcceptable` and the mutation controls were written after the implementation.

## Disclosures
- The `Verify` inference route was found on review of the first implementation, not by the contract tests.
- `P7-FAIL-PARSE` survived because the broken package also looked empty, which another rule refuses.
- No existing mutation was retargeted and no existing test changed.

## Inherited, not rerun
No production code changed since `09f25b4`. `make test`, the full manifest (now 251), packet capture and netguard repetitions were not run for this candidate and are **not** claimed for it.

## Residual risk
See "What this is not" in the specification. The two to settle at P8: the registry must accept checks only from `internal/checks/`, and checks written in `internal/cli` are outside the rule.

## Carried to M1-Q
Unchanged from P6.

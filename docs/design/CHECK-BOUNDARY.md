# Capability boundary of native check packages (M2-0 P7)

Enforced by `tools/boundarycheck` (`checks.go`), which `scripts/release/verify-boundary.sh`
runs and `ci.yml` and `qualify.yml` run through it. The lists in `capabilities()` are the
rule; this page explains them. Anything not listed is refused. The check packages are
`internal/checks/{dns,email,tls,http}`.

## Namespace
Native checks live under `internal/checks/`. Every directory there holding source is a
check package, `testdata` included. Only `internal/checks/**`, `internal/engine` and
`internal/cli` may import `internal/engine`, which a check must import to implement it.

## Closure
A check package, and every module package it reaches that is not a boundary below, may
import only:
- pure packages: `bytes cmp context crypto/{ecdsa,ed25519,elliptic,rsa,sha256,x509,x509/pkix}
  encoding/{asn1,base64,hex,json} errors fmt maps math math/big net/{mail,netip,url} regexp
  slices sort strconv strings sync time unicode unicode/utf8 golang.org/x/net/idna`;
- the boundaries, and other module packages (held to these same rules).

So `net`, `net/http`, `crypto/tls`, DNS clients, `os`, `os/exec`, `syscall`,
`golang.org/x/sys`, `unsafe`, `plugin`, `reflect`, `io`, `log`, `runtime` and `C` are
refused wherever in the closure they appear, with the chain of packages that reached them.
What the pure standard packages import internally is not examined: that is an approved path.

## Boundaries
| Package | A check may use |
|---|---|
| `internal/netguard` | `Handle`, the observation types and classes (`Answer`, `Record`, `TLSInfo`, `Response`, `Resolution`, `Family`, `Probe`, `Negotiation`, `Verification`), the listed errors |
| `internal/engine` | `Check`, `Result` |
| `internal/findings` | any name; its imports, and `internal/output`'s, are pinned |

A check never names `netguard.Guard`. It declares an interface with the methods it needs
from `Query`, `Addresses`, `Resolve`, `Handshake`, `HandshakeAt`, `Get`, and is given the guard as
that. No interface in the closure may declare `AddEvidence`, `AddInput`, `Close`, `Ended`, `Issue`,
`Population`, `ProviderGet`, `Publish`, `RecordExceptions`, `Release`, `Resolver` or
`VerifyControl`, so none can be reached by type assertion. A test fails
if the guard gains a method that is on neither list.

## Placement (P8)
- Nothing outside `internal/checks/` imports a package under it **except** the sole authorised wiring file `internal/cli/wire.go` (`D-1`); fixture files, CLI handlers outside `wire.go`, and `cmd/` remain refused.
- No type outside the namespace has both `Operations` and `Run` methods (the approved
  fixture file excepted), so a check cannot be written in `internal/cli` or elsewhere.
- `engine.Check` is not embedded anywhere outside `engine`.
- The registry (`docs/design/CHECK-REGISTRY.md`) refuses at run time an implementation whose
  type is not from the namespace.

## Also refused
Dot imports; `x509.CertPool`, `NewCertPool`, `SystemCertPool`, `SetFallbackRoots`,
`VerifyOptions` and any method named `Verify` (a zero `VerifyOptions` means system roots);
`fmt.Print*` and `fmt.Scan*`; `time.LoadLocation`; any write to another package's
variable (assignment, compound or range assignment, `++`, `--`, `copy`, `delete`,
`clear`) or taking its address, however deep into it; `//go:linkname`, `//go:cgo_*`, `//export`; C, C++, assembly,
Fortran, SWIG and `.syso` files.

## Fails closed
Exit 2, never a pass: a source file that does not parse, a missing or empty package, a
symbolic link to a directory anywhere in the module or in any package examined, a nested
module, a boundary that is used but cannot be inventoried, no `go.mod`.

Every non-test `.go` file is read whatever its build constraints or name suffix, which
covers every tag, system, architecture and cgo setting without evaluating them.

## What this is not
A development and release rule, not a sandbox. It does not protect against a malicious
dependency, a changed toolchain or build, or someone who edits the lists.
- It reads syntax and names, not types. A local variable named like an import can cause a
  false refusal; anything named `Verify` selected from anything is refused, `ed25519` and
  `ecdsa` verification included.
- A write through a copy (`t := pkg.Slice; t[0] = 1`) or a pointer-receiver method call
  is not seen.
- `golang.org/x/net/idna`, `go.mod` replacements and `vendor` are not examined.
- The insides of `netguard` and `engine` are trusted; only the names a check uses are limited.
- The placement rule reads method names; an implementation assembled from function values
  held by a type in the namespace would pass it.
- `go.mod` replacements, `vendor` and the sources of approved external dependencies are
  review matters for M1-Q (IG-M2-P7-L01).
- Test files are not examined.
- A check cannot use `crypto/tls` version constants; checks use numbers or guard constants.

## Delegation (IG-M2-P8-L03, open)
Package names, concrete types and imports do not show that a check hands a capability
to something outside the boundary through a function value, an interface value or a
goroutine. **Not met:** the checks are registered (`internal/cli/wire.go`) and no record of
this review is in the repository. The rule stands: for each check, before registration, the independent implementation review
lists every such value that crosses the check's edge (in either direction), what it can
reach, and shows that none carries guard capability or the check's verdict. The checker
cannot do this, and no check may be called reviewed because it passes the checker.

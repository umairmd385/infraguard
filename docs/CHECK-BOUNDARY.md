# Capability boundary of native check packages (M2-0 P7)

Enforced by `tools/boundarycheck` (`checks.go`), which `scripts/release/verify-boundary.sh`
runs and `ci.yml` and `qualify.yml` run through it. The lists in `capabilities()` are the
rule; this page explains them. Anything not listed is refused. No check exists yet.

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
| `internal/netguard` | `Handle`, the observation types and classes (`Answer`, `Record`, `TLSInfo`, `Response`, `Probe`, `Negotiation`, `Verification`), the listed errors |
| `internal/engine` | `Check`, `Result` |
| `internal/findings` | any name; its imports, and `internal/output`'s, are pinned |

A check never names `netguard.Guard`. It declares an interface with the methods it needs
from `Query`, `Addresses`, `Handshake`, `HandshakeAt`, `Get`, and is given the guard as
that. No interface in the closure may declare `AddEvidence`, `Close`, `Ended`, `Issue`,
`Publish`, `Release` or `Resolver`, so none can be reached by type assertion. A test fails
if the guard gains a method that is on neither list.

## Also refused
Dot imports; `x509.CertPool`, `NewCertPool`, `SystemCertPool`, `SetFallbackRoots`,
`VerifyOptions` and any method named `Verify` (a zero `VerifyOptions` means system roots);
`fmt.Print*` and `fmt.Scan*`; `time.LoadLocation`; assigning, or taking the address of,
another package's variable; `//go:linkname`, `//go:cgo_*`, `//export`; C, C++, assembly,
Fortran, SWIG and `.syso` files.

## Fails closed
Exit 2, never a pass: a source file that does not parse, a missing or empty package, a
symbolic link, a nested module, no `go.mod`.

Every non-test `.go` file is read whatever its build constraints or name suffix, which
covers every tag, system, architecture and cgo setting without evaluating them.

## What this is not
A development and release rule, not a sandbox. It does not protect against a malicious
dependency, a changed toolchain or build, or someone who edits the lists.
- It reads syntax and names, not types. A local variable named like an import can cause a
  false refusal; a method named `Verify` is refused whatever its type.
- `golang.org/x/net/idna`, `go.mod` replacements and `vendor` are not examined.
- The insides of `netguard` and `engine` are trusted; only the names a check uses are limited.
- A check written in `internal/cli`, or against an alias of the contract exported from
  there, would not be found. The P8 registry must accept checks only from the namespace.
- Test files are not examined.
- A check cannot use `crypto/tls` version constants; M2-C needs the numbers or guard constants.

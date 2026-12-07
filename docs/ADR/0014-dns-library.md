# ADR-0014: DNS wire library
Status: **Proposed**, awaiting owner review (M1-C step 0). Completes ADR-0010.

**Decision.** Use `github.com/miekg/dns` v1.1.74, for message packing and unpacking only.
`netguard` owns the sockets, deadlines, retries and reply validation; the library's client,
server and resolv.conf helpers are not used. The pinned version enters `go.mod` with the
resolver (step 3).

**Checked 2026-12-07.**
| Candidate | Finding |
|---|---|
| `miekg/dns` v1.1.74 (2026-12-02) | BSD-3-Clause. README: all record types, DNSSEC included. No reports in the Go vulnerability search. README: this version gets only specific fixes and will be archived |
| `codeberg.org/miekg/dns` v0.6.153 (2026-12-02) | Named successor (v2). Still 0.x. Its repository page did not load, so stability statement and licence are **unread** |
| `x/net/dns/dnsmessage` v0.63.0 | Already a dependency. No typed CAA, DS or DNSKEY: we would write those decoders |

**Why.** It parses all ten required types, so we write no wire parser (ADR-0010).
**Cost.** A new dependency that is in maintenance only. Its `go.mod` requirements must be
reviewed when added. Keeping its use to one file in `netguard` keeps a later move small.
**Revisit** when v2 reaches 1.0, v1 is archived, or an advisory is not fixed in v1.
**Before it is added:** run `govulncheck`, and fuzz our reply handling over it (step 6).

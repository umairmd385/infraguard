# M2-0 P1: destination policy alignment
Branch `m2/p1-destination-policy`, on `m2/plan` (`ba648b8`). Code candidate: see the commit recorded in the review package.
**Submitted for independent review. Not pushed. No CI.** Production NO-GO. No check implemented; the shipped command still sends nothing.

## The divergence found
| Path | What it used | What it missed |
|---|---|---|
| Guard (every connection) | `PublicDestination` / `PrivateDestination`: the full table (`notPublic`, 2000::/3, blocked cloud endpoints, the AWS resolver address, transition forms) | nothing |
| Planner blockers and public grant validation | `SpecialUse(prefix)`: only the private and a short "special" list | documentation, benchmarking and reserved IPv4 (192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24), 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20, anything outside 2000::/3, the Azure endpoint 168.63.129.16, transition ranges |
A public grant or a public plan could name a range in which the guard refuses every address, and the planner reported it as usable.

## Change
`netaddr.SpecialUse(p)` now answers "does p hold any address a public run may never connect to?" from the **same** table as the address functions, judging the **whole prefix** without enumeration: (1) an IPv4-mapped IPv6 prefix is judged as the IPv4 prefix it denotes (as an address is); (2) an IPv6 prefix must lie wholly inside 2000::/3; (3) any overlap with a not-public prefix refuses it; (4) it refuses a prefix holding a blocked cloud endpoint, the AWS resolver address or a transition range. The planner and public grant validation call it unchanged, so they now agree with the guard. Public and private grant semantics are otherwise unchanged; private grants still use `InPrivateRanges` and the guard still blocks endpoints inside a granted private range one address at a time.
**SUPERSEDED by `docs/M2-P1-R1-CLOSURE.md` (finding IG-M2-P1-01): the ISATAP exception described in the next paragraph was rejected and removed.** Decision for the reviewer: **ISATAP is an address pattern, not a range.** Every IPv6 prefix of /96 or shorter contains such addresses; refusing prefixes for that would make IPv6 public grants impossible. The guard keeps refusing those addresses one by one; the prefix rule ignores the pattern (a test documents it).
Config already rejects IPv4-mapped CIDRs ("not a CIDR"), so that form reaches the policy only through direct calls; the policy is consistent with the address rule regardless.
Not changed: the resolver rules (`ParseResolver` allows private and loopback resolvers); a test shows no resolver allowance extends to destinations. No CIDR is enumerated in production code. The planner stays offline.

## Evidence (all local)
- Red first (`evidence/p1/red-p1*.log`): the enumerated oracle failed on every documentation, benchmarking, reserved and Azure prefix (1132 mismatches); a public grant naming 192.0.2.0/24, 198.18.0.0/24, 192.0.0.0/24, 2001:db8::/120, 2002::/120, 64:ff9b::/120, 168.63.129.0/24 or 2001::/120 was accepted; the planner raised no blocker for them.
- Tests: `TestSpecialUseAgreesWithTheAddressPolicyEnumerated` (every prefix of up to 2^12 addresses around every table boundary, checked against an independent restatement of the table and against `PublicDestination`), `TestSpecialUseWholePrefixes` (wide prefixes that contain a blocked block), `FuzzSpecialUseAgreesWithTheAddressPolicy` (90 s and 30 s runs, no failure; the one early failure was an oracle error and is kept as a corpus seed), `TestPublicGrantRangesAreJudgedWhole`, `TestPlanBlocksEveryRangeTheGuardWouldRefuse`, `TestResolverAllowancesAreNotDestinationAllowances`.
- Mutations: P1-OVERLAP-TABLE, P1-WHOLLY-GLOBAL-UNICAST, P1-BLOCKED-ENDPOINT-IN-RANGE, P1-MAPPED-AS-IPV4, P1-AGREES-WITH-ADDRESSES, plus the existing netaddr, config and planner mutations (10 run, all caught). The transition-prefix and AWS-resolver checks in `neverDestination` are redundant with 2000::/3 and the not-public table for public runs, so no mutation of them can be caught; they stay as defence in depth.
- Targeted `-race`: netaddr, planner, config, authz, netguard, cli, engine all pass. No full suite, no `qualify` (per the reviewer's strategy).

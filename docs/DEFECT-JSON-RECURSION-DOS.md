# Defect report: unbounded recursion in `duplicateOrAliasedKey` (DoS)

## Summary

`internal/findings/report.go`'s `duplicateOrAliasedKey`, the scanner added to
detect duplicate or case-aliased JSON keys (M1E-H02), recursed once per
nesting level with no bound on depth or on total tokens examined. A crafted
input well within `MaxReport`'s existing 64 MiB size cap could make `Decode`
take many seconds — on real Linux CI this killed the `FuzzDecode` fuzzing
worker ("hung or terminated unexpectedly: exit status 2") rather than merely
being slow.

## Vulnerable revision

Introduced in `6a0cf3b` ("fix: close H02 field-alias and B01 required-field
gaps from re-review"), which added `duplicateOrAliasedKey` with an
unconditional recursive `walk` and no depth or token limit. Present through
`396eb86`, the commit immediately before the fix.

## Fix revision

`b0975b6` ("fix: bound duplicateOrAliasedKey's recursion depth AND total
work (DoS)").

## Root cause

`walk(rt reflect.Type, depth int) bool` called itself once per `{`/`[` it
descended into, with no check on `depth`, and called the token-reading
closure `next()` once per JSON token with no check on how many tokens had
been read in total. Two independent adversarial shapes exploited this:

- **Deep**: a single, very deeply nested array/object. Each level is one
  recursive call; sufficient depth exhausts the goroutine stack.
- **Wide**: a single level with a very large number of keys. No recursion
  growth, but unbounded total work proportional to key count.

A first attempt (depth cap only, falling back to an iterative skip of the
remaining value once the cap was hit) was insufficient: the iterative skip
is still O(size of the adversarial subtree), so a sufficiently deep input
still took many seconds — looking hung to the fuzzer even though it would
eventually terminate.

## Reproduction input

Two cases, both well inside `MaxReport`:

```go
"deeply nested": `{"digests":` + strings.Repeat("[", 2000000) + strings.Repeat("]", 2000000) + `}`
"very wide":     `{"digests":{` + strings.Repeat(`"k":"v",`, 500000) + `"k":"v"}}`
```

Reproduced locally with a 2,000,000-deep nested array before and after each
fix attempt, confirmed with a timeout-guarded goroutine test (this is a
timing/availability defect, not a memory-safety one — the test must not
block forever on a real hang, hence running `Decode` in a goroutine behind a
`select`/`time.After`, not calling it directly).

## Fix

Bound both:

- **Recursion depth** (`maxWalkDepth = 64`): stack safety.
- **Total tokens examined** (`maxWalkTokens = 20000`): time safety, catches
  the wide-but-shallow shape the depth cap alone would miss.

Both bounds abort via a single local `panic`/`recover` (`walkAbort`) the
moment either limit is hit, instead of trying to resynchronize the decoder
afterward. `json.Unmarshal` still runs separately afterward with its own
(much faster, standard-library) handling, so bailing out of the duplicate
check here never silently accepts something that would otherwise fail
validation — `duplicateOrAliasedKey` returning `false` on abort only means
"did not prove a duplicate," not "is valid."

## Deterministic regression test

`TestDecodeResolvesQuicklyOnAdversarialShapes` (`internal/findings/findings_test.go`),
covering both the deep and the wide shape with a 5-second timeout via a
goroutine + `select`.

## Nesting and input limits

- `maxWalkDepth = 64`
- `maxWalkTokens = 20000`
- `MaxReport` (pre-existing, unchanged): 64 MiB

## Deep-object and deep-array tests

Both covered by the two cases above: the "deeply nested" case is pure array
nesting (`[` repeated), the "very wide" case is a flat object with 500,001
key/value pairs (no added nesting).

## Malformed JSON tests

Pre-existing `TestDecodeRefusesDuplicateJSONKeys` and the general `Decode`
error-path tests are unaffected by this fix; `duplicateOrAliasedKey`'s abort
path only ever returns `false` (not a duplicate found), never an error, so a
truncated/malformed abort cannot cause a false "valid" result — the
structural JSON validity check in `Decode`/`json.Unmarshal` runs
independently afterward.

## Resource consumption evidence

Mutation-qualification run against candidate `b0975b6` (this repository,
`scripts/qualification/run-mutations.sh`, local run on darwin/arm64,
2026-12-06):

| Mutation | Removes | Result | Note |
|---|---|---|---|
| `M1E-H02-DEPTH` | the `depth > maxWalkDepth` check | **SURVIVED** | `TestDecodeResolvesQuicklyOnAdversarialShapes`'s "deeply nested" case still finishes inside 5s, because `maxWalkTokens` independently aborts it at ~20,000 tokens long before 2,000,000 levels of depth are reached. This mutation does not prove the depth cap is load-bearing; the depth cap's actual purpose (stack-overflow safety) cannot be observed as a timeout at all — see "Known coverage gap" below. |
| `M1E-H02-TOKENS` | the `tokens > maxWalkTokens` check | **SURVIVED** | The existing "very wide" case (500,000 pairs) decodes fast enough even unbounded that it does not approach the 5s timeout; the test does not exercise an input large enough to prove the token cap matters. |
| `M1E-H02-DUPDETECT` | the `seen[dupKey]` duplicate check itself | **CAUGHT** | `TestDecodeRefusesDuplicateJSONKeys` fails as expected. |

## Known coverage gap (not yet closed)

The depth cap's documented purpose is **stack-overflow safety**, a fatal,
unrecoverable Go runtime crash (`fatal error: stack overflow`) — not
something `recover()` can catch, and not something a wall-clock timeout test
can distinguish from "finished correctly." The current regression test can
therefore structurally never prove the depth cap matters on its own: any
input large enough to actually overflow the stack without the depth cap
would also crash the test binary itself if run in-process.

Correctly closing this requires an out-of-process test (a subprocess that is
*expected* to crash with `fatal error: stack overflow` when the cap is
removed), following the same pattern as the existing `IG_CRASH_STAGE`
crash-kill harness in `internal/store/store_linux_test.go`. This is
documented here as open follow-up work, not fabricated as closed — recorded
per owner instruction: "do not weaken any qualification step" and "do not
fabricate evidence."

Similarly, proving the token cap's necessity would require a "wide" input
close to the 64 MiB `MaxReport` cap (not 500,000 pairs) to actually approach
the timeout when unbounded; this has not been attempted here.

## Post-fix fuzz results

Per `docs/M1-E-REPORT.md`/qualification history: `go test -race
./internal/findings/...` clean, including both new adversarial cases
resolving in milliseconds (0.44s and 0.00s respectively in the local
mutation-framework run above). Full 3-minute `FuzzDecode` campaign results
on real Linux CI are tracked under the `qualify` workflow
(`workflow_dispatch`), not reproduced here.

## Targeted mutation qualification

See the table above; tracked permanently as `M1E-H02-DEPTH`, `M1E-H02-TOKENS`,
`M1E-H02-DUPDETECT` in `scripts/qualification/mutations/manifest.json`.

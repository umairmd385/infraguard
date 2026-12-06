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

## Coverage gap (closed)

*Superseded note, kept for history: this section originally described the
depth and token caps' mutation coverage as open. Both are now closed, by a
different mechanism than first proposed below — not the out-of-process
stack-overflow subprocess originally suggested.*

The depth cap's documented purpose is **stack-overflow safety**, a fatal,
unrecoverable Go runtime crash (`fatal error: stack overflow`) — not
something `recover()` can catch, and not something a wall-clock timeout test
can distinguish from "finished correctly." A timeout-based regression test
can therefore never prove the depth cap matters on its own.

This was closed not by building the out-of-process subprocess harness this
section originally proposed, but by replacing the timeout-based test
entirely: `TestDuplicateKeyDepthBoundary` and
`TestDuplicateKeyTokenBudgetBoundary` call `duplicateOrAliasedKey` directly
with a literal duplicate key placed exactly at, one below, or one past each
cap, and assert on whether it is found — a deterministic, boundary-exact
check needing no crash and no timeout. Both mutations (`M1E-H02-DEPTH`,
`M1E-H02-TOKENS`) are `CAUGHT` on real Linux CI.

## Fail-open on validation-budget exhaustion (M1E-B02-R2, closed)

An independent review of the M1-E-R1 candidate found a more serious gap in
this same code: when `duplicateOrAliasedKey` aborts (either budget
exhausted), the original code treated that as "no duplicate found" and let
`Decode` fall through to `json.Unmarshal`, which does not independently
establish duplicate-key uniqueness — it silently applies "last write wins."
Resource exhaustion was therefore being interpreted as successful
validation, not as validation that could not finish.

Fixed by giving `duplicateOrAliasedKey` a second return value,
`incomplete`, set whenever the walk aborts for either reason, and having
`Decode` reject the document (`ErrReport`) when `incomplete` is true — the
same as it already does for an actual duplicate. See
`TestDecodeFailsClosedOnValidationBudgetExhaustion` and mutation
`M1E-B02-R2-FAILCLOSED`.

This required raising `maxWalkTokens` from 20,000 to 4,000,000: the
original budget was smaller than the token count of the qualification
suite's own documented largest legitimate report (`maxChecks` = 30,000
checks, serializing to roughly 15.8 MB), so that report would always have
aborted and always been rejected once validation-incomplete correctly
became a rejection. See `TestDecodeAcceptsMaximumSizedLegitimateReport` for
end-to-end confirmation that a `maxChecks`-sized report still decodes.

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

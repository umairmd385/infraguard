# M2-P8: catalogue and registry, with the P7 corrections

Branch `m2/p1-destination-policy`. Reviewed baseline: `d56ad18`. P7 corrections: `603cf38`. P8: `194a6ba`. Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P9 not started. No check implemented, registered or wired; nothing assessed. Production NO-GO.

## P7 corrections (`603cf38`)
Red first (`evidence/p7-fix/red.log`): a range assignment to an approved sentinel passed; a shadowed name hid `Verify`; a missing or empty boundary, a linked dependency and a linked directory elsewhere passed.
- **H01:** one rule for assignment, compound, range, `++`, `--`, `&`, `copy`, `delete`, `clear`, through any depth of field, index or pointer.
- **M01:** the method rule applies to every selector, whatever the operand is called.
- **M02:** every directory down to a package must be a real directory; used boundaries must hold source; a directory link anywhere fails the run. No native check remains a valid state.
- **L01:** documented, no new mechanism.
- All 45 checker mutations (6 new) CAUGHT in one run on `603cf38`. The ancestry check has no control of its own: the directory-link rule refuses the same inputs.

## P8 (`194a6ba`)
Specification: `docs/CHECK-REGISTRY.md`. Catalogue of 11; `engine.NewRegistry`; `audit` registers nothing; three placement rules in the checker close the P7 gap (a check in `internal/cli`).

## Evidence (go1.27.4 linux/amd64), clean checkout of `194a6ba` (`evidence/final/`)
- build, vet, `mod verify`, gofmt, `diff --check`.
- planner, engine, cli, command, checker, store with `-race`; findings report and decode tests.
- netguard `-race` in the no-egress fixture: 103 passed, 0 failed, 4 gated skips.
- release boundary and shipped-command zero-packet: pass; binary sha256 `606e4d4b21c9c5b3f65b5a132b2b9cb0b73707d011e49e240b1b7ea1fb2cf771`.
- 68 affected mutations (11 new `M2-0-P8`), one run: **68 CAUGHT**.

Red first (`evidence/red/`): two planner and two registry tests and eight placement cases failed. `TestOneImplementedCheckIsNotSuccess`, the command's count assertion and the mutation controls were written after. `TestOptionalChecksCannotHideAnUnimplementedMandatoryOne` passes with or without the change: coverage rules are unchanged.

## Changed existing tests (none removed)
- Engine tests over the real guard assumed one `dns` check per target. They now plan `dns.resolution` only, assertions unchanged; the full plan is covered by `TestOneImplementedCheckIsNotSuccess`.
- Planner expectations: 11 checks. Guard operation tests use `email.mx`, `email.dmarc`, `email.dkim` for `email.records`.
- The pure-package checker test ignores the new link rule, since there it stands a real package in for the namespace.
- The command test now asserts the number of `not_implemented` checks.

## For the reviewer
With 11 checks, a `dns`-only run has 4 and mandatory checks are a smaller share. A mandatory check that is not conclusive still forces insufficient coverage; the 0.8 ratio and ADR-0008 are unchanged.

## Inherited, not rerun
`make test`, the full manifest (now 268), packet capture, long repetitions, ledger and cancellation qualification. **Not claimed for this candidate.**

## Residual risk
See "What this is not" in `docs/CHECK-BOUNDARY.md`. The registry's namespace test reads the concrete type; a type in the namespace delegating to function values supplied from outside would pass it and the static rules.

## Carried to M1-Q
As P6, plus dependency provenance and build sources (IG-M2-P7-L01).

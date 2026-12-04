# M1-B: scope and authorization, implementation plan

> **For agentic workers:** executed inline (superpowers:executing-plans) with
> superpowers:test-driven-development and verification-before-completion. Authorised by the
> owner without a separate plan approval; stop for independent review at the end.

**Goal:** offline, deny-by-default authorization: grants, snapshot, change and clock
watching, `plan`, and a `validate` that states exactly what was verified.
**Spec:** AUTHORIZATION-MODEL, CAPABILITY-MATRIX, SAFETY-CONTRACT, CONFIG-SPECIFICATION,
ADR-0004, 0006, 0011, 0012.

## Global constraints
M1-A constraints hold. No network, DNS, persistence or new dependencies. All operator files
go through `safefile`. Nothing outside `internal/authz` can construct a usable `Snapshot`.

## Tasks (failing test first, red logs in `evidence/m1-b/red/`)
| # | Unit | Produces | Proves |
|---|---|---|---|
| 1 | `netaddr` | `InPrivateRanges(netip.Prefix) bool`, `SpecialUse(netip.Prefix) bool` | range table |
| 2 | `config` | `ParseGrants([]byte) ([]Grant, error)`; `Config.Source{Path, Digest}` | schema, limits, duplicates, fuzz |
| 3 | `authz` scope | `Scope.AllowsName`, `AllowsAddressTarget`, `PermitsDestination` | exact match, exclusions win, blocked endpoints |
| 4 | `authz` authorize | `Authorize(*config.Config, Clock) (*Snapshot, error)` | AT-01, 02, 04; digest; N36 |
| 5 | `authz` guard | `NewGuard(ctx, *Snapshot, Clock) *Guard`; `Check`, `Context`, `Watch` | AT-03, N21, N22, isolation |
| 6 | `planner` | `Build(*authz.Snapshot) Plan` | no target outside scope |
| 7 | `cli` | `plan`; `validate` status | exit codes, wording, secrets |
| 8 | Verification and package | | race, fuzz, mutation, vet, vuln |

## Decisions the specification leaves open (for the reviewer)
| ID | Question | Choice |
|---|---|---|
| H1 | Grant example uses unquoted timestamps; ADR-0005 parsing rejected that type | Accept the YAML timestamp type for `not_before` and `not_after` only, validated as `YYYY-MM-DDTHH:MM:SSZ` |
| H2 | Exit code for grant failures | Content or schema invalid: 2. Authorization not established (file missing or unsafe, unknown id, window, revoked, coverage, document): 3 |
| H3 | Is a run CIDR covered by several grant CIDRs together? | No: it must lie inside one |
| H4 | `ports` for `private-baseline` | Must be absent; baseline ports are fixed |
| H5 | `ports` form | Integers only, no range syntax, at most 1 000 |
| H6 | `verification_token` | Required for active public grants, refused otherwise; never checked live here |
| H7 | Relative `document` path base | The configuration file's directory |
| H8 | `assets` / `cidrs` in grants | `cidrs` required in every grant; `assets` may be empty |
| H9 | Watch cadence | Each second and at the expiry instant; any digest change or read failure cancels |
| H10 | Active runs | Active grant **schema** is validated; `Authorize` refuses every activity except baseline, and configuration still rejects `activity: active`. Active authorization is not implemented |
| H11 | Check identifiers for the plan | Planned names only: `dns.resolution`, `tls.certificate`, `tls.protocols`, `http.response` (mandatory) and `email.records`; not implemented. Deselecting a module removes its mandatory checks |
| H12 | Checks against bare CIDRs | Not defined by the design; listed, with no checks planned |

## Review focus
1. A grant file with several grants where only an unselected one is broader.
2. Expiry exactly at `not_after`, and a start exactly at `not_before`.
3. A document replaced by one of equal size after authorization.
4. A name that differs only in case, trailing dot or Unicode form.
5. A cancelled guard must never become valid again, even if files are restored.

# M0 final closure report

## Outcome (2026-12-04)
**M0: GO, design approved by the owner** after the focused closure review. B01 to B07 are
closed at design level. O-1 to O-9 approved. Only M1-A is authorised.

The remainder is the author's report as submitted before approval, preserved as history.

## 1. Changes for B01 and B03
**B01 (option B).** Inventory is entirely advisory (AUTHORIZATION-MODEL, ADR-0006).
Exclusion and revocation act only through config and grants. Expiry and cancellation
interrupt in-flight operations and discard late results. Tests N36, N37.

**B03.** ADR-0010 and SAFETY-CONTRACT: the cloud endpoint denylist overrides the resolver
exception; port 53 default, explicit nonstandard ports, 853 refused; reply validation;
budgets, cancellation and audit for resolver traffic; maintained wire-format library.
Config fixtures, a discard limit, tests N40-N43.

## 2. Findings
| Finding | Disposition |
|---|---|
| B02, B04, B05, B06, B07 | Closed at design level (review 2) |
| B01, B03 | Changes applied; awaiting focused closure check |

## 3. Consistency
A script checked links, that referenced test IDs are defined, requirement and threat
coverage, and retired wording. The author reread the changed passages. This does not
prove there are no contradictions of meaning.

## 4. Remaining implementation risks
- Sandbox feasibility (largest); no external execution until qualified.
- No control has been implemented or tested.
- Aggregate memory under maximum load unmeasured.
- Filesystem crash durability and containment unproven.
- Resolver rule refuses some cloud hosts (O-9).
- Go 1.25.6 on this host is likely unsupported; dependencies unverified.
- Parallel runs add up their request rates.

## 5. Owner confirmation
O-1 to O-9 in [LIMITATIONS](LIMITATIONS.md#open-owner-decisions). O-4 and O-7 are needed
for GO.

## 6. Proposed decision
| Item | Proposal |
|---|---|
| M0 | **GO once the reviewer closes B01 and B03 and the owner approves** |
| M1-A | Starts only on that approval; M1-A only, no network code |
| External scanner execution; production assessment | NO-GO |

M1-A approval would also need permission for: initialising Git (and any CI host),
installing a supported Go toolchain, and downloading Go dependencies and `govulncheck`.

## Implementation status
Not started. No Go source or `go.mod`, nothing installed, no Git repository, no assessment,
no infrastructure change.

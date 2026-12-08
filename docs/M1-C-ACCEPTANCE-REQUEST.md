# M1-C acceptance request
Date: 2026-12-08. Candidate `a45c8461725979ed94f8737e7f70449ad5377ea4`; full local
qualification was of `f6cf0f9`. Baseline: accepted M1-E-R2 code `6261e90`.

**M1-C is PENDING until the owner accepts it. Production is NO-GO.**

## 1. Confirmed defects
None known to be open.

## 2. Resolved findings
Five defects from the author's own work (`M1-C-REPORT.md`), six findings from the
independent review, three from its re-review, and one found by CI fuzzing in hostname
handling (`M1-C-R1-CLOSURE.md`).

## 3. Qualification of `a45c846`

| Item | State |
|---|---|
| `ci`, amd64 and arm64 | PASS: https://github.com/umairmd385/infraguard/actions/runs/48028662122 |
| `qualify`, amd64 and arm64 | PASS, every step, first attempt: https://github.com/umairmd385/infraguard/actions/runs/48033565502 |
| Packet capture, both architectures | PASS (a step of `qualify`) |

Evidence artifacts of the `qualify` run (read from the GitHub API; their contents were not
downloaded or inspected by the author):

- `qualification-evidence-ubuntu-24.04`: `sha256:1439b58eb0d3bc1c6bdb39a6cd166f0f166975ec5c07b990ba8e94b4bcfaaaef`
- `qualification-evidence-ubuntu-24.04-arm`: `sha256:039ce7aec613b93fbd1426715826fa7c2f2372b9a5e88516e535a106923481cb`

Still open for the owner:

- **Independent review.** `f6cf0f9` was re-reviewed. Not reviewed: the corrections in
  `e261a8f`, the workflow changes in `7c9995a`, and the hostname fix in `a45c846`, which
  changes code from an earlier milestone.
- **Carried from M1-E-R2 acceptance:** no independent review of the IG-R2 fixes. The CI and
  arm64 gaps of that acceptance are covered for `a45c846`, which contains that code, not
  for `6261e90` itself.
- PR #1 is an unmerged draft at `275e859`.

## 4. Residual limitations
`LIMITATIONS.md`, "M1-C". The main ones: rate and run budgets are per process; the trust
store bundle is not identified; no outcome record for a TLS handshake or HTTP request;
authorization can change between the last check and the system call.

## 5. Deferred
| To | Work |
|---|---|
| M1-D | `assessment.concurrency`, report fields for resolver and trust store |
| M2 | Link `netguard` into the command, loopback refusal tested on the shipped binary (owner decision D-1, 2026-12-08) |
| Before operational assessment | Align the planner with the M1-C destination table |
| M1-Q | `Check()` polling cost, longer fuzzing |
| M2 | TLS protocol-version probing |

No external scanner execution is part of M1-D or M2.

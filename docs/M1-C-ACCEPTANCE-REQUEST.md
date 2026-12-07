# M1-C acceptance request
Date: 2026-12-07. Candidate `79ce787`. Baseline: accepted M1-E-R2 code `6261e90`.

**Recommendation: do not accept yet.** M1-C is PENDING and production is NO-GO.

## 1. Confirmed defects
None known to be open. This rests on the author's own testing and review only.

## 2. Resolved findings
Five defects, listed in `M1-C-REPORT.md`, "Defects found and fixed". Each has a test.

## 3. Mandatory qualification: failed or not run
Nothing that ran failed. These block acceptance:

| Item | State | Needs |
|---|---|---|
| Candidate pushed | No | Owner authorisation |
| AMD64 CI | NOT RUN | Push |
| ARM64 runtime | NOT RUN (cross-compiled only) | Push, or an arm64 Linux host |
| `qualify.yml` on both architectures | NOT RUN | Push, then manual start |
| Packet capture on arm64 | NOT RUN | A runner or host that allows the namespaces |
| Independent review | None | A reviewer who did not write the code |

Carried from M1-E-R2 acceptance: no CI result for `6261e90`, arm64 unqualified, no
independent review of the IG-R2 fixes. The acceptance record `674018c` is not pushed; PR #1
is a draft at `275e859`.

## 4. Residual limitations
`LIMITATIONS.md`, "M1-C". The main ones: rate and run budgets are per process; the trust
store bundle is not identified; no outcome record for a TLS handshake or HTTP request;
authorization can change between the last check and the system call.

## 5. Deferred
| To | Work |
|---|---|
| M1-D | Link `netguard` into the command, `assessment.concurrency`, report fields for resolver and trust store, loopback refusal tested on the shipped binary |
| Before operational assessment | Align the planner with the M1-C destination table |
| M1-Q | `Check()` polling cost, longer fuzzing |
| M2 | TLS protocol-version probing |

No external scanner execution is part of M1-D or M2.

# M1-C acceptance request
Date: 2026-12-08. Candidate `e261a8f`; full local qualification was of `f6cf0f9`. Baseline: accepted M1-E-R2 code `6261e90`.

**Recommendation: do not accept yet.** M1-C is PENDING and production is NO-GO.

## 1. Confirmed defects
None known to be open. This rests on the author's own testing and review only.

## 2. Resolved findings
Five defects from the author's own work (`M1-C-REPORT.md`) and six findings from the
independent review, and three from its re-review (`M1-C-R1-CLOSURE.md`).

## 3. Mandatory qualification: failed or not run
Nothing that ran on `e261a8f` failed. These block acceptance:

| Item | State | Needs |
|---|---|---|
| Candidate pushed | No (`79ce787` and its documents are) | Owner authorisation |
| AMD64 CI | NOT RUN | Push |
| ARM64 runtime | NOT RUN (cross-compiled only) | Push, or an arm64 Linux host |
| `qualify.yml` on both architectures | NOT RUN | Push, then manual start |
| Packet capture on arm64 | NOT RUN | A runner or host that allows the namespaces |
| Independent review of the fixes | `f6cf0f9` was re-reviewed; the three corrections in `e261a8f` were not | The same or another reviewer |

Carried from M1-E-R2 acceptance: no CI result for `6261e90`, arm64 unqualified, no
independent review of the IG-R2 fixes. The acceptance record `674018c` is on the pushed M1-C branch; PR #1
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

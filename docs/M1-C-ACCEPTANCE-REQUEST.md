# M1-C acceptance request
Date: 2026-12-08. Candidate `a45c8461725979ed94f8737e7f70449ad5377ea4`; full local
qualification was of `f6cf0f9`. Baseline: accepted M1-E-R2 code `6261e90`.

**M1-C ACCEPTED by the owner on 2026-12-08 (see the register). Production is NO-GO.**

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

Both `qualify` evidence archives were downloaded; their SHA-256 values equal the digests
GitHub reports:

- `qualification-evidence-ubuntu-24.04`: `sha256:1439b58eb0d3bc1c6bdb39a6cd166f0f166975ec5c07b990ba8e94b4bcfaaaef`
- `qualification-evidence-ubuntu-24.04-arm`: `sha256:039ce7aec613b93fbd1426715826fa7c2f2372b9a5e88516e535a106923481cb`

On each architecture: 13 of 13 mandatory results PASS, 73 of 73 mutations CAUGHT,
`govulncheck` "No vulnerabilities found", nine fuzz targets for 3 minutes each, no step
skipped.

For the reviewer to weigh:

- Two tests report SKIP in verbose steps, `TestCrashHelper` and `TestCrossProcessHelper`:
  child-process helpers run by their parent tests. The full race suite step is not verbose,
  so its log does not show test-level skips; every `Skip` call is listed in the package.
- Fuzzing was uneven. `FuzzNewEvidenceVerifies` (store writes) ran about 7,000 inputs on
  amd64 and 21,000 on arm64, against millions for most targets, and several logs show
  intervals at 0 per second. Longer fuzzing is deferred to M1-Q.
- The author's reading of the captures is a count by address only (60 packets, to the
  permitted test address and loopback); the assertions are `TestQualifyPackets`.

Still open for the owner:

- **Independent review.** `f6cf0f9` was re-reviewed. Not reviewed: the corrections in
  `e261a8f`, the workflow changes in `7c9995a`, and the hostname fix in `a45c846`, which
  changes code from an earlier milestone.
- **Carried from M1-E-R2 acceptance:** no independent review of the IG-R2 fixes. The CI and
  arm64 gaps of that acceptance are covered for `a45c846`, which contains that code, not
  for `6261e90` itself.
- PR #1 is an unmerged draft at `275e859`.
- **M1-D had already begun** when this review was asked not to begin it: the owner
  authorised steps 1 to 3 on a separate branch, `m1-d/supervisor`. It is not pushed, not
  merged, links no networking into the command, and is paused. It is not in this package.

## 4. Residual limitations
`LIMITATIONS.md`, "M1-C". The main ones: rate and run budgets are per process; the trust
store bundle is not identified; no outcome record for a TLS handshake or HTTP request;
authorization can change between the last check and the system call.

## 5. Deferred-work register
| To | Work |
|---|---|
| M1-D | `assessment.concurrency`, report fields for resolver and trust store |
| M2 | Link `netguard` into the command, loopback refusal tested on the shipped binary (owner decision D-1, 2026-12-08) |
| Before operational assessment | Align the planner with the M1-C destination table |
| M1-Q | `Check()` polling cost, longer fuzzing |
| M2 | TLS protocol-version probing |

No external scanner execution is part of M1-D or M2.

### Dispositions recommended by the final review (not yet owner decisions)
| Limitation | Recommendation |
|---|---|
| Per-process rate limits and budgets | Accept for M1-C; address before concurrent operational assessments |
| Trust store bundle not identified | M1-D |
| No TLS or HTTP outcome audit records | Track; resolve before operational assessments |
| Authorization check-to-system-call race | Keep as documented residual risk |
| Planner destination-policy mismatch | Resolve before operational assessments |
| Authorization polling overhead | M1-Q |
| Longer fuzzing | M1-Q |

## 6. Final independent review of `a45c846` (2026-12-08, supplied by the owner)
Recommendation: **GO for implementation-level acceptance, subject to explicit owner
approval.** Production NO-GO. The reviewer verified the package checksums, bundle, source,
CI artifacts and metadata, mutation logs, packet captures and the carried M1-E-R2 fixes,
and reran the gating tests. The reviewer did not rerun the Go tests and did not
authenticate the live GitHub runs. This review covers the items listed as unreviewed in
section 3.

### IG-M1C-F01 (low, open): expiry is not always accounted for
Confirmed by reading `internal/netguard/guard.go`. A handle that expires during the first
operation audit in `perform`, or between the two checks in `mayAct`, is refused by
`authority` without the "expired" refusal record and without marking the handle failed.
The check after the action in `perform` reads `authority` the same way. The action or its
result is still refused: no unauthorised traffic path is established. **Resolve before M2
networking integration**, with one expiry decision and deterministic tests at each audit
boundary.

The hostname defect's earlier fail-closed behaviour rests on source inspection, not an
end-to-end test.

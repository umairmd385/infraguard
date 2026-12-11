# M2-P5: immutable trust-store identity

Branch `m2/p1-destination-policy`. Reviewed baseline: `229f11f`. Production code: `03fe457`. Final candidate: `59ee836` (two later commits change tests and the mutation manifest only). Documentation follows.
**Submitted for independent review. Not pushed. No hosted CI.** P6 not started. No check implemented or wired; nothing assessed. No cipher suite added. Production NO-GO.

`da6d982`, between the baseline and `03fe457`, is the empty `[skip ci]` commit of the earlier push.

## Inventory at `229f11f`
| Item | Found |
|---|---|
| Verification paths | `Handshake` (explicit verify, `dial.go`), `HandshakeAt` (explicit verify, `probe.go`), `Get` (`tls.Config.RootCAs`, `dial.go`) |
| Roots | `g.roots` nil in production: the Go system pool, loaded implicitly |
| Startup check | `x509.SystemCertPool()` returns no error: an empty pool passed |
| Report and ledger | `trust_store: "system"`, no identity |
| Configuration | none; `SSL_CERT_FILE`, `SSL_CERT_DIR`, `GODEBUG` refused |
| Fixture overrides | tests assign `g.roots`, behind the isolation gate |

## Design
`internal/netguard/trust.go`. Source list, precedence, file and parsing rules, limits and unsupported environments: `docs/SAFETY-CONTRACT.md`, "Trust snapshot".

- The snapshot is taken in `open`, before storage is created, so a failure leaves nothing on disk and sends nothing.
- `safefile.Read` reads the bytes once from one descriptor; digest and pool come from that slice.
- The pool is a private field set only in the constructor. The boundary checker now requires the constructor to set `roots: trust.pool`, so a nil or other pool is a violation. No exported value carries it.
- A fixed list was chosen over a configuration option: nothing the operator or environment supplies selects trust.

## Report schema (no ADR changed)
Schema 1.1 adds required `trust_store_sha256`; `trust_store` becomes a closed source ID. The guard overwrites both at publication. 1.0 reports stay readable and may not carry a digest (`docs/FINDINGS-SCHEMA.md`). This is the minor version the plan foresaw. A reader built for 1.0 ignores the new field and sees a source ID where it saw `system`.

No lifetime finding and no public-trust claim is made. A locally added root is in the operating system bundle, so the snapshot cannot establish public trust; IG-M2P-R2-02 must establish it separately.

## Results
go1.27.4 **linux/amd64**, Linux 7.0.0-48, ext4, clean checkouts. P4 was accepted on arm64 evidence; **P5 was not run on arm64**.

**On `59ee836`** (`evidence/final2/`):
- `make test` exit 0: 263 passed, 0 failed, 6 gated skips outside netguard; 101 passed, 0 failed, 4 gated skips in the no-egress namespace.
- Full mutation manifest in one run: **230 of 230 CAUGHT** (16 new `M2-0-P5`).
- Release boundary and shipped-command zero-packet: pass; binary sha256 `7b05ac7147fdc597b20f80126850f7b5de8f26e10c9a7a8a95b6822fccc15083`.
- `go vet`; boundary checker with `-race`; loader tests as an unprivileged user (uid 1002).

**On `bed680d`** (`evidence/final/`; production code identical to `59ee836`):
- build, vet, `mod verify`, gofmt, `diff --check`; isolation harness (25), mutation runner end-to-end (15), gating.
- netguard `-race -count=20`: 2020 passed, 0 failed, 80 gated skips. Ledger and repeated cancellation: pass.
- Engine and store report tests `-race -count=20`: pass.
- Packet capture: P3 fail-stop boundaries unchanged; eight pinned handshakes, 0 application bytes at the peer; M1-C capture passed.

## Disclosures
- Contract tests were written first and run against a stub (`evidence/red/`): all 9 selected netguard tests and both report tests failed. `TestReplacementDuringSnapshotCannotSplitIdentity` and the mutation controls were written **after** the implementation.
- The first targeted mutation run had one survivor, `P5-LEGACY`: its test case was also refused by the source rule. `bed680d` adds a case only the digest rule refuses.
- The first full run, on `bed680d`, caught 229 of 230 (`evidence/final/full-manifest-first-1-survivor.log`). `R1-CONSTRUCTOR-ROOTS` survived because every guarded field now has an approved value, leaving the "must not set" rule untested. `59ee836` gives the rule its own test and retargets that control's detecting test; the checker is unchanged.
- `M1D-PUBLISH-RESOLVER` had its source snippet retargeted to the changed line; same invariant.
- Existing tests changed: report fixtures gained the two trust fields; the engine test expects a source ID and digest instead of `system`; schema strings moved to 1.1; boundary-checker fixtures set `roots: trust.pool`, and a "trust roots omitted" case was added.
- Three isolation scripts changed. Their namespaces now hold a **copy** of the system bundle with mode 0644: a bound root-owned file shows the overflow owner there, and two of the roots had no bundle at all. The harness no longer mounts all of `/etc/ssl`. Isolation checks are unchanged.
- The "unreadable bundle" case cannot occur for root, so it is left out inside the namespace (tests run as uid 0 there) without being reported as a skip. It ran in the unprivileged run (`evidence/final2/trust-unprivileged.log`).
- No test verifies a TLS server whose certificate chains to a real system root: that needs a real key. The no-fallback test instead shows that a currently valid root from the host bundle is unknown to a guard whose snapshot lacks it.

## Residual risk
- Strict parsing: one unparsable certificate in a host bundle refuses every audit on that host. The bundle of this host loads; RHEL, SUSE and Alpine bundles were **not tried**.
- A symbolic link anywhere in a listed path refuses that source.
- Root or the same user can change the bundle before the run; the digest identifies it but does not vouch for it.
- A file rewritten in place while being read yields whatever bytes were read. Digest and pool still agree.
- The digest changes with any byte, comments included, so equal anchors can have different identities.
- Distrust metadata that other trust stores apply (name or date constraints on specific roots) is not carried by a PEM bundle.

## Not verified, carried to M1-Q
Hosted CI; Linux arm64 for P5; other distributions; final mutation manifest on the integrated candidate; store opt-in qualification, shutdown latency, extended fuzzing (`FuzzReadHead` included); vulnerability assessment; CI timeout measurement; integrated release qualification.

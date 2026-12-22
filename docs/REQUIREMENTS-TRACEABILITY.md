# Requirements to controls to tests
Status: Accepted at M0 (2026-12-04). Test IDs: TEST-STRATEGY. `U:`, `I:`, `S:`, `C:`
are unit, integration, sandbox and CLI tests to be written at the named gate.

**Implementation status:** named tests in the M1 tables below exist in the code; that is not
a record that they passed. M2 and later work is not traced test by test. AT-11 (S06) and
N38 are not found in test code. M1-Q has not run.

## Safety requirements
| Req | Control | Tests | Gate |
|---|---|---|---|
| S01 | Handles from Snapshot | AT-01, AT-05 | B, C |
| S02 | Canonicalisation | U: table and fuzz; AT-04 | B |
| S03 | Pinned dialing | AT-08 | C |
| S04 | Destination policy | AT-07, AT-10; U: each range | C |
| S05 | netip rules | AT-09; U: zones, NAT64 | C |
| S06 | Redirect re-authorization | AT-11 | M2 |
| S07 | Budgets | AT-12; U: fake clock | C |
| S08 | Contexts | AT-22; I: hanging peers | D |
| S09 | argv only | U: metacharacters; static check | A |
| S10 | Qualified sandbox | S: ADR-0003 table | M3-S, M4-S |
| S11 | Capture and sink | AT-17 | A, E |
| S12 | ADR-0007 | AT-13, AT-14, AT-15 | E |
| S13 | Strict config | AT-19, AT-20, AT-21 | A |
| S14 | No promotion | AT-04 | B, M3 |
| S15 | Audit first | AT-16; I: read-only and failing audit sink | E, C |
| S16 | Pinned dependencies | U: tampered manifest; S: swapped binary | A, M3-S |
| S17 | Limits | One boundary test per RESOURCE-LIMITS row | A onwards |
| S18 | Read operations | I: method assertions | M2 |
| S19 | No such capability | AT-20; review at each gate | all |
| S20 | Three dimensions | AT-18, AT-23; C: exit codes | D |

## Product requirements
| Req | Control | Tests | Gate |
|---|---|---|---|
| F01 | Offline commands | AT-21; C: no traffic | A, B |
| F02 | M1 components | All AT except AT-11 | M1-Q |
| F03-F04 | DNS module | I: record fixtures per state | M2 |
| F05 | TLS module | I: expired, wrong name, untrusted, each version result | M2 |
| F06 | HTTP module | AT-11; I: header and cookie fixtures | M2 |
| F07 | Passive adapters | S: no route to targets; U: bounds | M3 |
| F08 | Active adapters | S: containment; grant activity tests | M4 |
| F09 | Report rendering | U: injection | M5 |
| F10 | diff | N35; I: incomplete-run comparisons | M6 |
| F11 | Cloud modules | To be defined in each design | M7-M9 |

## Review findings
| Finding | Control | Tests |
|---|---|---|
| M0-B01 | ADR-0006, advisory inventory | AT-02, AT-03, N21, N22, N36, N37 |
| M0-B02 | ADR-0011 | AT-05, AT-06 |
| M0-B03 | ADR-0010, SAFETY-CONTRACT precedence | AT-07, AT-08, N26, N40-N43 |
| M0-B04 | CAPABILITY-MATRIX | AT-20; U: every activity and network pair |
| M0-B05 | RESOURCE-LIMITS | AT-16, AT-19, N26; per-row tests |
| M0-B06 | ADR-0007 | AT-13 to AT-16, AT-18 |
| M0-B07 | ADR-0008 | AT-23; C: exit 0/4/5/7 |
| H01 | Audit limits | U: partial edit detected |
| H02 | Manifest | S16 tests |
| H03 | Provider consent | U: passive without providers rejected |
| H04 | GET observation | I: HEAD/GET differing fixture |
| H05 | Budgets | AT-12 |
| H06 | Vocabulary | U: unknown and non-implied values |
| H07 | TLS results | I: alert versus other failure |
| H08 | Containment | S: symlink escape (M4) |
| H09 | Qualification | S: ADR-0003 table |
| H10 | Output sink | AT-17 |
| H11 | Fingerprint | U: vectors |
| H12 | Platform probe | AT-24 |
| H13 | Provider bounds | U: oversized, endless pagination |
| H14 | doctor order | U: unverified binary never executed |
| H15 | SECURITY.md | Document review |

## Threats
| Threats | Tests |
|---|---|
| T01-T05 | AT-01, AT-04, AT-07, AT-08, AT-10, AT-11; U: injection; N30 |
| T06-T08 | S: ADR-0003; tampered manifest; refused template classes |
| T09-T13 | Fuzz; U: escape stripping; AT-13 to AT-17; U: audit chain |
| T14-T20 | AT-12, AT-19, AT-23; `govulncheck`; root warning; S: hostile repository; review |
| T21-T35 | Listed per threat in THREAT-MODEL |

## Implementation-stage requirements (review 2)
| Requirement | Tests | Gate |
|---|---|---|
| Aggregate memory and disk | N38 | M1-Q |
| Filesystem races and crash consistency | AT-13 to AT-16, AT-18, AT-24 | M1-E |
| Mandatory-check applicability | N39 | M1-D |
| Authorization cancellation | AT-03, N37 | M1-C, M1-D |
| DNS parser and destination policy | N26, N40-N43, AT-07 to AT-10 | M1-C |
| Sandbox before execution | ADR-0003 table | M3-S, M4-S |
| Go version and dependency maintenance | Recorded check at each gate | M1-A onwards |

## M1-A-R1 findings
| Finding | Tests |
|---|---|
| M1A-B01 | `TestParentTraversalIsRefused`, `TestAcceptedPathForms`, `TestLoadAppliesPathContract`, `TestRelativePathFromSymlinkedWorkingDirectory` |
| M1A-B02 | `TestDirectoryTrust`, `TestForeignDirectoryOwnerIsRefused`, `TestReplacementDuringWalkIsNotFollowed`, `TestSubstitutionStress` |
| M1A-H01 | `TestSinkReportsFailedAndShortWrites`, `TestOutputFailureIsNotSuccess`, `TestBinaryOutputFailureIsExit1` |
| M1A-H02 | `TestHostileInputsStayBounded`; ADR-0005 evaluation |
| M1A-H03 | `TestValidateRefusesUnsupportedPlatforms`, `TestUnsupportedArchitectureBinaryRefuses` |
| M1A-H04 | `TestParseResolverRejectsTransitionForms` |
| M1A-M01 | `TestRedactMultiwordAndStructuredSecrets`, `TestSecretAcrossTruncationBoundaryIsRedacted`, `TestOwnDiagnosticsSurviveRedaction` |
| M1A-M02 | `TestUsageErrorsPrecedeStartupRefusals` |
| M1A-M03 | `TestDoctorStatesProbeScope` |

## M1-B
| Requirement | Code | Tests |
|---|---|---|
| S01, AT-01 | `authz.Authorize`, `Snapshot` | `TestAuthorizationRefusals`, `TestZeroAndNilRunsDenyEverything` |
| S02, exact matching | `Snapshot.AllowsName` | `TestScopeIsExactAndExclusionsWin`, `FuzzAllowsName` |
| Exclusion precedence | `authorize.go`, `snapshot.go` | `TestAuthorizeAppliesExclusionsItself`, `TestScopeIsExactAndExclusionsWin` |
| S14, AT-04 | snapshot-only targets | `TestScopeIsExactAndExclusionsWin`, `TestPlanCoversScopeAndNothingElse`, `TestSnapshotCannotBeMutated` |
| Grant schema | `config.ParseGrants` | `TestParseGrants*`, `TestGrantExampleAndFixtures`, `FuzzParseGrants` |
| AT-02 | window, revocation | `TestAuthorizationRefusals`, `TestExpiryBoundary`, `TestBoundaryStartIsValid` |
| AT-03 (M1-B part), N21 | `Guard` | `TestAnyFileChangeCancels`, `TestExpiryInterruptsWithoutACheck`, `TestWatch*` |
| N22 | clock abstraction | `TestClockRollbackCancels`, `TestSmallRollbackCannotExtendExpiry`, `TestForwardJumpCancels` |
| N36 | no inventory input | `TestInventoryHasNoEffect` |
| Isolation | per-run guard | `TestConcurrentRunsDoNotShareAuthorization` |
| Cancellation interface | `Guard.Cancel`, parent context | `TestCancelInterfaces`, `TestCancelledGuardStaysCancelled` |
| F01 `plan`, `validate` | `planner`, `cli` | `TestPlan*`, `TestValidateAndPlanReportAuthorizationAccurately` |
| ADR-0012 on grants and documents | `safefile` reuse | `TestAuthorizationRefusals` (unsafe, symlink, untrusted directory) |

## M1-B-R1 findings
The M1-B table above names `Snapshot` and `Guard`; both are now `authz.Run`.
| Finding | Tests |
|---|---|
| M1B-B01 | `TestNoExportedFunctionAcceptsAConfiguration`, `TestSnapshotCannotBeMutated`, `TestSettingsShareNoMemory` |
| M1B-B02 | `TestEndedRunPermitsNothingAndNeedsAFreshOne`, `TestExpiredRunDeniesWithoutACheck`, `TestZeroAndNilRunsDenyEverything`, `TestConcurrentRunsDoNotShareAuthorization` |
| M1B-H01 | `TestChangesDuringAuthorizationAreRefused` |
| M1B-H02 | `TestCancellationDoesNotWaitForABlockedCheck`; latency qualification: M1-D |
| M1B-M01 | `TestPlanCoversScopeAndNothingElse`, `TestPlanPrintsEffectiveConfiguration` |
| M1B-M02 | `TestCoverageStatement`; reporting enforcement: M1-D, M2 |

## M1-E
| Requirement | Code | Tests |
|---|---|---|
| S11, AT-17 | `findings` capture, `audit`, `store.scrub` | `TestSecretsNeverSurviveCapture`, `TestRecordsAreRedacted*`, `TestSecretsAreAbsentFromEveryStoredFile` |
| S12, AT-13 | `safefile.OpenOutputRoot`, `store` | `TestOpenOutputRootRefusals`, `TestOperationsStayInTheHeldDirectory`, `TestReplacedReportRootDoesNotRedirect` |
| AT-14 | exclusive, no-follow creation | `TestPlantedFilesAreNeverOverwritten`, `TestCreateRefusals`, `TestTamperingIsRecognised` |
| AT-15 | run directory per ID | `TestExistingRunAndConcurrentRuns` |
| AT-16, S15 | sticky failure | `TestInjectedFailures*`, `TestRealWriteFailureFromFileSizeLimit`, `TestStartFailsWhenTheAuditCannotBeWritten`, `TestAuditFull*` |
| AT-18 | publication order, `Inspect` | `TestKilledProcessNeverLooksComplete`, `TestDirectorySyncFailureAfterRename*`, `TestNoSecondPublication*` |
| N29 | `Close` | `TestCloseCleansOnlyItsOwnTemporaries` |
| N35 | `findings.Decode`, `Validate` | `TestDecodeRefusesOtherSchemas`, `TestReportInvariants` |
| S17 | limits | `TestOversizedEvidence*`, `TestCollectorLimits*`, `TestEmbeddedEvidence*`, `TestBudgets*`, `TestLimitKeepsRoom*`, `TestQualifyResourceLimits` |
| S20 | report invariants | `TestReportInvariants` |
| Fingerprint v1 | `findings.Fingerprint` | `TestFingerprint*` |
| Ledger integrity | `audit.Verify` | `TestModificationDeletion*`, `TestTruncation*`, `FuzzVerify` |

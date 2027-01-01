# Confidential storage acceptance

Synthetic data only. "Exercised" means a named test ran in the amd64 gate of `e43db14`.
Software crash tests say nothing about physical power loss.

| Scenario | Exercised by | Gap |
|---|---|---|
| Encrypted snapshot and evidence leave no plaintext | `TestSealedRunKeepsNoPlaintext`, `TestAuditKeepsItsInputEncrypted` | |
| Confidential report and audit events | `TestConfidentialLedger`, `TestConfidentialAuditRequiresKeyForVerifiedReads` | |
| Missing, short, exposed or misplaced key | `TestAuditWithAnUnusableKeyIsRefused`, `TestSealRefusesALateOrShortKey` | |
| Wrong key, altered ciphertext | `TestProtectedExport`, `TestStoredFilesAreBoundToTheirRunAndName` | |
| Cross-run and file-type substitution | `TestStoredFilesAreBoundToTheirRunAndName`, `TestProtectedExport` | |
| Failed encrypted write leaves no plaintext | `TestSealedWriteFailureLeavesNoPlaintext` | |
| Interrupted publication, process kill | `TestKilledProcessNeverLooksComplete`, `TestInjectedFailuresNeverLookComplete` | Not run with encryption on |
| Concurrent access | `TestConcurrentOSProcessesDoNotCorruptEachOthersRun`, `TestOnlyOneOfManyConcurrentRunsGetsTheDirectory` | Not run with encryption on |
| Disk exhaustion | `TestRealWriteFailureFromFileSizeLimit`, `TestBudgetsStopOrMarkTheRun` | No real full filesystem (ENOSPC) |
| Key rotation | none | No end-to-end test that old and new runs each need their own key |
| Legacy compatibility | none for encrypted runs | No artifacts from an older release are read |
| Output channels | `TestSecretsAreAbsentFromEveryStoredFile` | stdout, stderr, HTML and SARIF are not swept with one synthetic corpus |

The gaps keep P7-06 and P7-02 open.

## Phase 9C candidate

The Linux tests below are implemented and cross-built. Native execution remains
BLOCKED. Historical results in the table above apply only to the older commit.

| Scenario | Candidate coverage |
|---|---|
| Encrypted process termination | `TestEncryptedProcessCrashRecovery` kills subprocesses at publication boundaries |
| Independent writers and readers | `TestEncryptedConcurrentProcesses` includes conflicting IDs and incorrect keys |
| Rotation and historical reads | `TestEncryptedRotationAndHistoricalReads` uses separate synthetic keys |
| Confidential downgrade | `TestConfidentialSealFailureCannotFallBack` and `TestConfidentialReportCannotFallBackToPlaintext` |
| Storage failure | `TestEncryptedDiskWriteFailures` injects write, sync and rename failures |

Injected ENOSPC and I/O errors do not establish real filesystem exhaustion
behavior. A disposable bounded Linux filesystem and physical power-loss testing
remain separate acceptance gates. Existing historical files are never migrated
automatically. See [Phase 9C](PHASE-9C-QUALIFICATION.md).

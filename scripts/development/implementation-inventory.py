#!/usr/bin/env python3
"""Produce a static working-tree inventory. Does not build or execute tests."""
import json
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASE = "394a5ed5d08f55e4086c91c2d4ebaee20ddfb6a3"


def task(id, phase, priority, description, status, files, security, tests, limitations, next_action):
    return dict(id=id, phase=phase, priority=priority, description=description,
                implementation_status=status, files=files, security_implications=security,
                prepared_tests=tests, verification_status="NOT_RUN",
                dependencies=["Phase 18 consolidated verification"],
                remaining_limitations=limitations, next_action=next_action)


U = "IMPLEMENTED_UNVERIFIED"
P = "IN_PROGRESS"
N = "NOT_STARTED"
TASKS = [
    task("P10-01", 10, "high", "Bounded local manifest assessment and deterministic aggregation", U,
         ["internal/assessment/assessment.go", "internal/strictjson/strictjson.go"],
         "Local scope, target binding, bounded inputs, incomplete sources remain visible",
         ["TestManifestAndBaseline", "TestCancellationBeforeRead", "TestBoundaries"],
         "Manifest does not authorize or initiate live collection", "Verify source isolation and aggregation in Phase 18"),
    task("P10-02", 10, "high", "Import existing infrastructure reports and snapshots", U,
         ["internal/assessment/assessment.go"], "Imported evidence is not independently authenticated",
         ["TestManifestAndBaseline"], "Single-target passive and baseline report import only",
         "Prepare native report fixtures and verify evaluator compatibility"),
    task("P10-03", 10, "high", "Authorized unified assessment orchestration", U,
         ["internal/cli/unified_live.go", "internal/assessment/live.go", "internal/cli/audit.go"],
         "Independent grants, guarded audit publication, cancellation and encrypted output",
         ["TestUnifiedFlagsRequireExplicitAuthorizationAndSealing", "TestLivePlanRefusesUnauthorizedSourceBeforeExport", "TestLiveScopeRejectsExpiredAndChangedGrants", "TestMergePublishedRequiresVerifiedScope", "TestUnifiedPolicyCoversPublishedSources"],
         "Private domains, bound AWS and Kubernetes, local host snapshots only; other live paths excluded",
         "Qualify authorization, revocation and mixed-source publication in Phase 18"),
    task("P11-01", 11, "high", "Normalized AWS Azure GCP offline posture", U,
         ["internal/cloudposture/posture.go", "internal/cli/rules_cmd.go"],
         "Target and freshness binding; missing facts remain unknown; no cloud calls",
         ["TestDeclaredFactsAndBinding", "TestUnsupportedResourcesRemainIncomplete", "TestRuleIDsUnique", "FuzzSnapshot"],
         "Selected boolean facts only; no live Azure or GCP collector",
         "Validate normalized facts against reviewed provider exports"),
    task("P11-02", 11, "high", "Expand read-only cloud collection", P,
         ["internal/cloudposture/posture.go"], "Credentials and endpoints must remain explicitly bound",
         [], "Additional live APIs, pagination and full effective IAM evaluation excluded from release scope",
         "Qualify existing bounded AWS collection; track expanded APIs after release"),
    task("P11-03", 11, "high", "Reuse Kubernetes workload and RBAC snapshot evaluation", U,
         ["internal/assessment/assessment.go"], "No workload execution or Secret value reads",
         ["TestManifestAndBaseline"], "Runtime admission, Gateway and complete identity coverage remain unverified",
         "Add representative Kubernetes snapshot and admission fixtures"),
    task("P12-01", 12, "high", "Static Compose CloudFormation ARM and Kustomize checks", U,
         ["internal/offline/templates.go", "internal/offline/offline.go", "internal/offline/terraform.go", "internal/offline/terraform_static.go"],
         "No template execution, expansion or remote fetching",
         ["TestStaticTemplateChecks", "FuzzStaticTemplates", "TestTerraformStaticLocalsAndDefaults"], "Same-file HCL locals and defaults are bounded; Helm Bicep Ansible and module resolution remain open",
         "Add bounded static resolution and parser fixtures"),
    task("P12-02", 12, "high", "OCI configuration and descriptor checks", U,
         ["internal/offline/templates.go"], "No image execution or layer access",
         ["TestOCIConfigDoesNotInspectLayers"], "Descriptor checks do not verify layer content or provenance",
         "Add independently verified local descriptor and provenance support"),
    task("P12-03", 12, "high", "Versioned contextual secret detection", U,
         ["internal/offline/offline.go", "internal/output/output.go"],
         "No matched credential values in findings; no online validation",
         ["TestSecretEvidenceDoesNotContainValue"], "Heuristics can miss secrets or produce false positives; detector policy remains open",
         "Add reviewed detector configuration and negative corpora"),
    task("P12-04", 12, "high", "Pinned SBOM advisory matching and license metadata", U,
         ["internal/offline/sbom.go"], "Digest pin, age and optional rollback watermark; matches do not establish exploitability",
         ["TestPinnedMultiEcosystemAdvisories", "TestEcosystemVersionOrdering"], "Canonical Go/npm/Cargo/Python/NuGet subsets; no persistent feed watermark",
         "Qualify independent version vectors and review offline feed provenance"),
    task("P13-01", 13, "high", "Evidence graph and transparent prioritization", U,
         ["internal/intelligence/intelligence.go", "internal/assessment/assessment.go"],
         "Declared relationships only; no confirmed exploitation claims",
         ["TestGraphDeterminismAndRisk"], "No cloud identity, permission or network relationship inference",
         "Add evidence-backed relationship types with negative fixtures"),
    task("P13-02", 13, "medium", "Partial technical control mappings", U,
         ["internal/intelligence/intelligence.go", "internal/cli/policy_cmd.go"],
         "Mappings cannot establish certification or compliance",
         ["TestGraphDeterminismAndRisk"], "Small NIST SP 800-53 subset only",
         "Review licensing and evidence for other requested frameworks"),
    task("P14-01", 14, "high", "Versioned policy inheritance exceptions and thresholds", U,
         ["internal/assessment/policy.go", "internal/assessment/policy_summary.go"],
         "Bounded inheritance, exact IDs, expiry, revocation and explicit coverage",
         ["TestPolicyExceptionsAndCoverage", "TestPolicyInheritanceAndCycles"],
         "Approval references are operator supplied and unauthenticated",
         "Add authenticated approval workflow if required"),
    task("P14-02", 14, "medium", "Coverage-aware historical comparison and derived lifecycle", U,
         ["internal/assessment/compare.go", "internal/assessment/lifecycle.go", "internal/cli/unified_live.go"],
         "Unsigned baselines cannot affect policy; locally verified publications require matching scope and conclusive reassessment",
         ["TestManifestAndBaseline", "TestHistoryRejectsUnverifiedPublication", "TestLifecycleRequiresConclusiveReassessment"],
         "Lifecycle derives from at most four retained publications; no independent approval authority",
         "Qualify scope changes, retention and historical integrity"),
    task("P14-03", 14, "medium", "Local CI and SIEM export contracts", U,
         ["internal/assessment/render.go", "docs/guide/ci-exports.md"], "No automatic outbound delivery",
         ["TestRenderEscapesAndLimits"], "External delivery and ticketing are consumer responsibilities",
         "Qualify SARIF ingestion and CI consumers in approved environments"),
    task("P15-01", 15, "high", "Bounded source worker pool and cancellation", U,
         ["internal/assessment/assessment.go", "internal/offline/offline.go"],
         "One to four workers, fixed source and file budgets, cancellation at traversal boundaries",
         ["TestCancellationBeforeRead", "TestManifestAndBaseline"], "Individual bounded parsers finish before cancellation is observed",
         "Measure worker scaling and cancellation latency in Phase 18"),
    task("P15-02", 15, "medium", "Prepare staged performance benchmarks", U,
         ["internal/assessment/bench_test.go"], "No detection limits weakened for benchmarks",
         ["BenchmarkReportStages", "BenchmarkLocalPipeline"], "No performance results or CPU RSS measurements collected; large workloads are batched",
         "Collect native timing, CPU, RSS, allocation, GC and stage evidence"),
    task("P16-01", 16, "high", "CLI and multi-format reports", U,
         ["internal/cli/offline_cmd.go", "internal/cli/policy_cmd.go", "internal/assessment/render.go"],
         "Contextual HTML escaping, CSV formula neutralization and report size cap",
         ["TestRenderEscapesAndLimits", "TestManifestFlags"], "Cloud SARIF has no repository location",
         "Prepare golden reports and controlled ingestion"),
    task("P16-02", 16, "medium", "Synthetic onboarding and integration documentation", U,
         ["examples/product-offline", "docs/guide/unified-assessment.md", "docs/guide/ci-exports.md"],
         "Synthetic data only; no live collection",
         [], "Examples have not been executed", "Run examples in the approved Phase 18 environment"),
    task("P17-01", 17, "high", "Persistent confidential key vault", U,
         ["internal/protection/vault_linux.go", "internal/protection/stored.go", "internal/cli/vault_cmd.go", "internal/netguard/guard.go"],
         "Private owner-checked files, locked atomic publication, historical selection and explicit retirement",
         ["TestVaultRotationRecoveryAndBinding", "TestVaultRejectsUnsafeFilesAndConcurrentWriter", "TestKeyringRotationAndRetirement", "TestConfidentialLedger"],
         "Linux only; no escrow, external rollback protection or automatic re-encryption",
         "Qualify crash recovery, filesystem exhaustion and cross-binding"),
    task("P17-02", 17, "high", "Release and deployment preparation", P,
         ["docs/project/PHASE-17-RELEASE-PREPARATION.md", "deploy/confinement"],
         "Existing gates and independent confinement requirements remain mandatory",
         [], "No release, native qualification, independent deployment or comprehensive review completed",
         "Complete static security review and approved Phase 18 acceptance"),
    task("P11-04", 11, "high", "Kubernetes effective user and ephemeral container snapshot handling", U,
         ["internal/kubecollect/collect.go"], "Read-only declared security context; no workload execution",
         ["TestEphemeralContainersAndEffectiveUser"], "Native collection does not cover all admission or Gateway resources",
         "Qualify synthetic and independently reviewed cluster response fixtures"),
    task("P12-05", 12, "high", "Bounded Dockerfile stage and variable evaluation", U,
         ["internal/offline/docker_static.go"], "No build, command execution or remote resolution",
         ["TestDockerStaticStagesAndHeredocs"], "Unsupported syntax remains incomplete",
         "Qualify parser regressions and fuzz corpus"),
    task("P16-03", 16, "medium", "Protocol check discovery and report goldens", U,
         ["internal/cli/protocol_rules.go", "internal/cli/rules_cmd.go", "internal/assessment/testdata"],
         "Descriptors identify executable checks and may emit multiple finding keys",
         ["TestIncompleteReportGoldens", "TestRenderEscapesAndLimits", "TestProtectVaultSelectors", "TestProtocolDescriptorsMatchPlanner"], "Descriptors are excluded from registered finding-rule count",
         "Verify catalogue agreement and output contracts"),
    task("P18-00", 18, "high", "Final source review and candidate preparation", U,
         ["internal/cli/unified_live.go", "internal/cli/cli.go", "scripts/qualification/phase18-verify.py",
          "docs/project/PHASE-18A-CANDIDATE.md"],
         "Confidential history requires sealed publications; vault refuses unsupported platforms",
         ["TestHistoryRequiresSealedPublication", "TestVaultRefusesUnsupportedPlatform"],
         "Candidate commit and all runtime qualification remain pending",
         "Obtain owner approval for one local candidate commit"),
    task("P18-01", 18, "high", "Consolidated verification and acceptance", N,
         ["docs/project/PHASE-18-VERIFICATION-PLAN.md"], "No acceptance claims before evidence",
         [], "All verification deferred", "Freeze a candidate and execute the approved verification plan"),
]


def main():
    changed = subprocess.check_output(["git", "diff", "--name-only", "-z", BASE], cwd=ROOT).split(b"\0")
    changed += subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=ROOT).split(b"\0")
    paths = sorted({x.decode() for x in changed if x} | {"docs/project/PRODUCT-IMPLEMENTATION-INVENTORY.json"})
    fuzz = []
    for p in sorted((ROOT / "internal").rglob("*_test.go")):
        for name in re.findall(r"^func (Fuzz\w+)\(f \*testing\.F\)", p.read_text(), re.M):
            fuzz.append(str(p.relative_to(ROOT)) + ":" + name)
    mutations = json.loads((ROOT / "scripts/qualification/mutations/manifest.json").read_text())["mutations"]
    result = dict(version=1, starting_commit=BASE,
                  starting_fingerprint="f86d074a3a7cf094ce96b1d50abdc7134d2706245633ed7dfacef5656a86953c",
                  prior_frozen_fingerprint="b5cf11fe53885ad4444cacf07bb90cc42de025e43f195ac06237bac896b49b20",
                  phase18a_starting_fingerprint="18edb5d73b2b2352cd971e4ad0e1c26682221d861904f2613ff26c5254c1750b",
                  branch="phase-10-product-completion", ending_identity="See TRANSFORMATION-TRACKER.md",
                  verification="NOT_RUN", changed_files=paths, tasks=TASKS,
                  static_target_counts=dict(go_fuzz_declarations=len(fuzz), registered_mutations=len(mutations),
                                            protocol_check_descriptors=(ROOT / "internal/cli/protocol_rules.go").read_text().split("var protocolChecks", 1)[1].split("func protocolRules", 1)[0].count('\n\t{"')),
                  fuzz_declarations=fuzz, rule_catalogue="IMPLEMENTED-RULE-CATALOGUE.json",
                  next_action="Obtain approval for a local candidate commit; authorize Phase 18B separately")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

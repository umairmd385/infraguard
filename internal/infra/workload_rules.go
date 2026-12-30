package infra

import (
	"github.com/umairmd385/infraguard/internal/findings"
)

// WorkloadRule describes a versioned, snapshot-based Kubernetes rule.
// Compliance mappings are omitted until independently mapped to control evidence.
type WorkloadRule struct {
	ID                 string         `json:"id"`
	Version            string         `json:"version"`
	Title              string         `json:"title"`
	Description        string         `json:"description"`
	Provider           string         `json:"provider"`
	ResourceType       string         `json:"resource_type"`
	Severity           string         `json:"severity"`
	RequiredEvidence   string         `json:"required_evidence"`
	Applicability      string         `json:"applicability"`
	Remediation        string         `json:"remediation"`
	References         []string       `json:"references"`
	ComplianceMappings []string       `json:"compliance_mappings"`
	Limitations        string         `json:"limitations"`
	UnsafeValue        bool           `json:"unsafe_value"`
	FindingState       findings.State `json:"finding_state"`
}

var podSecurityRefs = []string{"https://kubernetes.io/docs/concepts/security/pod-security-standards/"}
var serviceAccountRefs = []string{"https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"}
var serviceRefs = []string{"https://kubernetes.io/docs/concepts/services-networking/service/"}

var workloadRules = []WorkloadRule{
	{"k8s-privileged-pod", "1", "Privileged workload", "A container is privileged.", "kubernetes", "workload", "critical",
		"privileged", "Observed workload", "Disable privileged mode and drop unnecessary capabilities.", podSecurityRefs, nil,
		"Snapshot reflects collected workloads only.", true, findings.Fail},
	{"k8s-host-namespace-shared", "1", "Workload shares host namespaces", "A workload shares host namespaces.", "kubernetes", "workload", "high",
		"host_namespace", "Observed workload", "Disable host network, PID and IPC namespaces.", podSecurityRefs, nil,
		"The snapshot combines the three host namespace settings.", true, findings.Fail},
	{"k8s-root-container", "1", "Workload may run as root", "A workload may run as root.", "kubernetes", "workload", "medium",
		"run_as_non_root", "Observed workload", "Enforce runAsNonRoot and a non-zero runAsUser.", podSecurityRefs, nil,
		"A false value does not prove the image runs as root.", false, findings.Warning},
	{"k8s-hostpath-mount", "1", "Workload mounts node hostPath volumes", "A workload mounts a host path.", "kubernetes", "workload", "high",
		"host_path_mounts", "Observed workload", "Remove hostPath mounts where possible.", podSecurityRefs, nil,
		"Mount contents and write permissions are not established.", true, findings.Fail},
	{"k8s-sa-token-mounted", "1", "Workload mounts a ServiceAccount token", "A workload enables token automount.", "kubernetes", "workload", "medium",
		"automount_sa_token", "Observed workload", "Disable automount where API access is unnecessary.", serviceAccountRefs, nil,
		"Projected tokens and effective service account defaults may be unobserved.", true, findings.Warning},
	{"k8s-writable-rootfs", "1", "Workload has a writable root filesystem", "A workload allows writes to its root filesystem.", "kubernetes", "workload", "low",
		"writable_rootfs", "Observed workload", "Enable readOnlyRootFilesystem and use explicit writable mounts.", podSecurityRefs, nil,
		"Runtime filesystem behavior is not tested.", true, findings.Warning},
	{"k8s-exposed-ai-service", "1", "Workload declares an AI service port", "A workload declares a commonly used AI service port.", "kubernetes", "workload", "high",
		"exposed_ai_port", "Observed workload", "Review service exposure and require authentication.", serviceRefs, nil,
		"A declared port does not establish a listening service or reachability.", true, findings.Fail},
}

// WorkloadRules returns a detached copy of the supported rule catalogue.
func WorkloadRules() []WorkloadRule {
	out := make([]WorkloadRule, len(workloadRules))
	copy(out, workloadRules)
	for i := range out {
		out[i].References = append([]string(nil), out[i].References...)
		out[i].ComplianceMappings = append([]string(nil), out[i].ComplianceMappings...)
	}
	return out
}

// EvaluateWorkloadRule evaluates one rule without contacting infrastructure.
// A nil value means evidence is missing. Collection and applicability are separate.
func EvaluateWorkloadRule(id string, value *bool, collected, applicable bool) findings.State {
	for _, rule := range workloadRules {
		if rule.ID != id {
			continue
		}
		if !applicable {
			return findings.NotApplicable
		}
		if !collected {
			return findings.Skipped
		}
		if value == nil {
			return findings.Unknown
		}
		if *value == rule.UnsafeValue {
			return rule.FindingState
		}
		return findings.Pass
	}
	return findings.Error
}

// workloadRuleState uses the original JSON to distinguish an omitted boolean
// from an observed false value. Directly constructed snapshots have no source.
func workloadRuleState(snap *K8sSnapshot, index int, id string, value bool) findings.State {
	// A true value is affirmative evidence in the typed snapshot. A false
	// value also needs a source field to distinguish it from a missing field.
	if value {
		return EvaluateWorkloadRule(id, &value, true, true)
	}
	var evidence *bool
	if snap.src.doc == nil {
		evidence = &value
	} else if doc, ok := snap.src.doc.(map[string]any); ok {
		if list, ok := doc["workloads"].([]any); ok && index < len(list) {
			if item, ok := list[index].(map[string]any); ok {
				for _, rule := range workloadRules {
					if rule.ID == id {
						if _, present := item[rule.RequiredEvidence].(bool); present {
							evidence = &value
						}
						break
					}
				}
			}
		}
	}
	return EvaluateWorkloadRule(id, evidence, true, true)
}

package infra

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/umairmd385/infraguard/internal/findings"
)

// K8sSnapshot holds read-only Kubernetes cluster posture metadata (M8).
type K8sSnapshot struct {
	Metadata  *SnapshotMetadata `json:"metadata,omitempty"`
	Workloads []struct {
		Namespace        string `json:"namespace"`
		Name             string `json:"name"`
		Privileged       bool   `json:"privileged"`
		HostNamespace    bool   `json:"host_namespace"`
		RunAsNonRoot     bool   `json:"run_as_non_root"`
		HostPathMounts   bool   `json:"host_path_mounts,omitempty"`
		AutomountSAToken bool   `json:"automount_sa_token,omitempty"`
		WritableRootFS   bool   `json:"writable_rootfs,omitempty"`
		ExposedAIPort    bool   `json:"exposed_ai_port,omitempty"`
	} `json:"workloads"`
	RBACBindings []struct {
		Name           string   `json:"name"`
		Subject        string   `json:"subject"`
		SystemSubject  bool     `json:"system_subject"`
		ClusterAdmin   bool     `json:"cluster_admin"`
		WildcardRules  bool     `json:"wildcard_rules"`
		GrantsSecrets  bool     `json:"grants_secrets"`
		GrantedTargets []string `json:"granted_targets,omitempty"`
	} `json:"rbac_bindings"`
	NetworkPolicies []struct {
		Namespace string `json:"namespace"`
		Count     int    `json:"policy_count"`
	} `json:"network_policies"`
}

// ParseK8sSnapshot strictly decodes an offline Kubernetes snapshot JSON blob.
func ParseK8sSnapshot(raw []byte) (K8sSnapshot, error) {
	if len(raw) > MaxSnapshot {
		return K8sSnapshot{}, fmt.Errorf("%w: snapshot exceeds size limit", ErrSnapshot)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s K8sSnapshot
	if err := dec.Decode(&s); err != nil {
		return K8sSnapshot{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	if dec.More() {
		return K8sSnapshot{}, fmt.Errorf("%w: trailing JSON data", ErrSnapshot)
	}
	return s, nil
}

// EvaluateK8s produces deterministic findings for selected M8 Kubernetes modules.
func EvaluateK8s(cluster string, modules []string, snap K8sSnapshot) ([]findings.Check, []findings.Finding) {
	var checks []findings.Check
	var out []findings.Finding
	asset := findings.Asset{Kind: "k8s_cluster", Name: cluster}

	addCheck := func(id string, modFinds []findings.Finding) {
		state := findings.Pass
		for _, f := range modFinds {
			if f.State == findings.Fail {
				state = findings.Fail
				break
			}
			state = findings.Warning
		}
		checks = append(checks, findings.Check{
			ID: id, Version: "1", Target: cluster, State: state,
			Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "snapshot:k8s", Status: findings.Observed}},
		})
		out = append(out, modFinds...)
	}

	if slices.Contains(modules, "k8s-workloads") {
		var mf []findings.Finding
		for _, w := range snap.Workloads {
			ref := w.Namespace + "/" + w.Name
			if w.Privileged {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-privileged-pod:" + ref, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        "Privileged workload " + ref,
					Impact:       "Privileged containers bypass Linux capability isolation and can escape to the node.",
					Verification: "Inspect PodSpec securityContext.privileged on " + ref + ".",
					Remediation:  findings.Remediation{General: "Set securityContext.privileged: false and drop unnecessary capabilities."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.HostNamespace {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-host-namespace-shared:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "Workload " + ref + " shares host PID/IPC/network namespace",
					Impact:       "Sharing host namespaces exposes node processes, sockets, and traffic across pods.",
					Verification: "Verify hostNetwork, hostPID, and hostIPC are false on " + ref + ".",
					Remediation:  findings.Remediation{General: "Disable hostNetwork, hostPID, and hostIPC under Pod Security Restricted baseline."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if !w.RunAsNonRoot {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-root-container:" + ref, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "medium",
					Title:        "Workload " + ref + " may run as UID 0 (runAsNonRoot disabled)",
					Impact:       "Container escape or volume bugs executed as root carry elevated blast radius.",
					Verification: "Inspect securityContext.runAsNonRoot on " + ref + ".",
					Remediation:  findings.Remediation{General: "Enforce runAsNonRoot: true and a non-zero runAsUser."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.HostPathMounts {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-hostpath-mount:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "Workload " + ref + " mounts node hostPath volumes",
					Impact:       "Writable or sensitive hostPath mounts allow node filesystem tampering and kubelet credential theft.",
					Verification: "kubectl get pod -n " + w.Namespace + " " + w.Name + " -o jsonpath='{.spec.volumes[*].hostPath}'",
					Remediation: findings.Remediation{
						General:          "Remove hostPath volumes and enforce Pod Security Restricted baseline.",
						PlatformSpecific: []string{"kubectl label ns " + w.Namespace + " pod-security.kubernetes.io/enforce=restricted"},
					},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.AutomountSAToken {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-sa-token-mounted:" + ref, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "high",
					Title:        "Workload " + ref + " automatically mounts a ServiceAccount token",
					Impact:       "Compromised application pods can query the Kubernetes API directly using mounted JWT tokens.",
					Verification: "Inspect spec.automountServiceAccountToken on " + ref + ".",
					Remediation:  findings.Remediation{General: "Set automountServiceAccountToken: false unless the workload intentionally calls the Kubernetes API."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.WritableRootFS {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-writable-rootfs:" + ref, Asset: asset,
					State: findings.Warning, Severity: "low", Confidence: "high",
					Title:        "Workload " + ref + " allows writes to root filesystem",
					Impact:       "Attackers exploiting app bugs can drop tools or modify runtime scripts in place.",
					Verification: "Inspect securityContext.readOnlyRootFilesystem on " + ref + ".",
					Remediation:  findings.Remediation{General: "Set securityContext.readOnlyRootFilesystem: true and mount explicit emptyDir volumes where needed."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.ExposedAIPort {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-exposed-ai-service:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "Workload " + ref + " exposes AI/ML inference or vector port without isolation",
					Impact:       "Unauthenticated AI/vector ports inside or outside the cluster permit model/data extraction and abuse.",
					Verification: "Inspect Service/Ingress exposure and NetworkPolicies targeting " + ref + ".",
					Remediation:  findings.Remediation{General: "Place AI services behind authenticated internal gateways and enforce namespace default-deny NetworkPolicies."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.workloads", mf)
	}

	if slices.Contains(modules, "k8s-rbac") {
		var mf []findings.Finding
		for _, b := range snap.RBACBindings {
			if b.SystemSubject {
				continue
			}
			if b.WildcardRules {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-rbac-wildcard:" + b.Name, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        "RBAC binding " + b.Name + " grants wildcard rules to " + b.Subject,
					Impact:       "Wildcard RBAC permits creating privileged pods or reading cluster secrets.",
					Verification: "Audit Role/ClusterRole referenced by binding " + b.Name + ".",
					Remediation:  findings.Remediation{General: "Replace wildcard verbs/resources with explicit minimal resource permissions."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if b.ClusterAdmin {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-cluster-admin-binding:" + b.Name, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "Non-system subject " + b.Subject + " bound to cluster-admin (" + b.Name + ")",
					Impact:       "Full cluster-admin privileges turn any pod compromise into total cluster takeover.",
					Verification: "Inspect ClusterRoleBinding " + b.Name + ".",
					Remediation:  findings.Remediation{General: "Remove cluster-admin binding and scope permissions to specific namespaces."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if b.GrantsSecrets {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-rbac-secrets-access:" + b.Name, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "RBAC binding " + b.Name + " exposes Secrets to " + b.Subject,
					Impact:       "Access to Kubernetes Secrets enables credential theft across workloads.",
					Verification: "Verify whether " + b.Subject + " strictly requires Secret read access.",
					Remediation:  findings.Remediation{General: "Restrict Secrets access to dedicated workloads via resourceNames or external secret stores."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.rbac", mf)
	}

	if slices.Contains(modules, "k8s-network") {
		var mf []findings.Finding
		for _, np := range snap.NetworkPolicies {
			if np.Count == 0 {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.network", CheckVersion: "1", Key: "k8s-default-allow-namespace:" + np.Namespace, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "high",
					Title:        "Namespace " + np.Namespace + " has no NetworkPolicy (unrestricted pod traffic)",
					Impact:       "Without NetworkPolicies, compromised pods can probe every service and pod across namespaces.",
					Verification: "List NetworkPolicies in namespace " + np.Namespace + ".",
					Remediation:  findings.Remediation{General: "Apply a default-deny ingress/egress NetworkPolicy and allow only required flows."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.network", mf)
	}

	return checks, out
}

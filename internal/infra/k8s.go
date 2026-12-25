package infra

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// k8sPower is a permission that leads to more permissions.
type k8sPower struct {
	Power string `json:"power"`
	// Limited says every rule granting it names resourceNames.
	Limited bool `json:"limited"`
}

// K8sSnapshot holds read-only Kubernetes cluster posture metadata (M8).
type K8sSnapshot struct {
	Metadata  *SnapshotMetadata `json:"metadata,omitempty"`
	Workloads []struct {
		Namespace        string `json:"namespace"`
		Name             string `json:"name"`
		OwnerKind        string `json:"owner_kind,omitempty"`
		OwnerName        string `json:"owner_name,omitempty"`
		Replicas         int    `json:"replicas,omitempty"`
		Privileged       bool   `json:"privileged"`
		HostNamespace    bool   `json:"host_namespace"`
		RunAsNonRoot     bool   `json:"run_as_non_root"`
		HostPathMounts   bool   `json:"host_path_mounts,omitempty"`
		AutomountSAToken bool   `json:"automount_sa_token,omitempty"`
		WritableRootFS   bool   `json:"writable_rootfs,omitempty"`
		ExposedAIPort    bool   `json:"exposed_ai_port,omitempty"`
		// ServiceAccountNames is a list: replicas can differ mid-rollout.
		ServiceAccountNames []string `json:"service_account_names,omitempty"`
	} `json:"workloads"`
	RBACBindings []struct {
		Name           string   `json:"name"`
		Subject        string   `json:"subject"`
		SystemSubject  bool     `json:"system_subject"`
		ClusterAdmin   bool     `json:"cluster_admin"`
		WildcardRules  bool     `json:"wildcard_rules"`
		GrantsSecrets  bool     `json:"grants_secrets"`
		GrantedTargets []string `json:"granted_targets,omitempty"`
		// Powers is absent from snapshots without metadata.powers_recorded.
		Powers []k8sPower `json:"powers,omitempty"`
	} `json:"rbac_bindings"`
	NetworkPolicies []struct {
		Namespace string `json:"namespace"`
		Count     int    `json:"policy_count"`
	} `json:"network_policies"`
	// The sections below are nil in snapshots older than them, which makes the
	// checks that read them UNKNOWN.
	Namespaces      []k8sNamespace      `json:"namespaces,omitempty"`
	ServiceAccounts []k8sServiceAccount `json:"service_accounts,omitempty"`
	Ingresses       []k8sIngress        `json:"ingresses,omitempty"`
	Gateways        []k8sGateway        `json:"gateways,omitempty"`
	HTTPRoutes      []k8sHTTPRoute      `json:"http_routes,omitempty"`
	Services        []k8sService        `json:"services,omitempty"`

	unproven map[string]bool
	// noReplicas says a workload does not tell whether a pod of it runs.
	noReplicas bool
	src        source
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
	if _, err := dec.Token(); err != io.EOF {
		return K8sSnapshot{}, fmt.Errorf("%w: trailing JSON data", ErrSnapshot)
	}
	s.unproven = unprovenSections(raw, k8sRequired)
	s.noReplicas = unprovenSections(raw, map[string]string{"workloads": "replicas"})["workloads"]
	s.src = newSource(raw, s.Metadata)
	return s, nil
}

// broadSubject reports subjects that stand for anyone, or for service accounts
// (all, one namespace's, or one in its user form), and so are never an expected
// system grant although their names start with "system:".
func broadSubject(subject string) bool {
	_, name, _ := strings.Cut(subject, ":")
	switch name {
	case "system:anonymous", "system:unauthenticated", "system:authenticated", "system:serviceaccounts":
		return true
	}
	return strings.HasPrefix(name, "system:serviceaccounts:") || strings.HasPrefix(name, "system:serviceaccount:")
}

// EvaluateK8s produces deterministic findings for selected M8 Kubernetes modules.
func EvaluateK8s(cluster string, modules []string, snap K8sSnapshot) ([]findings.Check, []findings.Finding) {
	var checks []findings.Check
	var out []findings.Finding
	asset := findings.Asset{Kind: "k8s_cluster", Name: cluster}
	snap.src = snap.src.remembering()

	addCheck := func(id string, present map[string]bool, modFinds []findings.Finding) {
		sortBySeverity(modFinds)
		checks = append(checks, moduleCheck(id, cluster, "snapshot:k8s", snap.Metadata, without(present, snap.unproven), modFinds))
		out = append(out, modFinds...)
	}

	if slices.Contains(modules, "k8s-workloads") {
		var mf []findings.Finding
		for i, w := range snap.Workloads {
			evidence := func(field, value string) []findings.Evidence {
				return snap.src.items(snap.workload(i, map[string]string{"replicas": strconv.Itoa(w.Replicas), field: value}))
			}
			ref := w.Namespace + "/" + w.Name
			label := ref
			tag := systemTag(w.Namespace)
			if w.Replicas > 1 {
				label = fmt.Sprintf("%s (x%d pods)", ref, w.Replicas)
			}
			if w.Privileged {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-privileged-pod:" + ref, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        tag + "Privileged workload " + label,
					Impact:       "Privileged containers bypass Linux capability isolation and can escape to the node.",
					Verification: "Inspect PodSpec securityContext.privileged on " + ref + ".",
					Evidence:     evidence("privileged", "true"),
					Remediation:  findings.Remediation{General: "Set securityContext.privileged: false and drop unnecessary capabilities."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.HostNamespace {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-host-namespace-shared:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        tag + "Workload " + label + " shares host PID/IPC/network namespace",
					Impact:       "Sharing host namespaces exposes node processes, sockets, and traffic across pods.",
					Verification: "Verify hostNetwork, hostPID, and hostIPC are false on " + ref + ".",
					Evidence:     evidence("host_namespace", "true"),
					Remediation:  findings.Remediation{General: "Disable hostNetwork, hostPID, and hostIPC under Pod Security Restricted baseline."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if !w.RunAsNonRoot {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-root-container:" + ref, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "medium",
					Title:        tag + "Workload " + label + " may run as UID 0 (runAsNonRoot disabled)",
					Impact:       "Container escape or volume bugs executed as root carry elevated blast radius.",
					Verification: "Inspect securityContext.runAsNonRoot on " + ref + ".",
					Evidence:     evidence("run_as_non_root", "false"),
					Remediation:  findings.Remediation{General: "Enforce runAsNonRoot: true and a non-zero runAsUser."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.HostPathMounts {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-hostpath-mount:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:  tag + "Workload " + label + " mounts node hostPath volumes",
					Impact: "Writable or sensitive hostPath mounts allow node filesystem tampering and kubelet credential theft.",
					Verification: verification("Inspect spec.volumes[*].hostPath on pods in the namespace named above.",
						"kubectl get pods -n "+w.Namespace+" -o jsonpath='{.items[*].spec.volumes[*].hostPath}'", w.Namespace),
					Evidence: evidence("host_path_mounts", "true"),
					Remediation: findings.Remediation{
						General:          "Remove hostPath volumes and enforce Pod Security Restricted baseline.",
						PlatformSpecific: command("kubectl label ns "+w.Namespace+" pod-security.kubernetes.io/enforce=restricted", w.Namespace),
					},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.AutomountSAToken {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-sa-token-mounted:" + ref, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "high",
					Title:        tag + "Workload " + label + " mounts a ServiceAccount token",
					Impact:       "Compromised application pods may query the Kubernetes API directly using mounted JWT tokens.",
					Verification: "Inspect automountServiceAccountToken on " + ref + " and on its ServiceAccount, and its projected serviceAccountToken volumes.",
					Evidence:     evidence("automount_sa_token", "true"),
					Remediation:  findings.Remediation{General: "Disable automountServiceAccountToken unless the workload intentionally calls the Kubernetes API."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.WritableRootFS {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-writable-rootfs:" + ref, Asset: asset,
					State: findings.Warning, Severity: "low", Confidence: "high",
					Title:        tag + "Workload " + label + " allows writes to root filesystem",
					Impact:       "Attackers exploiting app bugs can drop tools or modify runtime scripts in place.",
					Verification: "Inspect securityContext.readOnlyRootFilesystem on " + ref + ".",
					Evidence:     evidence("writable_rootfs", "true"),
					Remediation:  findings.Remediation{General: "Set securityContext.readOnlyRootFilesystem: true and mount explicit emptyDir volumes where needed."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if w.ExposedAIPort {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-exposed-ai-service:" + ref, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        tag + "Workload " + label + " declares a port commonly used by AI or vector services",
					Impact:       "If an unauthenticated model or vector service listens there, data can be extracted or abused. Reachability, a listening service and network isolation were NOT verified.",
					Verification: "Inspect Service/Ingress exposure and NetworkPolicies targeting " + ref + ".",
					Evidence:     evidence("exposed_ai_port", "true"),
					Remediation:  findings.Remediation{General: "Place AI services behind authenticated internal gateways and enforce namespace default-deny NetworkPolicies."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.workloads", map[string]bool{"workloads": snap.Workloads != nil}, mf)
		addCheck("k8s.admission", map[string]bool{"namespaces": snap.Namespaces != nil}, admissionFindings(asset, snap))
		addCheck("k8s.identity", map[string]bool{
			"workloads": snap.Workloads != nil, "service_accounts": snap.ServiceAccounts != nil,
		}, identityFindings(asset, snap))
	}

	if slices.Contains(modules, "k8s-rbac") {
		var mf []findings.Finding
		for i, b := range snap.RBACBindings {
			if b.SystemSubject && !broadSubject(b.Subject) {
				continue
			}
			evidence := func(field string) []findings.Evidence {
				return snap.src.items(snap.binding(i, map[string]string{field: "true"}))
			}
			if b.WildcardRules {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-rbac-wildcard:" + b.Name + ":" + b.Subject, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        "RBAC binding " + b.Name + " grants wildcard rules to " + b.Subject,
					Impact:       "Wildcard RBAC permits creating privileged pods or reading cluster secrets.",
					Verification: "Audit Role/ClusterRole referenced by binding " + b.Name + ".",
					Evidence:     evidence("wildcard_rules"),
					Remediation:  findings.Remediation{General: "Replace wildcard verbs/resources with explicit minimal resource permissions."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if b.ClusterAdmin {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-cluster-admin-binding:" + b.Name + ":" + b.Subject, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "Subject " + b.Subject + " bound to cluster-admin (" + b.Name + ")",
					Impact:       "Full cluster-admin privileges turn any pod compromise into total cluster takeover.",
					Verification: "Inspect ClusterRoleBinding " + b.Name + ".",
					Evidence:     evidence("cluster_admin"),
					Remediation:  findings.Remediation{General: "Remove cluster-admin binding and scope permissions to specific namespaces."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if b.GrantsSecrets {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.rbac", CheckVersion: "1", Key: "k8s-rbac-secrets-access:" + b.Name + ":" + b.Subject, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "RBAC binding " + b.Name + " grants Secrets access to " + b.Subject,
					Impact:       "Access to Kubernetes Secrets enables credential theft across workloads.",
					Verification: "Verify whether " + b.Subject + " strictly requires Secret read access.",
					Evidence:     evidence("grants_secrets"),
					Remediation:  findings.Remediation{General: "Restrict Secrets access to dedicated workloads via resourceNames or external secret stores."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.rbac", map[string]bool{"rbac_bindings": snap.RBACBindings != nil}, mf)

		// An older snapshot says nothing of powers, which is not "none".
		recorded := snap.Metadata != nil && snap.Metadata.PowersRecorded
		complete := recorded && snap.RBACBindings != nil
		for _, b := range snap.RBACBindings {
			complete = complete && b.Powers != nil
			for _, p := range b.Powers {
				complete = complete && atoms[p.Power] // one it cannot judge
			}
		}
		var escalations []findings.Finding
		if recorded {
			escalations = escalationFindings(asset, snap)
		}
		// Under the section's own name, so that metadata.incomplete applies.
		// Paths through exec cannot be judged without the workloads.
		addCheck("k8s.escalation", map[string]bool{
			"rbac_bindings": complete, "workloads": snap.Workloads != nil && !snap.noReplicas,
		}, escalations)
	}

	if slices.Contains(modules, "k8s-network") {
		var mf []findings.Finding
		for i, np := range snap.NetworkPolicies {
			if np.Count == 0 {
				if f, err := findings.New(findings.Input{
					CheckID: "k8s.network", CheckVersion: "1", Key: "k8s-default-allow-namespace:" + np.Namespace, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "high",
					Title:        "Namespace " + np.Namespace + " has no NetworkPolicy (unrestricted pod traffic)",
					Impact:       "Without NetworkPolicies, compromised pods can probe every service and pod across namespaces.",
					Verification: "List NetworkPolicies in namespace " + np.Namespace + ".",
					Evidence:     snap.src.item(at("/network_policies", i), map[string]string{"namespace": np.Namespace, "policy_count": "0"}),
					Remediation:  findings.Remediation{General: "Apply a default-deny ingress/egress NetworkPolicy and allow only required flows."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("k8s.network", map[string]bool{"network_policies": snap.NetworkPolicies != nil}, mf)
		addCheck("k8s.exposure", map[string]bool{
			"ingresses": snap.Ingresses != nil, "gateways": snap.Gateways != nil,
			"http_routes": snap.HTTPRoutes != nil, "services": snap.Services != nil,
		}, exposureFindings(asset, snap))
	}

	return checks, out
}

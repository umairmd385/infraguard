package kubecollect

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type policyRule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	Verbs         []string `json:"verbs"`
	ResourceNames []string `json:"resourceNames"`
}
type role struct {
	Metadata metadata     `json:"metadata"`
	Rules    []policyRule `json:"rules"`
}
type subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}
type binding struct {
	Metadata metadata `json:"metadata"`
	RoleRef  struct {
		APIGroup string `json:"apiGroup"`
		Kind     string `json:"kind"`
		Name     string `json:"name"`
	} `json:"roleRef"`
	Subjects []subject `json:"subjects"`
}
type power struct {
	Power   string `json:"power"`
	Limited bool   `json:"limited"`
}
type observedBinding struct {
	Name         string  `json:"name"`
	Subject      string  `json:"subject"`
	ClusterAdmin bool    `json:"cluster_admin"`
	Wildcard     bool    `json:"wildcard_rules"`
	Secrets      bool    `json:"grants_secrets"`
	Powers       []power `json:"powers"`
}

var objectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}$`)
var identityName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,511}$`)

func matches(values []string, value string) bool {
	return slices.Contains(values, "*") || slices.Contains(values, value)
}
func resourceMatches(values []string, resource string) bool {
	if matches(values, resource) {
		return true
	}
	_, sub, ok := strings.Cut(resource, "/")
	return ok && slices.Contains(values, "*/"+sub)
}

// powersFor describes permissions in the observed RBAC rules. It does not
// account for authorization outside RBAC or admission decisions.
func powersFor(rules []policyRule) (wild, secrets, admin bool, powers []power) {
	grants := map[string]bool{} // true when every granting rule is name-limited
	for _, r := range rules {
		if len(r.APIGroups) == 0 || len(r.Resources) == 0 || len(r.Verbs) == 0 {
			continue
		}
		wild = wild || slices.Contains(r.Verbs, "*") || slices.Contains(r.Resources, "*")
		admin = admin || slices.Contains(r.Verbs, "*") && slices.Contains(r.Resources, "*") && slices.Contains(r.APIGroups, "*") && len(r.ResourceNames) == 0
		allow := func(group, resource string, verbs ...string) bool {
			if !matches(r.APIGroups, group) || !resourceMatches(r.Resources, resource) {
				return false
			}
			return slices.ContainsFunc(verbs, func(v string) bool { return matches(r.Verbs, v) })
		}
		secrets = secrets || allow("", "secrets", "get", "list", "watch")
		add := func(name string, yes bool) {
			if !yes {
				return
			}
			limited := len(r.ResourceNames) > 0
			if prev, ok := grants[name]; ok {
				limited = limited && prev
			}
			grants[name] = limited
		}
		add("exec", allow("", "pods/exec", "create", "get") || allow("", "pods/attach", "create", "get") || allow("", "pods", "patch", "update"))
		workload := allow("", "pods", "create")
		for _, resource := range []string{"deployments", "statefulsets", "daemonsets", "replicasets"} {
			workload = workload || allow("apps", resource, "create", "patch", "update")
		}
		for _, resource := range []string{"jobs", "cronjobs"} {
			workload = workload || allow("batch", resource, "create", "patch", "update")
		}
		add("run-workloads", workload)
		add("mint-tokens", allow("", "serviceaccounts/token", "create"))
		add("impersonate", allow("", "users", "impersonate") || allow("", "groups", "impersonate") || allow("", "serviceaccounts", "impersonate") || allow("authentication.k8s.io", "userextras/*", "impersonate") || allow("authentication.k8s.io", "uids", "impersonate"))
		add("kubelet", allow("", "nodes/proxy", "get", "create", "patch", "update", "*"))
		add("admission", allow("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create", "patch", "update") || allow("admissionregistration.k8s.io", "validatingwebhookconfigurations", "create", "patch", "update"))
		add("bind", allow("rbac.authorization.k8s.io", "roles", "bind") || allow("rbac.authorization.k8s.io", "clusterroles", "bind"))
		add("escalate", allow("rbac.authorization.k8s.io", "roles", "escalate") || allow("rbac.authorization.k8s.io", "clusterroles", "escalate"))
		add("write-bindings", allow("rbac.authorization.k8s.io", "rolebindings", "create", "patch", "update") || allow("rbac.authorization.k8s.io", "clusterrolebindings", "create", "patch", "update"))
		add("write-roles", allow("rbac.authorization.k8s.io", "roles", "create", "patch", "update") || allow("rbac.authorization.k8s.io", "clusterroles", "create", "patch", "update"))
		add("approve", allow("certificates.k8s.io", "certificatesigningrequests/approval", "update", "patch"))
		add("sign", allow("certificates.k8s.io", "signers", "approve"))
	}
	powers = make([]power, 0, len(grants))
	for name, limited := range grants {
		powers = append(powers, power{name, limited})
	}
	slices.SortFunc(powers, func(a, b power) int { return strings.Compare(a.Power, b.Power) })
	return
}

func collectRBAC(ctx context.Context, c cluster, get func(netguard.ClusterRead) func(string, any) error) ([]observedBinding, bool) {
	roles := map[string]role{}
	type summary struct {
		wild, secrets, admin bool
		powers               []power
	}
	summaries := map[string]summary{}
	ruleCount := 0
	complete := true
	for _, r := range []struct {
		read    netguard.ClusterRead
		cluster bool
	}{{netguard.ClusterRoles, false}, {netguard.ClusterClusterRoles, true}} {
		items, err := pages(get(r.read), list[role]{})
		if err != nil {
			complete = false
			continue
		}
		for _, item := range items {
			m := item.Metadata
			key := "c/" + m.Name
			if !r.cluster {
				key = "n/" + m.Namespace + "/" + m.Name
			}
			if !objectName.MatchString(m.Name) || !r.cluster && !objectName.MatchString(m.Namespace) {
				complete = false
				continue
			}
			if _, exists := roles[key]; exists {
				complete = false
				continue
			}
			ruleCount += len(item.Rules)
			if ruleCount > 100000 {
				complete = false
				continue
			}
			roles[key] = item
		}
	}
	out := []observedBinding{}
	for _, r := range []struct {
		read    netguard.ClusterRead
		cluster bool
	}{{netguard.ClusterRoleBindings, false}, {netguard.ClusterClusterRoleBindings, true}} {
		items, err := pages(get(r.read), list[binding]{})
		if err != nil {
			complete = false
			continue
		}
		for _, b := range items {
			m := b.Metadata
			if !objectName.MatchString(m.Name) || !r.cluster && !objectName.MatchString(m.Namespace) ||
				b.RoleRef.APIGroup != "rbac.authorization.k8s.io" || !objectName.MatchString(b.RoleRef.Name) {
				complete = false
				continue
			}
			name, key := "crb/"+m.Name, "c/"+b.RoleRef.Name
			if !r.cluster {
				name = "rb/" + m.Namespace + "/" + m.Name
			}
			switch b.RoleRef.Kind {
			case "Role":
				if r.cluster {
					complete = false
					continue
				}
				key = "n/" + m.Namespace + "/" + b.RoleRef.Name
			case "ClusterRole":
			default:
				complete = false
				continue
			}
			ref, ok := roles[key]
			if !ok {
				complete = false
				continue
			}
			result, found := summaries[key]
			if !found {
				result.wild, result.secrets, result.admin, result.powers = powersFor(ref.Rules)
				summaries[key] = result
			}
			wild, sec, admin, powers := result.wild, result.secrets, result.admin, result.powers
			for _, s := range b.Subjects {
				if !identityName.MatchString(s.Name) {
					complete = false
					continue
				}
				who := s.Kind + ":" + s.Name
				switch s.Kind {
				case "ServiceAccount":
					ns := s.Namespace
					if ns == "" && !r.cluster {
						ns = m.Namespace
					}
					if !objectName.MatchString(ns) || !objectName.MatchString(s.Name) {
						complete = false
						continue
					}
					who = "ServiceAccount:system:serviceaccount:" + ns + ":" + s.Name
				case "User", "Group":
				default:
					complete = false
					continue
				}
				if len(out) >= 20000 {
					return out, false
				}
				out = append(out, observedBinding{name, who, r.cluster && b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == "cluster-admin" && admin, wild, sec, powers})
			}
		}
	}
	return out, complete && ctx.Err() == nil
}

func collectServiceAccounts(get func(string, any) error) ([]map[string]string, bool) {
	type account struct {
		Metadata struct {
			Name        string            `json:"name"`
			Namespace   string            `json:"namespace"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	items, err := pages(get, list[account]{})
	if err != nil {
		return nil, false
	}
	out := []map[string]string{}
	complete := true
	for _, item := range items {
		m := item.Metadata
		if !objectName.MatchString(m.Name) || !objectName.MatchString(m.Namespace) {
			complete = false
			continue
		}
		arn := m.Annotations["eks.amazonaws.com/role-arn"]
		if arn == "" {
			continue
		}
		if !roleARN.MatchString(arn) {
			complete = false
			continue
		}
		out = append(out, map[string]string{"namespace": m.Namespace, "name": m.Name, "role_arn": arn})
	}
	return out, complete
}

var roleARN = regexp.MustCompile(`^arn:aws(-us-gov|-cn)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)

// enrichSecurity adds only sections requested by the operator. Missing or
// unresolved RBAC references prevent a completeness claim.
func enrichSecurity(ctx context.Context, c cluster, raw []byte, get func(netguard.ClusterRead) func(string, any) error, modules []string) ([]byte, error) {
	if !slices.Contains(modules, "k8s-rbac") && !slices.Contains(modules, "k8s-workloads") && !slices.Contains(modules, "k8s-network") {
		return raw, nil
	}
	var snapshot map[string]json.RawMessage
	if json.Unmarshal(raw, &snapshot) != nil {
		return nil, errCollection
	}
	var meta map[string]any
	if json.Unmarshal(snapshot["metadata"], &meta) != nil {
		return nil, errCollection
	}
	var missing []string
	if b := meta["incomplete"]; b != nil {
		enc, _ := json.Marshal(b)
		if json.Unmarshal(enc, &missing) != nil {
			return nil, errCollection
		}
	}
	put := func(key string, v any) { b, _ := json.Marshal(v); snapshot[key] = b }
	if slices.Contains(modules, "k8s-rbac") {
		bindings, complete := collectRBAC(ctx, c, get)
		put("rbac_bindings", bindings)
		meta["powers_recorded"] = complete
		if !complete {
			missing = append(missing, "rbac_bindings")
		}
	}
	if slices.Contains(modules, "k8s-rbac") || slices.Contains(modules, "k8s-workloads") {
		accounts, complete := collectServiceAccounts(get(netguard.ClusterServiceAccounts))
		if accounts != nil {
			put("service_accounts", accounts)
		}
		if !complete {
			missing = append(missing, "service_accounts")
		}
	}
	if slices.Contains(modules, "k8s-network") {
		sections, unread := collectNetwork(get, snapshot["namespaces"])
		for name, value := range sections {
			put(name, value)
		}
		missing = append(missing, unread...)
	}

	if ctx.Err() != nil {
		return nil, errCollection
	}
	slices.Sort(missing)
	meta["incomplete"] = slices.Compact(missing)
	put("metadata", meta)
	out, err := json.Marshal(snapshot)
	if err != nil || len(out) > infra.MaxSnapshot {
		return nil, errCollection
	}
	return out, nil
}

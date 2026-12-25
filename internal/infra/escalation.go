package infra

import (
	"cmp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// grant is one power a subject holds through a binding.
type grant struct {
	subject, binding string
	// namespace is where the power holds; empty means the whole cluster.
	namespace, power string
	limited          bool
	// with is the other binding of a power that takes two permissions.
	with string
}

// powerPairs are the powers that take two permissions. Either alone is nothing.
var powerPairs = []struct{ power, first, second string }{
	{"grant", "bind", "write-bindings"},
	{"grant", "escalate", "write-roles"},
	{"approve-certs", "approve", "sign"},
}

// powerText is what a finding says of a power.
type powerText struct {
	power, phrase, impact, fix string
}

// powerTexts is in the order the powers are reported.
var powerTexts = []powerText{
	{"grant", "role granting", "Subject can give itself any role.",
		"Remove bind, escalate and write access to RBAC roles and bindings."},
	{"impersonate", "impersonation", "Subject can act as other users, groups or ServiceAccounts, with their permissions.",
		"Remove the impersonate verb, or name the identities it needs with resourceNames."},
	{"kubelet", "kubelet access", "Subject can run commands or code in pods through the kubelet, past the API server's checks.",
		"Remove access to nodes/proxy."},
	{"exec", "exec into pods", "Subject can run commands or code in pods, and use their ServiceAccount tokens.",
		"Remove exec and attach on pods, and patch and update on pods."},
	{"run-workloads", "workload creation", "Subject can run code as any ServiceAccount a new or changed workload may name.",
		"Remove create and write access to pods and workload controllers."},
	{"mint-tokens", "token minting", "Subject can obtain tokens for ServiceAccounts and act as them.",
		"Remove create on serviceaccounts/token, or name the accounts it needs with resourceNames."},
	{"approve-certs", "certificate approval", "Subject can approve a certificate for a more powerful identity.",
		"Remove update on certificatesigningrequests/approval and approve on signers."},
	{"admission", "admission control changes", "Subject can alter what is being created, through admission webhooks.",
		"Remove write access to admission webhook configurations."},
}

// atoms are the permissions the collector records.
var atoms = map[string]bool{
	"exec": true, "run-workloads": true, "mint-tokens": true, "impersonate": true, "kubelet": true, "admission": true,
	"bind": true, "escalate": true, "write-bindings": true, "write-roles": true, "approve": true, "sign": true,
}

// direct reports a permission that is a power by itself.
func direct(atom string) bool {
	return atoms[atom] && slices.ContainsFunc(powerTexts, func(t powerText) bool { return t.power == atom })
}

// held is every permission of each counted subject, once per binding, sorted by
// binding, with the subjects in the order they appear.
func held(snap K8sSnapshot) (subjects []string, of map[string][]grant) {
	of = map[string][]grant{}
	at := map[[3]string]int{}
	for _, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) {
			continue
		}
		namespace := bindingNamespace(b.Name)
		for _, p := range b.Powers {
			key := [3]string{b.Name, b.Subject, p.Power}
			if i, ok := at[key]; ok {
				of[b.Subject][i].limited = of[b.Subject][i].limited && p.Limited
				continue
			}
			if _, ok := of[b.Subject]; !ok {
				subjects = append(subjects, b.Subject)
			}
			at[key] = len(of[b.Subject])
			of[b.Subject] = append(of[b.Subject],
				grant{subject: b.Subject, binding: b.Name, namespace: namespace, power: p.Power, limited: p.Limited})
		}
	}
	for _, list := range of {
		slices.SortStableFunc(list, func(a, b grant) int { return cmp.Compare(a.binding, b.binding) })
	}
	return subjects, of
}

// bindingNamespace is where a binding holds; empty means the whole cluster.
func bindingNamespace(name string) string {
	rest, ok := strings.CutPrefix(name, "rb/")
	if !ok {
		return ""
	}
	namespace, _, _ := strings.Cut(rest, "/")
	return namespace
}

// grants lists the powers each binding gives its subject. Those that take two
// permissions are combined per subject and scope, over all its bindings.
func grants(snap K8sSnapshot) []grant {
	var out []grant
	subjects, of := held(snap)
	for _, subject := range subjects {
		for _, g := range of[subject] {
			if direct(g.power) {
				out = append(out, g)
			}
		}
		out = append(out, combined(of[subject])...)
	}
	return out
}

// combined is the powers one subject's permissions make together, from a list
// sorted by binding. A binding that holds a pair by itself has its own grant, so
// that its key does not depend on any other binding. Across bindings, a
// cluster-wide permission also counts in every namespace.
func combined(list []grant) []grant {
	var bindings []string
	var scopes []string
	of := map[string]map[string]grant{} // binding -> permission
	inScope := map[string][]string{}    // namespace -> bindings
	best := map[[2]string]grant{}       // namespace, permission; unlimited if any
	for _, g := range list {
		if of[g.binding] == nil {
			of[g.binding] = map[string]grant{}
			bindings = append(bindings, g.binding)
			if inScope[g.namespace] == nil {
				scopes = append(scopes, g.namespace)
			}
			inScope[g.namespace] = append(inScope[g.namespace], g.binding)
		}
		of[g.binding][g.power] = g
		key := [2]string{g.namespace, g.power}
		if b, ok := best[key]; !ok || b.limited && !g.limited {
			best[key] = g
		}
	}
	slices.Sort(scopes)
	find := func(permission, scope string) (grant, bool) {
		g, ok := best[[2]string{scope, permission}]
		if wide, found := best[[2]string{"", permission}]; found && (!ok || g.limited && !wide.limited) {
			return wide, true
		}
		return g, ok
	}

	var out []grant
	at := map[[2]string]int{} // binding, power
	add := func(g grant) {
		key := [2]string{g.binding, g.power}
		if i, ok := at[key]; !ok {
			at[key] = len(out)
			out = append(out, g)
		} else if out[i].limited && !g.limited {
			out[i] = g
		}
	}
	for _, power := range []string{"grant", "approve-certs"} {
		single := map[string]grant{} // namespace; unlimited if any
		for _, binding := range bindings {
			for _, p := range powerPairs {
				a, first := of[binding][p.first]
				b, second := of[binding][p.second]
				if p.power != power || !first || !second {
					continue
				}
				g := grant{subject: a.subject, binding: binding, namespace: a.namespace, power: power,
					limited: a.limited || b.limited}
				add(g)
				if s, ok := single[g.namespace]; !ok || s.limited && !g.limited {
					single[g.namespace] = g
				}
			}
		}
		for _, scope := range scopes {
			alone, found := single[scope]
			if wide, ok := single[""]; ok && (!found || !wide.limited) {
				alone, found = wide, true
			}
			// across combines each binding of the scope that holds one half
			// with the best other half.
			across := func(writing bool) (any bool) {
				for _, binding := range inScope[scope] {
					for _, p := range powerPairs {
						mine, other := p.first, p.second
						if writing {
							mine, other = p.second, p.first
						}
						h, ok := of[binding][mine]
						if p.power != power || !ok {
							continue
						}
						o, ok := find(other, scope)
						if !ok {
							continue
						}
						any = true
						g := grant{subject: h.subject, binding: binding, namespace: scope, power: power,
							limited: h.limited || o.limited}
						if o.binding != binding {
							g.with = o.binding
						}
						if !found || alone.limited && !g.limited {
							add(g)
						}
					}
				}
				return any
			}
			// The writing bindings are named; where only the cluster writes,
			// the others are.
			if !across(true) {
				across(false)
			}
		}
	}
	return out
}

// covered reports the powers that need no finding of their own: the same subject
// has cluster-admin, or a wildcard binding that itself records the power without
// limit, in the same scope or cluster-wide.
func covered(snap K8sSnapshot) func(grant) bool {
	admin := map[[2]string]bool{}    // subject, namespace
	wildcard := map[[3]string]bool{} // subject, namespace, power
	for _, b := range snap.RBACBindings {
		namespace := bindingNamespace(b.Name)
		if b.ClusterAdmin {
			admin[[2]string{b.Subject, namespace}] = true
		}
		if !b.WildcardRules {
			continue
		}
		unlimited := map[string]bool{}
		for _, p := range b.Powers {
			if !p.Limited {
				unlimited[p.Power] = true
			}
		}
		for power := range unlimited {
			if direct(power) {
				wildcard[[3]string{b.Subject, namespace, power}] = true
			}
		}
		for _, p := range powerPairs {
			if unlimited[p.first] && unlimited[p.second] {
				wildcard[[3]string{b.Subject, namespace, p.power}] = true
			}
		}
	}
	return func(g grant) bool {
		for _, namespace := range []string{"", g.namespace} {
			if admin[[2]string{g.subject, namespace}] || wildcard[[3]string{g.subject, namespace, g.power}] {
				return true
			}
		}
		return false
	}
}

// keyName is a binding's name as a k8s-power key holds it. A name may hold what
// starts a subject, which would let two bindings share a key.
func keyName(binding string) string {
	name := binding + ":"
	for _, kind := range []string{"User", "Group", "ServiceAccount"} {
		name = strings.ReplaceAll(name, ":"+kind+":", "%3A"+kind+"%3A")
	}
	if trimmed, ok := strings.CutSuffix(name, "%3A"); ok {
		return trimmed
	}
	return strings.TrimSuffix(name, ":")
}

// severity is how much a power matters: less in one namespace, and a step less
// when it is limited to named resources.
func (g grant) severity() string {
	levels := []string{"critical", "high", "medium", "low"}
	level := 1
	switch {
	case g.namespace != "":
		level = 2
	case g.power == "grant" || g.power == "impersonate" || g.power == "kubelet":
		level = 0
	}
	if g.limited {
		level++
	}
	return levels[level]
}

// escalationFindings reports the permissions that lead to more permissions.
func escalationFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	var out []findings.Finding
	all := slices.DeleteFunc(grants(snap), covered(snap))
	for _, text := range powerTexts {
		for _, g := range all {
			if g.power != text.power {
				continue
			}
			impact := text.impact + " This holds across the cluster."
			if g.namespace != "" {
				impact = text.impact + " This holds through a RoleBinding in namespace " + g.namespace + "."
			}
			if g.limited {
				impact += " The rules granting it are limited by resourceNames to named resources; " +
					"those names were not checked and may still be enough."
			}
			check := "Inspect the role referenced by binding " + g.binding + "."
			if g.with != "" {
				check = "Inspect the roles referenced by bindings " + g.binding + " and " + g.with + "."
			}
			if g.power == "exec" {
				check += " The permission may be get on pods/exec, which allows exec only before Kubernetes 1.35" +
					" (the cluster version is not collected), or patching a pod, which can change its image."
			}
			k8sFinding(&out, "k8s.escalation", asset, findings.Input{
				Key:   "k8s-power-" + g.power + ":" + keyName(g.binding) + ":" + g.subject,
				State: findings.Fail, Severity: g.severity(), Confidence: "high",
				Title:        "RBAC binding " + g.binding + " grants " + text.phrase + " to " + g.subject,
				Impact:       impact,
				Verification: check,
				Remediation:  findings.Remediation{General: text.fix},
			})
		}
	}
	return out
}

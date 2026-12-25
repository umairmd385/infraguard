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

// grants lists the powers each binding gives its subject. Those that take two
// permissions are combined per subject and scope, over all its bindings.
func grants(snap K8sSnapshot) []grant {
	var out []grant
	at := map[[3]string]int{}
	held := map[string][]grant{} // every permission of a subject
	var subjects []string
	for _, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) {
			continue
		}
		var namespace string
		if rest, ok := strings.CutPrefix(b.Name, "rb/"); ok {
			namespace, _, _ = strings.Cut(rest, "/")
		}
		for _, p := range b.Powers {
			g := grant{subject: b.Subject, binding: b.Name, namespace: namespace, power: p.Power, limited: p.Limited}
			if _, ok := held[g.subject]; !ok {
				subjects = append(subjects, g.subject)
			}
			held[g.subject] = append(held[g.subject], g)
			// The halves of a pair are not powers, and the pairs come below.
			if g.power == "grant" || g.power == "approve-certs" ||
				!slices.ContainsFunc(powerTexts, func(t powerText) bool { return t.power == g.power }) {
				continue
			}
			key := [3]string{g.binding, g.subject, g.power}
			if i, ok := at[key]; ok {
				out[i].limited = out[i].limited && g.limited
				continue
			}
			at[key] = len(out)
			out = append(out, g)
		}
	}
	for _, subject := range subjects {
		out = append(out, combined(held[subject])...)
	}
	return out
}

// combined is the powers one subject's permissions make together. A cluster-wide
// permission also counts in every namespace.
func combined(held []grant) []grant {
	slices.SortStableFunc(held, func(a, b grant) int { return cmp.Compare(a.binding, b.binding) })
	scopes := []string{""} // the cluster first
	for _, g := range held {
		scopes = append(scopes, g.namespace)
	}
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)

	var out []grant
	wide := map[string]grant{}
	for _, power := range []string{"grant", "approve-certs"} {
		for _, scope := range scopes {
			g, ok := pair(held, power, scope)
			if !ok {
				continue
			}
			if scope == "" {
				wide[power] = g
			} else if w, ok := wide[power]; ok && (!w.limited || g.limited) {
				continue // held everywhere already
			}
			out = append(out, g)
		}
	}
	return out
}

// pair finds the two permissions that give power in scope, unlimited ones if
// there are any. It names the binding in that scope, the writing one if both are.
func pair(held []grant, power, scope string) (grant, bool) {
	for _, limited := range []bool{false, true} {
		for _, p := range powerPairs {
			if p.power != power {
				continue
			}
			for _, b := range held {
				for _, a := range held {
					switch {
					case a.power != p.first || b.power != p.second,
						a.namespace != "" && a.namespace != scope,
						b.namespace != "" && b.namespace != scope,
						a.namespace != scope && b.namespace != scope,
						!limited && (a.limited || b.limited):
						continue
					}
					named, other := b, a
					if b.namespace != scope {
						named, other = a, b
					}
					g := grant{subject: named.subject, binding: named.binding, namespace: scope,
						power: power, limited: a.limited || b.limited}
					if other.binding != named.binding {
						g.with = other.binding
					}
					return g, true
				}
			}
		}
	}
	return grant{}, false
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
	all := grants(snap)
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
				Key:   "k8s-power-" + g.power + ":" + g.binding + ":" + g.subject,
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

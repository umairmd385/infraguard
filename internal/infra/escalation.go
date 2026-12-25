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
			across := func(writing bool) {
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
			}
			// Bindings of either half are named, so that a new one of the other
			// half moves no key and hides no route.
			across(true)
			across(false)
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

// maxSteps is the longest path reported.
const maxSteps = 4

// path is the shortest way from a subject to control of the cluster.
type path struct {
	start string
	steps []string
}

// reach is a set of ServiceAccounts: those of a namespace (empty: all), or only
// those of them that a running pod holds the token of.
type reach struct {
	used      bool
	namespace string
}

// The powers that lead to a ServiceAccount, the one a step names first.
var stepSaid = []string{"grant itself roles", "reach the kubelet", "exec into pods", "run workloads", "mint tokens",
	"impersonate ServiceAccounts"}

const saidKubelet = 1

// identity is what one name can do, as far as paths go.
type identity struct {
	control bool          // of the cluster, already
	reaches map[reach]int // the index in stepSaid of the power
}

func (i *identity) add(r reach, said int) {
	if old, ok := i.reaches[r]; !ok || said < old {
		i.reaches[r] = said
	}
}

// identities is what each subject can do by its own bindings. A power limited by
// resourceNames gives nothing: the names are unknown.
func identities(snap K8sSnapshot, g []grant) map[string]*identity {
	out := map[string]*identity{}
	of := func(subject string) *identity {
		if out[subject] == nil {
			out[subject] = &identity{reaches: map[reach]int{}}
		}
		return out[subject]
	}
	for _, p := range g {
		if !p.limited {
			of(p.subject).give(p.power, p.namespace)
		}
	}
	for _, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) || bindingNamespace(b.Name) != "" {
			continue
		}
		// Wildcard rules on a harmless resource are not control of anything.
		unlimited := map[string]bool{}
		for _, p := range b.Powers {
			unlimited[p.Power] = unlimited[p.Power] || !p.Limited
		}
		if b.ClusterAdmin || b.WildcardRules && (unlimited["run-workloads"] || unlimited["impersonate"] ||
			unlimited["bind"] && unlimited["write-bindings"] || unlimited["escalate"] && unlimited["write-roles"]) {
			of(b.Subject).control = true
		}
	}
	return out
}

// give adds what an unlimited power in a namespace (empty: the cluster) leads to.
func (i *identity) give(power, namespace string) {
	switch {
	case (power == "grant" || power == "impersonate") && namespace == "":
		i.control = true
	case power == "grant":
		i.add(reach{false, namespace}, 0)
	case power == "kubelet" && namespace == "": // nodes are not namespaced
		i.add(reach{true, ""}, 1)
	case power == "exec":
		i.add(reach{true, namespace}, 2)
	case power == "run-workloads":
		i.add(reach{false, namespace}, 3)
	case power == "mint-tokens":
		i.add(reach{false, namespace}, 4)
	case power == "impersonate": // a RoleBinding's is of ServiceAccounts only
		i.add(reach{false, namespace}, 5)
	}
}

// accountName is the ServiceAccount a subject names, in either of its forms.
func accountName(subject string) (namespace, name string, ok bool) {
	rest, ok := strings.CutPrefix(subject, "ServiceAccount:")
	separator := "/"
	if !ok {
		rest, ok = strings.CutPrefix(subject, "User:system:serviceaccount:")
		separator = ":"
	}
	namespace, name, found := strings.Cut(rest, separator)
	return namespace, name, ok && found && namespace != "" && name != ""
}

// halfSet is the unlimited halves of granting pairs: half -> namespaces.
type halfSet map[string]map[string]bool

// halvesOf is what the subjects of these names hold together.
func halvesOf(held map[string][]grant, names ...string) halfSet {
	out := halfSet{}
	for _, name := range names {
		for _, g := range held[name] {
			switch g.power {
			case "bind", "escalate", "write-bindings", "write-roles":
				if !g.limited {
					if out[g.power] == nil {
						out[g.power] = map[string]bool{}
					}
					out[g.power][g.namespace] = true
				}
			}
		}
	}
	return out
}

// joiner makes the identities for granting that takes halves held under
// different names. A large group is one set of halves for all its members, so
// each account costs only what it and its namespace's group hold.
type joiner struct {
	powers  map[string]*identity
	members map[string][]string
	wide    map[[2]string]string // set, half -> identity of its namespaces
}

// everywhere is the identity of those whose own half is cluster-wide: they can
// grant wherever the set holds the other half.
func (j *joiner) everywhere(set string, of halfSet, half string) string {
	key := [2]string{set, half}
	id, ok := j.wide[key]
	if !ok {
		out := &identity{reaches: map[reach]int{}}
		for namespace := range of[half] {
			out.give("grant", namespace)
		}
		if out.control || len(out.reaches) > 0 {
			id = "\x00" + set + "\x00" + half
			j.powers[id] = out
		}
		j.wide[key] = id
	}
	return id
}

// join pairs each half in lowest with the other in any of the sets, the first of
// which is lowest itself. It returns the identities that hold the result, and
// reads only lowest, so that the larger sets are not walked again.
func (j *joiner) join(name string, lowest halfSet, names []string, sets []halfSet) []string {
	out := &identity{reaches: map[reach]int{}}
	var ids []string
	holds := func(half, namespace string) bool {
		return lowest[half][namespace] || slices.ContainsFunc(sets, func(s halfSet) bool { return s[half][namespace] })
	}
	for _, p := range powerPairs[:2] { // the two that make "grant"
		for _, pair := range [2][2]string{{p.first, p.second}, {p.second, p.first}} {
			for namespace := range lowest[pair[0]] {
				if holds(pair[1], "") || namespace != "" && holds(pair[1], namespace) {
					out.give("grant", namespace)
				}
			}
			if lowest[pair[0]][""] {
				for i, set := range sets {
					if id := j.everywhere(names[i], set, pair[1]); id != "" {
						ids = append(ids, id)
					}
				}
			}
		}
	}
	if out.control || len(out.reaches) > 0 {
		id := "\x00" + name
		j.powers[id] = out
		ids = append(ids, id)
	}
	return ids
}

// paths finds, for every subject that does not control the cluster yet, the
// shortest way it can come to, through the ServiceAccounts its powers reach.
func paths(snap K8sSnapshot, g []grant) []path {
	powers := identities(snap, g)
	_, own := held(snap)

	accounts := map[string]string{} // name -> namespace
	used := map[string]bool{}
	starts := map[string]bool{}
	for _, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) {
			continue
		}
		subject := b.Subject
		if namespace, name, ok := accountName(subject); ok {
			subject = "ServiceAccount:" + namespace + "/" + name
			accounts[subject] = namespace
		}
		starts[subject] = true
	}
	// Every namespace has a ServiceAccount named default, bound or not.
	fallback := func(namespace string) {
		if namespace != "" {
			accounts["ServiceAccount:"+namespace+"/default"] = namespace
		}
	}
	for _, ns := range snap.Namespaces {
		fallback(ns.Name)
	}
	for _, b := range snap.RBACBindings {
		fallback(bindingNamespace(b.Name))
	}
	for _, w := range snap.Workloads {
		for _, name := range w.ServiceAccountNames {
			account := "ServiceAccount:" + w.Namespace + "/" + name
			accounts[account] = w.Namespace
			// Exec needs a pod that runs, and gets its token only if mounted.
			used[account] = used[account] || w.Replicas > 0 && w.AutomountSAToken
		}
	}

	// An account is also every group and name Kubernetes knows it by.
	members := map[string][]string{} // identity -> accounts
	join := &joiner{powers: powers, members: members, wide: map[[2]string]string{}}
	const all, authenticated = "Group:system:serviceaccounts", "Group:system:authenticated"
	shared := halvesOf(own, all, authenticated)
	sharedIDs := join.join("all", shared, nil, nil)
	type namespaceHalves struct {
		halves halfSet
		ids    []string
	}
	namespaces := map[string]namespaceHalves{}
	for account, namespace := range accounts {
		group := all + ":" + namespace
		of, ok := namespaces[namespace]
		if !ok {
			of.halves = halvesOf(own, group)
			of.ids = join.join(group, of.halves, []string{"all"}, []halfSet{shared})
			namespaces[namespace] = of
		}
		_, name, _ := accountName(account)
		user := "User:system:serviceaccount:" + namespace + ":" + name
		ids := []string{account, user, all, authenticated, group}
		ids = append(ids, sharedIDs...)
		ids = append(ids, of.ids...)
		ids = append(ids, join.join(account, halvesOf(own, account, user),
			[]string{group, "all"}, []halfSet{of.halves, shared})...)
		for _, id := range ids {
			if powers[id] != nil {
				members[id] = append(members[id], account)
			}
		}
	}

	// Breadth first backwards from those in control, so that each reach and each
	// identity is looked at once.
	type hop struct {
		to          string
		said, steps int
	}
	better := func(a, b hop) bool { return a.to < b.to || a.to == b.to && a.said < b.said }
	next := map[string]hop{} // account -> its first step; zero steps in control
	var frontier []string
	for id, i := range powers {
		if !i.control {
			continue
		}
		for _, account := range members[id] {
			if _, ok := next[account]; !ok {
				next[account] = hop{}
				frontier = append(frontier, account)
			}
		}
	}
	via := map[reach]hop{}
	done := map[string]bool{}
	for steps := 1; steps <= maxSteps && len(frontier) > 0; steps++ {
		slices.Sort(frontier)
		for _, account := range frontier {
			for _, r := range []reach{
				{false, accounts[account]}, {false, ""}, {true, accounts[account]}, {true, ""},
			} {
				if _, ok := via[r]; !ok && (!r.used || used[account]) {
					via[r] = hop{to: account, steps: steps}
				}
			}
		}
		found := map[string]hop{}
		for id, i := range powers {
			if done[id] {
				continue
			}
			var best hop
			for r, said := range i.reaches {
				if h, ok := via[r]; ok {
					h.said = said
					if best.to == "" || better(h, best) {
						best = h
					}
				}
			}
			if best.to == "" {
				continue
			}
			done[id] = true
			for _, account := range members[id] {
				if _, ok := next[account]; ok {
					continue
				}
				if h, ok := found[account]; !ok || better(best, h) {
					found[account] = best
				}
			}
		}
		frontier = frontier[:0]
		for account, h := range found {
			next[account] = h
			frontier = append(frontier, account)
		}
	}

	var out []path
	for start := range starts {
		namespace, _, isAccount := accountName(start)
		if isAccount && systemTag(namespace) != "" {
			continue
		}
		first, ok := next[start], false
		if isAccount {
			ok = first.steps > 0
		} else if i := powers[start]; i != nil && !i.control {
			for r, said := range i.reaches {
				if h, found := via[r]; found {
					h.said = said
					if !ok || h.steps < first.steps || h.steps == first.steps && better(h, first) {
						first, ok = h, true
					}
				}
			}
		}
		if !ok {
			continue
		}
		p := path{start: start}
		for h := first; h.steps > 0; h = next[h.to] {
			where := " in " + accounts[h.to]
			if h.said == saidKubelet {
				where = "" // nodes are in no namespace
			}
			p.steps = append(p.steps, "can "+stepSaid[h.said]+where+", so as "+h.to)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b path) int { return cmp.Compare(a.start, b.start) })
	return out
}

// escalationFindings reports the permissions that lead to more permissions.
func escalationFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	var out []findings.Finding
	all := grants(snap)
	// First, so that the limit on findings keeps them.
	for _, route := range paths(snap, all) {
		k8sFinding(&out, "k8s.escalation", asset, findings.Input{
			Key: "k8s-escalation-path:" + route.start, State: findings.Fail, Severity: "critical", Confidence: "medium",
			Title:       route.start + " can reach control of the cluster",
			ImpactLines: route.steps,
			Verification: "Check each step against the bindings of the subject it starts from and of its ServiceAccount groups, " +
				"that the ServiceAccount exists, and for exec or kubelet steps that a pod using it is still running. " +
				"This is what the permissions allow: admission policies, webhooks and network rules were not judged, " +
				"and cloud roles attached to accounts are not followed. " +
				"Powers limited by resourceNames were not followed, since the names are unknown.",
			Remediation: findings.Remediation{General: "Break a step: remove the permission it uses, or the powers of the account it reaches."},
		})
	}
	all = slices.DeleteFunc(all, covered(snap))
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
			if g.limited {
				check += " Limited as it is, this power was not followed into escalation paths."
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

package infra

import (
	"cmp"
	"slices"
	"strconv"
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
	// on is where in the snapshot's bindings the entries it rests on are: that
	// of binding, then that of with, or the same twice.
	on [2]int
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
	for position, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) {
			continue
		}
		namespace := bindingNamespace(b.Name)
		for _, p := range b.Powers {
			key := [3]string{b.Name, b.Subject, p.Power}
			if i, ok := at[key]; ok {
				if g := &of[b.Subject][i]; g.limited && !p.Limited {
					g.limited, g.on = false, [2]int{position, position}
				}
				continue
			}
			if _, ok := of[b.Subject]; !ok {
				subjects = append(subjects, b.Subject)
			}
			at[key] = len(of[b.Subject])
			of[b.Subject] = append(of[b.Subject],
				grant{subject: b.Subject, binding: b.Name, namespace: namespace, power: p.Power, limited: p.Limited,
					on: [2]int{position, position}})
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
	return append(out, inherited(subjects, of, out)...)
}

// lineage is a subject and the wider names it always also has, narrowest first.
// Each is part of the next, so of any two halves the narrower holder has both.
func lineage(subject string) []string {
	const all, authenticated = "Group:system:serviceaccounts", "Group:system:authenticated"
	if namespace, name, ok := accountName(subject); ok {
		twin := "User:system:serviceaccount:" + namespace + ":" + name
		if subject == twin {
			twin = "ServiceAccount:" + namespace + "/" + name
		}
		return []string{subject, twin, all + ":" + namespace, all, authenticated}
	}
	switch {
	case subject == authenticated, subject == "Group:system:unauthenticated":
		return []string{subject}
	case subject == "User:system:anonymous":
		return []string{subject, "Group:system:unauthenticated"}
	case strings.HasPrefix(subject, all+":"):
		return []string{subject, all, authenticated}
	}
	return []string{subject, authenticated}
}

// maxGroupScopes bounds how many of a group's RoleBindings are named for one
// member, so that a group bound everywhere does not multiply by its members.
const maxGroupScopes = 100

// inherited is the powers a subject has by one half of its own and the other of
// a group it is always in. The finding names the binding that sets the scope:
// its own, or the group's where only that one is a RoleBinding.
func inherited(subjects []string, of map[string][]grant, have []grant) []grant {
	type at struct{ subject, namespace, power string }
	has := map[at]bool{} // unlimited
	for _, g := range have {
		has[at{g.subject, g.namespace, g.power}] = has[at{g.subject, g.namespace, g.power}] || !g.limited
	}
	halves := map[string]map[string][]grant{} // subject, permission: widest and unlimited first
	for subject, list := range of {
		halves[subject] = map[string][]grant{}
		for _, g := range list {
			halves[subject][g.power] = append(halves[subject][g.power], g)
		}
		for _, l := range halves[subject] {
			slices.SortStableFunc(l, func(a, b grant) int {
				if a.limited != b.limited {
					if b.limited {
						return -1
					}
					return 1
				}
				return cmp.Compare(a.namespace, b.namespace)
			})
		}
	}
	where := map[at]grant{} // the best half of a subject in one scope
	for subject, by := range halves {
		for power, l := range by {
			for i := len(l) - 1; i >= 0; i-- {
				where[at{subject, l[i].namespace, power}] = l[i]
			}
		}
	}
	best := map[[3]string]grant{} // subject, binding, power
	var order [][3]string
	for _, subject := range subjects {
		line := lineage(subject)
		for _, mine := range of[subject] {
			for _, p := range powerPairs {
				other := p.second
				if mine.power == p.second {
					other = p.first
				} else if mine.power != p.first {
					continue
				}
				for i, wider := range line[1:] {
					// The two names of an account are one: report it once.
					if i == 0 && strings.HasPrefix(subject, "User:system:serviceaccount:") && len(of[wider]) > 0 {
						continue
					}
					// The group's RoleBindings, one for each namespace, each give
					// the subject's cluster-wide half a place to be used.
					var found []grant
					for _, namespace := range []string{"", mine.namespace} {
						if o, ok := where[at{wider, namespace, other}]; ok {
							found = append(found, o)
						}
					}
					if mine.namespace == "" {
						l := halves[wider][other]
						found = append(found, l[:min(len(l), maxGroupScopes)]...)
					}
					for _, o := range found {
						g := mine
						g.power, g.with, g.limited = p.power, o.binding, mine.limited || o.limited
						g.on = [2]int{mine.on[0], o.on[0]}
						if mine.namespace == "" && o.namespace != "" {
							g.namespace, g.binding, g.with = o.namespace, o.binding, mine.binding
							g.on = [2]int{o.on[0], mine.on[0]}
						}
						if slices.ContainsFunc(line, func(s string) bool {
							return has[at{s, "", p.power}] || has[at{s, g.namespace, p.power}]
						}) {
							continue
						}
						key := [3]string{subject, g.binding, g.power}
						old, ok := best[key]
						if !ok {
							order = append(order, key)
						}
						if !ok || severityRank(g.severity()) < severityRank(old.severity()) {
							best[key] = g
						}
					}
				}
			}
		}
	}
	var out []grant
	for _, key := range order {
		out = append(out, best[key])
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
					limited: a.limited || b.limited, on: [2]int{a.on[0], b.on[0]}}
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
							limited: h.limited || o.limited, on: [2]int{h.on[0], o.on[0]}}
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
	exec  bool // a step is exec into pods
	on    []ref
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

const (
	saidKubelet = 1
	saidExec    = 2
)

// identity is what one name can do, as far as paths go.
type identity struct {
	control bool // of the cluster, already
	how     basis
	reaches map[reach]basis
}

// basis is why an identity controls the cluster (an index in whySaid) or how it
// reaches accounts (one in stepSaid), and the positions of the bindings that
// make it so, as in grant.
type basis struct {
	said int
	on   [2]int
}

func (a basis) compare(b basis) int {
	return cmp.Or(cmp.Compare(a.said, b.said), slices.Compare(a.on[:], b.on[:]))
}

// holding says a subject has an identity, for some by a permission of its own:
// own is that binding's position, or -1.
type holding struct {
	id  string
	own int
}

// with is b as the subject has it.
func (h holding) with(b basis) basis {
	if h.own >= 0 {
		b.on[0] = h.own
	}
	return b
}

// How an identity controls the cluster, the most telling first.
var whySaid = []string{"has cluster-admin", "has wildcard rules", "can grant itself roles", "can impersonate"}

const (
	whyAdmin = iota
	whyWildcard
	whyGrant
	whyImpersonate
)

func (i *identity) take(why int, on [2]int) {
	if !i.control || why < i.how.said {
		i.control, i.how = true, basis{why, on}
	}
}

func (i *identity) add(r reach, said int, on [2]int) {
	if old, ok := i.reaches[r]; !ok || said < old.said {
		i.reaches[r] = basis{said, on}
	}
}

// identities is what each subject can do by its own bindings. A power limited by
// resourceNames gives nothing: the names are unknown.
func identities(snap K8sSnapshot, g []grant) map[string]*identity {
	out := map[string]*identity{}
	of := func(subject string) *identity {
		if out[subject] == nil {
			out[subject] = &identity{reaches: map[reach]basis{}}
		}
		return out[subject]
	}
	for _, p := range g {
		if !p.limited {
			of(p.subject).give(p.power, p.namespace, p.on)
		}
	}
	for position, b := range snap.RBACBindings {
		if b.SystemSubject && !broadSubject(b.Subject) || bindingNamespace(b.Name) != "" {
			continue
		}
		// Wildcard rules on a harmless resource are not control of anything.
		unlimited := map[string]bool{}
		for _, p := range b.Powers {
			unlimited[p.Power] = unlimited[p.Power] || !p.Limited
		}
		if b.ClusterAdmin {
			of(b.Subject).take(whyAdmin, [2]int{position, position})
		} else if b.WildcardRules && (unlimited["run-workloads"] || unlimited["impersonate"] ||
			unlimited["bind"] && unlimited["write-bindings"] || unlimited["escalate"] && unlimited["write-roles"]) {
			of(b.Subject).take(whyWildcard, [2]int{position, position})
		}
	}
	return out
}

// give adds what an unlimited power in a namespace (empty: the cluster) leads to.
func (i *identity) give(power, namespace string, on [2]int) {
	switch {
	case power == "grant" && namespace == "":
		i.take(whyGrant, on)
	case power == "impersonate" && namespace == "":
		i.take(whyImpersonate, on)
	case power == "grant":
		i.add(reach{false, namespace}, 0, on)
	case power == "kubelet" && namespace == "": // nodes are not namespaced
		i.add(reach{true, ""}, 1, on)
	case power == "exec":
		i.add(reach{true, namespace}, 2, on)
	case power == "run-workloads":
		i.add(reach{false, namespace}, 3, on)
	case power == "mint-tokens":
		i.add(reach{false, namespace}, 4, on)
	case power == "impersonate": // a RoleBinding's is of ServiceAccounts only
		i.add(reach{false, namespace}, 5, on)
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

// halfSet is the unlimited halves of granting pairs: half -> namespace -> the
// position of a binding that gives it there.
type halfSet map[string]map[string]int

// halvesOf is what the subjects of these names hold together.
func halvesOf(held map[string][]grant, names ...string) halfSet {
	out := halfSet{}
	for _, name := range names {
		for _, g := range held[name] {
			switch g.power {
			case "bind", "escalate", "write-bindings", "write-roles":
				if !g.limited {
					if out[g.power] == nil {
						out[g.power] = map[string]int{}
					}
					if _, ok := out[g.power][g.namespace]; !ok {
						out[g.power][g.namespace] = g.on[0]
					}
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
	powers map[string]*identity
	wide   map[[2]string]string // set, half -> identity of its namespaces
}

// everywhere is the identity of those whose own half is cluster-wide: they can
// grant wherever the set holds the other half.
func (j *joiner) everywhere(set string, of halfSet, half string) string {
	key := [2]string{set, half}
	id, ok := j.wide[key]
	if !ok {
		out := &identity{reaches: map[reach]basis{}}
		for namespace, position := range of[half] {
			out.give("grant", namespace, [2]int{position, position})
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
func (j *joiner) join(name string, lowest halfSet, names []string, sets []halfSet) []holding {
	out := &identity{reaches: map[reach]basis{}}
	var ids []holding
	find := func(half, namespace string) (int, bool) {
		position, ok := lowest[half][namespace]
		for i := 0; !ok && i < len(sets); i++ {
			position, ok = sets[i][half][namespace]
		}
		return position, ok
	}
	for _, p := range powerPairs[:2] { // the two that make "grant"
		for _, pair := range [2][2]string{{p.first, p.second}, {p.second, p.first}} {
			for namespace, position := range lowest[pair[0]] {
				other, ok := find(pair[1], "")
				if !ok && namespace != "" {
					other, ok = find(pair[1], namespace)
				}
				if ok {
					out.give("grant", namespace, [2]int{position, other})
				}
			}
			if position, ok := lowest[pair[0]][""]; ok {
				for i, set := range sets {
					if id := j.everywhere(names[i], set, pair[1]); id != "" {
						ids = append(ids, holding{id, position})
					}
				}
			}
		}
	}
	if out.control || len(out.reaches) > 0 {
		id := "\x00" + name
		j.powers[id] = out
		ids = append(ids, holding{id, -1})
	}
	return ids
}

// paths finds, for every subject that does not control the cluster yet, the
// shortest way it can come to, through the ServiceAccounts its powers reach.
func paths(snap K8sSnapshot, g []grant) []path {
	powers := identities(snap, g)
	_, own := held(snap)

	accounts := map[string]string{} // name -> namespace
	used := map[string]int{}        // name -> position of a workload whose pods hold its token
	named := map[string]int{}       // likewise, of the workload that alone names it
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
	for i, w := range snap.Workloads {
		for _, name := range w.ServiceAccountNames {
			account := "ServiceAccount:" + w.Namespace + "/" + name
			if _, ok := accounts[account]; !ok {
				accounts[account], named[account] = w.Namespace, i
			}
			// Exec needs a pod that runs, and gets its token only if mounted.
			if _, ok := used[account]; !ok && w.Replicas > 0 && w.AutomountSAToken {
				used[account] = i
			}
		}
	}

	// An account is also every group and name Kubernetes knows it by.
	members := map[string][]holding{} // identity -> accounts, in id
	join := &joiner{powers: powers, wide: map[[2]string]string{}}
	const all, authenticated = "Group:system:serviceaccounts", "Group:system:authenticated"
	shared := halvesOf(own, all, authenticated)
	sharedIDs := join.join("all", shared, nil, nil)
	type namespaceHalves struct {
		halves halfSet
		ids    []holding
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
		ids := []holding{{account, -1}, {user, -1}, {all, -1}, {authenticated, -1}, {group, -1}}
		ids = append(ids, sharedIDs...)
		ids = append(ids, of.ids...)
		ids = append(ids, join.join(account, halvesOf(own, account, user),
			[]string{group, "all"}, []halfSet{of.halves, shared})...)
		for _, h := range ids {
			if powers[h.id] != nil {
				members[h.id] = append(members[h.id], holding{account, h.own})
			}
		}
	}

	// Breadth first backwards from those in control, so that each reach and each
	// identity is looked at once.
	type hop struct {
		to    string
		steps int
		basis
	}
	better := func(a, b hop) bool { return a.to < b.to || a.to == b.to && a.compare(b.basis) < 0 }
	next := map[string]hop{} // account -> its first step; zero steps in control
	var frontier []string
	why := map[string]basis{} // of the accounts in control
	for id, i := range powers {
		if !i.control {
			continue
		}
		for _, m := range members[id] {
			account, how := m.id, m.with(i.how)
			if old, ok := why[account]; !ok || how.compare(old) < 0 {
				why[account] = how
			}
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
				_, running := used[account]
				if _, ok := via[r]; !ok && (!r.used || running) {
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
			for r, by := range i.reaches {
				if h, ok := via[r]; ok {
					h.basis = by
					if best.to == "" || better(h, best) {
						best = h
					}
				}
			}
			if best.to == "" {
				continue
			}
			done[id] = true
			for _, m := range members[id] {
				account, mine := m.id, best
				if _, ok := next[account]; ok {
					continue
				}
				mine.basis = m.with(best.basis)
				if h, ok := found[account]; !ok || better(mine, h) {
					found[account] = mine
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
			for r, by := range i.reaches {
				if h, found := via[r]; found {
					h.basis = by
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
			p.exec = p.exec || h.said == saidExec
			p.on = append(p.on, snap.powers(h.on[0]), snap.powers(h.on[1]))
			if i, ok := used[h.to]; ok && (h.said == saidExec || h.said == saidKubelet) {
				w := snap.Workloads[i]
				p.on = append(p.on, snap.workload(i, map[string]string{"replicas": strconv.Itoa(w.Replicas),
					"automount_sa_token": "true", "service_account_names": strings.Join(w.ServiceAccountNames, ",")}))
			} else if i, ok := named[h.to]; ok {
				p.on = append(p.on, snap.workload(i, map[string]string{
					"service_account_names": strings.Join(snap.Workloads[i].ServiceAccountNames, ",")}))
			}
			if h.steps == 1 {
				how := why[h.to]
				p.steps[len(p.steps)-1] += ", which " + whySaid[how.said]
				goal := snap.powers(how.on[0])
				switch how.said {
				case whyAdmin:
					goal.fields["cluster_admin"] = "true"
				case whyWildcard:
					goal.fields["wildcard_rules"] = "true"
				}
				half := snap.powers(how.on[1])
				goal.keep, half.keep = true, true
				p.on = append(p.on, goal, half)
			}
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
		caveat := ""
		if route.exec {
			caveat = " An exec step may rest on get on pods/exec, which allows exec only before Kubernetes 1.35" +
				" (the cluster version is not collected)."
		}
		k8sFinding(&out, "k8s.escalation", asset, findings.Input{
			Key: "k8s-escalation-path:" + route.start, State: findings.Fail, Severity: "critical", Confidence: "medium",
			Title:       route.start + " can reach control of the cluster",
			ImpactLines: route.steps,
			Verification: "Check each step against the bindings of the subject it starts from and of its ServiceAccount groups, " +
				"that the ServiceAccount exists, and for exec or kubelet steps that a pod using it is still running. " +
				"This is what the permissions allow: admission policies, webhooks and network rules were not judged, " +
				"and cloud roles attached to accounts are not followed. " +
				"Powers limited by resourceNames were not followed, since the names are unknown." + caveat,
			Evidence:    snap.src.items(route.on...),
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
				said := text.impact
				if g.power == "impersonate" { // a RoleBinding's is of ServiceAccounts only
					said = "Subject can act as ServiceAccounts in " + g.namespace + ", with their permissions."
				}
				impact = said + " This holds through a RoleBinding in namespace " + g.namespace + "."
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
				Evidence:     snap.src.items(snap.powers(g.on[0]), snap.powers(g.on[1])),
				Remediation:  findings.Remediation{General: text.fix},
			})
		}
	}
	return out
}

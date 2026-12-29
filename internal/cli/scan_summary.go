package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
)

// The short view of a cluster groups findings by what could happen, one line
// for each route, subject and workload. --all shows every finding with its fix.

const (
	// maxSummaryLines bounds each list; what is past it is counted.
	maxSummaryLines    = 10
	maxSummaryBindings = 3
	// Names are cut so that what follows them stays on the line.
	maxSummaryName    = 100
	maxSummaryBinding = 60
	// What is said of one thing runs on to more lines past this.
	maxSummarySaid = 600
)

// summaryLine is one thing and everything found about it.
type summaryLine struct {
	name     string
	person   bool // a user or group rather than a service account
	severity string
	said     [4][]string // what is true of it, in the order it should read
	bindings []string
	steps    []string // of the path to control of the cluster
}

// all is what was said, in order.
func (l *summaryLine) all() []string {
	return slices.Concat(l.said[0], l.said[1], l.said[2], l.said[3])
}

type summaryLines map[string]*summaryLine

func (s summaryLines) add(id, name, severity, said string, order int) *summaryLine {
	l := s[id]
	if l == nil {
		l = &summaryLine{name: name, severity: severity}
		s[id] = l
	}
	if severityRank(severity) < severityRank(l.severity) {
		l.severity = severity
	}
	if said != "" && !slices.Contains(l.said[order], said) {
		l.said[order] = append(l.said[order], said)
	}
	return l
}

func severityRank(severity string) int { return slices.Index(scanSeverities, severity) }

// sorted lists those open to anyone, then the most severe, people first.
func (s summaryLines) sorted() []*summaryLine {
	var out []*summaryLine
	for _, l := range s {
		out = append(out, l)
	}
	first := func(b bool) int {
		if b {
			return 0
		}
		return 1
	}
	slices.SortFunc(out, func(a, b *summaryLine) int {
		return cmp.Or(cmp.Compare(first(openToAnyone.MatchString(a.name)), first(openToAnyone.MatchString(b.name))),
			cmp.Compare(severityRank(a.severity), severityRank(b.severity)),
			cmp.Compare(first(a.person), first(b.person)), cmp.Compare(a.name, b.name),
			slices.Compare(a.bindings, b.bindings))
	})
	return out
}

// printK8sSummary prints the short view of the findings and reports whether
// there were any, so that --all has something to add.
func printK8sSummary(out *output.Sink, list []findings.Finding, urgentLeft bool) bool {
	reach, control, node := summaryLines{}, summaryLines{}, summaryLines{}
	platform, hardening := map[string]int{}, map[string]int{}
	var other []findings.Finding
	for _, f := range list {
		if platformFinding(f) {
			platform[f.Severity]++
			continue
		}
		rule, rest, _ := strings.Cut(f.Key, ":")
		if rule == pathRule {
			addPath(control, f)
			continue
		}
		if bindingRule(rule) {
			if !addControl(control, f, rule) {
				other = append(other, f)
			}
			continue
		}
		switch rule {
		case "k8s-exposed-admin-ui", "k8s-admin-ui-unknown-scheme", "k8s-plain-http-ingress",
			"k8s-plain-http-gateway", "k8s-open-loadbalancer":
			addRoute(reach, f, rule, rest)
		case "k8s-privileged-pod", "k8s-host-namespace-shared", "k8s-hostpath-mount":
			name := rest + podCount.FindString(f.Title)
			if strings.Contains(rest, "[REDACTED]") {
				name = f.Title
			}
			order, said := 0, "privileged"
			switch rule {
			case "k8s-host-namespace-shared":
				order, said = 1, "host namespaces"
			case "k8s-hostpath-mount":
				order, said = 2, "host disk"
			}
			node.add(name, name, f.Severity, said, order)
		case "k8s-sa-token-mounted", "k8s-root-container", "k8s-writable-rootfs",
			"k8s-default-allow-namespace", "k8s-psa-missing", "k8s-psa-privileged",
			"k8s-namespace-ingress-open", "k8s-namespace-egress-open":
			hardening[rule]++
		default:
			other = append(other, f)
		}
	}

	if urgentLeft {
		out.Line("Critical or high findings were left out (see NOT CHECKED)")
		out.Line("")
	}
	section := func(title, look string, lines []*summaryLine, rest string) {
		if len(lines) == 0 && rest == "" {
			return
		}
		out.Line("%s", title)
		shown := lines[:min(len(lines), maxSummaryLines)]
		width := 0
		for _, l := range shown {
			width = max(width, len(short(l.name, maxSummaryName)))
		}
		for _, l := range shown {
			pieces := wrap(l.all())
			name, bound := short(l.name, maxSummaryName), ""
			if len(l.bindings) > 0 {
				var names []string
				for _, b := range l.bindings[:min(len(l.bindings), maxSummaryBindings)] {
					names = append(names, short(b, maxSummaryBinding))
				}
				bound = "  (" + strings.Join(names, ", ")
				if n := len(l.bindings) - len(names); n > 0 {
					bound += fmt.Sprintf(", +%d", n)
				}
				bound += ")"
			}
			severity := strings.ToUpper(l.severity)
			// The sink redacts to the end of a line, so a name that was
			// redacted goes after what is said of it.
			if strings.Contains(l.name, "[REDACTED]") {
				for _, more := range pieces[:len(pieces)-1] {
					out.Line("  %-8s  %s", severity, more)
					severity = ""
				}
				out.Line("  %-8s  %s  %s%s", severity, pieces[len(pieces)-1], name, bound)
				printSteps(out, width, l.steps)
				continue
			}
			// The bindings end the last line.
			for i, piece := range pieces {
				if i == len(pieces)-1 {
					piece += bound
				}
				if i == 0 {
					out.Line("  %-8s  %-*s  %s", severity, min(width, 60), name, piece)
				} else {
					out.Line("  %-8s  %-*s  %s", "", min(width, 60), "", piece)
				}
			}
			printSteps(out, width, l.steps)
		}
		if n := len(lines) - len(shown); n > 0 {
			out.Line("  +%d more", n)
		}
		if rest != "" {
			out.Line("%s", rest)
		}
		out.Line("  Look: %s", look)
		out.Line("")
	}
	section("REACHABLE FROM OUTSIDE", "kubectl get ingress,gateway,svc -A", reach.sorted(), "")

	// Service accounts that only read Secrets are many; they are counted. What
	// holds in one namespace only is not control of the cluster.
	const cluster, namespaced = 0, 1
	var named [2][]*summaryLine
	var readers, accounts [2]int
	for _, l := range control.sorted() {
		where := namespaced
		if slices.ContainsFunc(l.all(), clusterWide) {
			where = cluster
		}
		said := l.all()
		if !l.person && !openToAnyone.MatchString(l.name) &&
			!slices.ContainsFunc(said, func(v string) bool { return !strings.HasPrefix(v, "reads Secrets") }) {
			readers[where]++
			continue
		}
		if !l.person {
			accounts[where]++
		}
		// Whoever can do everything somewhere can read Secrets there too.
		full := slices.Concat(l.said[0], l.said[1])
		l.said[3] = slices.DeleteFunc(l.said[3], func(v string) bool {
			where := strings.TrimPrefix(v, "reads Secrets")
			return slices.ContainsFunc(full, func(f string) bool {
				return f == "everything" || f == "cluster-admin" || f == "everything"+where || f == "cluster-admin"+where
			})
		})
		named[where] = append(named[where], l)
	}
	// Full control goes before paths, so that the limit does not hide it. Those
	// open to anyone stay first.
	rank := func(l *summaryLine) int {
		switch {
		case openToAnyone.MatchString(l.name):
			return 0
		case slices.Contains(l.all(), "everything") || slices.Contains(l.all(), "cluster-admin"):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(named[cluster], func(a, b *summaryLine) int { return cmp.Compare(rank(a), rank(b)) })
	rest := func(where int) string {
		if readers[where] == 0 {
			return ""
		}
		more, noun := "", "service account can read Secrets"
		if accounts[where] > 0 {
			more = "more "
		}
		if readers[where] > 1 {
			noun = "service accounts can read Secrets"
		}
		return fmt.Sprintf("  %-8s  %d %s%s", "HIGH", readers[where], more, noun)
	}
	section("CAN CONTROL THE CLUSTER", "kubectl get clusterrolebindings,rolebindings -A -o wide", named[cluster], rest(cluster))
	section("STRONG PERMISSIONS IN A NAMESPACE", "kubectl get rolebindings -A -o wide", named[namespaced], rest(namespaced))
	section("CAN TAKE OVER A NODE", "kubectl get pods -A -o wide", node.sorted(), "")

	printHardening(out, hardening)
	if len(other) > 0 {
		out.Line("OTHER")
		printProblems(out, "", groupFindings(other), false, false)
	}
	if len(platform) > 0 {
		out.Line("PLATFORM (Kubernetes' own namespaces): %s", severityCounts(platform))
		out.Line("")
	}
	return len(list) > 0
}

// clusterWide reports that what is said does not name a namespace.
func clusterWide(said string) bool { return !strings.Contains(said, " in ") }

// addControl files a binding finding under its subject, or says it cannot tell
// the subject.
func addControl(control summaryLines, f findings.Finding, rule string) bool {
	bound, subject, ok := binding(f)
	if !ok {
		return false
	}
	order, said := 0, "everything"
	switch rule {
	case "k8s-cluster-admin-binding":
		order, said = 1, "cluster-admin"
	case "k8s-rbac-secrets-access":
		order, said = 3, "reads Secrets"
	}
	if power, ok := strings.CutPrefix(rule, "k8s-power-"); ok {
		order, said = 2, powerSaid[power]
	}
	// A RoleBinding holds only in its namespace.
	if rest, namespaced := strings.CutPrefix(bound, "rb/"); namespaced {
		namespace, _, _ := strings.Cut(rest, "/")
		if power, _ := strings.CutPrefix(rule, "k8s-power-"); power == "impersonate" {
			said += " ServiceAccounts"
		}
		said += " in " + namespace
	}
	// Two redacted subjects may read the same and not be the same.
	id := subject
	redacted := strings.Contains(subject, "[REDACTED]")
	if redacted {
		id += "\x00" + bound
	}
	l := control.add(id, subject, f.Severity, said, order)
	// Neither redacted text nor a cut key is trusted to say that it is a
	// service account.
	l.person = l.person || redacted || cutKey(f.Key) || !strings.HasPrefix(subject, "ServiceAccount:")
	if !slices.Contains(l.bindings, bound) {
		l.bindings = append(l.bindings, bound)
	}
	return true
}

// printSteps prints a path under the line of the subject it starts from.
func printSteps(out *output.Sink, width int, steps []string) {
	for _, s := range steps {
		out.Line("  %-8s  %-*s  → %s", "", min(width, 60), "", s)
	}
}

// addPath files an escalation path under its subject.
func addPath(control summaryLines, f findings.Finding) {
	subject := pathSubject(f)
	id := subject
	// Two redacted or cut subjects may read the same and not be the same.
	unsure := strings.Contains(f.Key, "[REDACTED]") || cutKey(f.Key)
	if unsure {
		id += "\x00" + f.Key
	}
	l := control.add(id, subject, f.Severity, "can reach control of the cluster", 2)
	l.person = l.person || unsure || !strings.HasPrefix(subject, "ServiceAccount:")
	l.steps = strings.Split(f.Impact, "\n")
}

// wrap joins what is said into pieces short enough that the sink, which cuts a
// long line, loses none of it.
func wrap(said []string) []string {
	var out []string
	for _, s := range said {
		if n := len(out) - 1; n >= 0 && len(out[n])+len(s) < maxSummarySaid {
			out[n] += ", " + s
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return []string{""}
	}
	for i := range out[:len(out)-1] {
		out[i] += ","
	}
	return out
}

// addRoute files a finding about something reachable under its route.
func addRoute(reach summaryLines, f findings.Finding, rule, rest string) {
	parts := strings.Split(rest, ":")
	readable := !strings.Contains(rest, "[REDACTED]")
	route := func(name, severity, said string, order int) { reach.add(name, name, severity, said, order) }
	switch {
	case readable && len(parts) == 3 && rule == "k8s-exposed-admin-ui":
		route(parts[0]+" "+parts[1], f.Severity, "admin UI "+parts[2], 0)
	case readable && len(parts) == 3 && rule == "k8s-admin-ui-unknown-scheme":
		route(parts[0]+" "+parts[1], f.Severity, "admin UI "+parts[2]+" may be public", 1)
	case readable && len(parts) == 1 && rule == "k8s-plain-http-ingress":
		route("ingress "+rest, f.Severity, "plain HTTP", 2)
	case readable && len(parts) == 2 && rule == "k8s-plain-http-gateway":
		route("gateway "+parts[0], f.Severity, "plain HTTP on "+parts[1], 2)
	case readable && len(parts) == 1 && rule == "k8s-open-loadbalancer":
		route("service "+rest, f.Severity, "open to the internet", 3)
	default:
		route(f.Title, f.Severity, "", 0)
	}
}

// short cuts a long name, on a rune boundary.
func short(name string, n int) string {
	if r := []rune(name); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return name
}

// printHardening counts the advice that applies to many things at once.
func printHardening(out *output.Sink, counts map[string]int) {
	line := func(parts ...[3]string) string {
		var said []string
		for _, p := range parts {
			switch n := counts[p[0]]; {
			case n == 1:
				said = append(said, "1 "+p[1])
			case n > 1:
				said = append(said, fmt.Sprintf("%d %s", n, p[2]))
			}
		}
		return strings.Join(said, " · ")
	}
	workloads := line(
		[3]string{"k8s-sa-token-mounted", "mounts a ServiceAccount token", "mount a ServiceAccount token"},
		[3]string{"k8s-root-container", "may run as root", "may run as root"},
		[3]string{"k8s-writable-rootfs", "writable root filesystem", "writable root filesystems"})
	namespaces := line(
		[3]string{"k8s-default-allow-namespace", "namespace without NetworkPolicy", "namespaces without NetworkPolicy"},
		[3]string{"k8s-psa-missing", "without Pod Security enforcement", "without Pod Security enforcement"},
		[3]string{"k8s-psa-privileged", "only at the privileged level", "only at the privileged level"},
		[3]string{"k8s-namespace-ingress-open", "namespace with open inbound traffic", "namespaces with open inbound traffic"},
		[3]string{"k8s-namespace-egress-open", "namespace with open outbound traffic", "namespaces with open outbound traffic"})
	if workloads == "" && namespaces == "" {
		return
	}
	out.Line("HARDENING")
	for _, l := range []string{workloads, namespaces} {
		if l != "" {
			out.Line("  %s", l)
		}
	}
	out.Line("")
}

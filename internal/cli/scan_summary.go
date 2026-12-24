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
)

// summaryLine is one thing and everything found about it.
type summaryLine struct {
	name     string
	person   bool // a user or group rather than a service account
	severity string
	said     []string // what is true of it, in the order it should read
	bindings []string
}

type summaryLines map[string]*summaryLine

func (s summaryLines) add(name, severity, said string, order int) *summaryLine {
	l := s[name]
	if l == nil {
		l = &summaryLine{name: name, severity: severity, said: make([]string, 4)}
		s[name] = l
	}
	if severityRank(severity) < severityRank(l.severity) {
		l.severity = severity
	}
	l.said[order] = said
	return l
}

func severityRank(severity string) int { return slices.Index(scanSeverities, severity) }

// sorted lists those open to anyone, then people, then the most severe.
func (s summaryLines) sorted() []*summaryLine {
	var out []*summaryLine
	for _, l := range s {
		l.said = slices.DeleteFunc(l.said, func(v string) bool { return v == "" })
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
			cmp.Compare(first(a.person), first(b.person)),
			cmp.Compare(severityRank(a.severity), severityRank(b.severity)), cmp.Compare(a.name, b.name))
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
		switch rule {
		case "k8s-exposed-admin-ui", "k8s-admin-ui-unknown-scheme", "k8s-plain-http-ingress",
			"k8s-plain-http-gateway", "k8s-open-loadbalancer":
			addRoute(reach, f, rule, rest)
		case "k8s-rbac-wildcard", "k8s-cluster-admin-binding", "k8s-rbac-secrets-access":
			bound, subject, ok := binding(f)
			if !ok {
				other = append(other, f)
				continue
			}
			order, said := 0, "everything"
			switch rule {
			case "k8s-cluster-admin-binding":
				order, said = 1, "cluster-admin"
			case "k8s-rbac-secrets-access":
				order, said = 2, "reads Secrets"
			}
			l := control.add(subject, f.Severity, said, order)
			l.person = !strings.HasPrefix(subject, "ServiceAccount:")
			if !slices.Contains(l.bindings, bound) {
				l.bindings = append(l.bindings, bound)
			}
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
			node.add(name, f.Severity, said, order)
		case "k8s-sa-token-mounted", "k8s-root-container", "k8s-writable-rootfs",
			"k8s-default-allow-namespace", "k8s-psa-missing", "k8s-psa-privileged":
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
			width = max(width, len(l.name))
		}
		for _, l := range shown {
			line := fmt.Sprintf("  %-8s  %-*s  %s", strings.ToUpper(l.severity), min(width, 60), l.name, strings.Join(l.said, ", "))
			if len(l.bindings) > 0 {
				names := l.bindings[:min(len(l.bindings), maxSummaryBindings)]
				line += "  (" + strings.Join(names, ", ")
				if n := len(l.bindings) - len(names); n > 0 {
					line += fmt.Sprintf(", +%d", n)
				}
				line += ")"
			}
			out.Line("%s", line)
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

	// Service accounts that only read Secrets are many; they are counted.
	var named []*summaryLine
	readers, accounts := 0, 0
	for _, l := range control.sorted() {
		if !l.person && !openToAnyone.MatchString(l.name) && len(l.said) == 1 && l.said[0] == "reads Secrets" {
			readers++
			continue
		}
		if !l.person {
			accounts++
		}
		// Whoever can do everything can read Secrets too.
		if len(l.said) > 1 {
			l.said = slices.DeleteFunc(l.said, func(v string) bool { return v == "reads Secrets" })
		}
		named = append(named, l)
	}
	rest := ""
	if readers > 0 {
		more, noun := "", "service account can read Secrets"
		if accounts > 0 {
			more = "more "
		}
		if readers > 1 {
			noun = "service accounts can read Secrets"
		}
		rest = fmt.Sprintf("  %-8s  %d %s%s", "HIGH", readers, more, noun)
	}
	section("CAN CONTROL THE CLUSTER", "kubectl get clusterrolebindings,rolebindings -A -o wide", named, rest)
	section("CAN TAKE OVER A NODE", "kubectl get pods -A -o wide", node.sorted(), "")

	printHardening(out, hardening)
	if len(other) > 0 {
		printProblems(out, "", groupFindings(other), false, false)
	}
	if len(platform) > 0 {
		out.Line("PLATFORM (Kubernetes' own namespaces): %s", severityCounts(platform))
		out.Line("")
	}
	return len(list) > 0
}

// addRoute files a finding about something reachable under its route.
func addRoute(reach summaryLines, f findings.Finding, rule, rest string) {
	parts := strings.Split(rest, ":")
	readable := !strings.Contains(rest, "[REDACTED]")
	switch {
	case readable && len(parts) == 3 && rule == "k8s-exposed-admin-ui":
		reach.add(parts[0]+" "+parts[1], f.Severity, "admin UI "+parts[2], 0)
	case readable && len(parts) == 3 && rule == "k8s-admin-ui-unknown-scheme":
		reach.add(parts[0]+" "+parts[1], f.Severity, "admin UI "+parts[2]+" may be public", 1)
	case readable && len(parts) == 1 && rule == "k8s-plain-http-ingress":
		reach.add("ingress "+rest, f.Severity, "plain HTTP", 2)
	case readable && len(parts) == 2 && rule == "k8s-plain-http-gateway":
		reach.add("gateway "+parts[0], f.Severity, "plain HTTP on "+parts[1], 2)
	case readable && len(parts) == 1 && rule == "k8s-open-loadbalancer":
		reach.add("service "+rest, f.Severity, "open to the internet", 3)
	default:
		reach.add(f.Title, f.Severity, "", 0)
	}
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
		[3]string{"k8s-psa-privileged", "only at the privileged level", "only at the privileged level"})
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

package cli

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// problem is the findings of one scan that share a rule, a severity and a fix.
type problem struct {
	rule, title, severity, fix string
	// platform means the objects live in Kubernetes' own namespaces.
	platform bool
	count    int // findings, whether or not they name an object
	// objects are the names in the findings' keys, each with what only its
	// title says about it. When no key names one (unnamed), they are only that.
	objects []string
	unnamed bool
}

// ruleTitles names each rule in general terms, whatever object it is about.
var ruleTitles = map[string]string{
	"aws-ec2-imdsv1-enabled":         "EC2 instance allows IMDSv1",
	"cloudtrail-not-multiregion":     "No multi-region CloudTrail is logging",
	"cloudtrail-validation-disabled": "CloudTrail log validation is disabled",
	"iam-admin-role":                 "Role has administrator access",
	"iam-escalation-path":            "Principal can escalate privileges",
	"iam-wildcard-admin":             "User has wildcard administrator access",
	"root-access-keys-present":       "Root user has access keys",
	"root-mfa-disabled":              "Root user has no MFA",
	"s3-public-access-block-missing": "Bucket lacks Public Access Block",
	"s3-public-policy":               "Bucket policy allows public access",
	"vpc-default-open":               "Default security group is open to the internet",
	"vpc-open-admin-port":            "Admin port is open to the internet",
	"vpc-open-ai-port":               "AI or vector port is open to the internet",
	"vpc-open-all-ports":             "Every port is open to the internet",
	"vpc-open-data-port":             "Data store port is open to the internet",
	"vpc-open-port":                  "Other ports are open to the internet",

	"k8s-admin-ui-unknown-scheme": "Admin UI may be routed externally",
	"k8s-cluster-admin-binding":   "Subject is bound to cluster-admin",
	"k8s-default-allow-namespace": "Namespace has no NetworkPolicy",
	"k8s-namespace-egress-open":   "Namespace does not deny outbound traffic by default",
	"k8s-namespace-ingress-open":  "Namespace does not deny inbound traffic by default",

	"k8s-netpol-enforcement-unverified": "NetworkPolicy enforcement is not verified",
	"k8s-internal-admin":                "Admin tool or data store is offered inside the cluster",
	pathRule:                            "Subject can reach control of the cluster",
	"k8s-exposed-admin-ui":              "Admin UI is routed externally",
	"k8s-exposed-ai-service":            "Workload declares an AI service port",
	"k8s-host-namespace-shared":         "Workload shares host namespaces",
	"k8s-hostpath-mount":                "Workload mounts node hostPath volumes",
	"k8s-irsa-role":                     "Workload is annotated with an IAM role",
	"k8s-open-loadbalancer":             "LoadBalancer is open to the internet",
	"k8s-plain-http-gateway":            "Gateway serves plain HTTP",
	"k8s-plain-http-ingress":            "Ingress serves plain HTTP",
	"k8s-privileged-pod":                "Privileged workload",
	"k8s-psa-missing":                   "Namespace has no Pod Security enforcement",
	"k8s-psa-privileged":                "Namespace enforces only the privileged level",
	"k8s-power-admission":               "Binding can change admission control",
	"k8s-power-approve-certs":           "Binding can approve certificates",
	"k8s-power-exec":                    "Binding can exec into pods",
	"k8s-power-grant":                   "Binding can grant itself roles",
	"k8s-power-impersonate":             "Binding can impersonate",
	"k8s-power-kubelet":                 "Binding can reach the kubelet",
	"k8s-power-mint-tokens":             "Binding can mint ServiceAccount tokens",
	"k8s-power-run-workloads":           "Binding can run workloads",
	"k8s-rbac-secrets-access":           "Binding grants access to Secrets",
	"k8s-rbac-wildcard":                 "Binding grants wildcard rules",
	"k8s-root-container":                "Workload may run as root",
	"k8s-sa-token-mounted":              "Workload mounts a ServiceAccount token",
	"k8s-writable-rootfs":               "Workload has a writable root filesystem",

	"docker-icc-enabled":          "Containers can talk to each other freely",
	"docker-no-new-privs-missing": "Containers may gain new privileges",
	"docker-socket-mounted":       "Container is privileged or mounts docker.sock",
	"docker-unencrypted-tcp":      "Docker listens on unencrypted TCP",
	"host-insecure-sysctl":        "Insecure kernel setting",
	"host-ssh-password-auth":      "SSH allows password login",
	"host-ssh-root-login":         "SSH allows root login",
}

// groupFindings puts every finding into exactly one problem: workloads before
// platform, then by severity, then the problem with the most objects.
func groupFindings(list []findings.Finding) []problem {
	type identity struct {
		platform            bool
		severity, rule, fix string
	}
	// named is one object and what its title adds to the name.
	type named struct{ name, detail string }
	at := map[identity]int{}
	var out []problem
	var objects [][]named // of each problem
	for _, f := range list {
		rule, rest, _ := strings.Cut(f.Key, ":")
		id := identity{platformFinding(f), f.Severity, rule, f.Remediation.General}
		i, ok := at[id]
		if !ok {
			i, at[id] = len(out), len(out)
			out = append(out, problem{rule: rule, title: cmp.Or(ruleTitles[rule], f.Title),
				severity: f.Severity, fix: id.fix, platform: id.platform})
			objects = append(objects, nil)
		}
		out[i].count++
		out[i].unnamed = rest == ""
		var o named
		switch {
		case rule == pathRule:
			// The steps go with the subject, on lines of their own.
			o.name = pathSubject(f) + "\n" + f.Impact
		case bindingRule(rule) && strings.Contains(rest, "[REDACTED]"):
			// The redactor can take part of a binding's name for a
			// credential. The title still has the binding and the subject.
			o.name = f.Title
			if binding, subject, ok := binding(f); ok {
				o.name = binding + " → " + subject
			}
		case strings.Contains(rest, "[REDACTED]"):
			// What redaction ate is what tells the objects apart; the title,
			// which is redacted on its own, still names them.
			o.name = f.Title
		case rest != "":
			o.name = objectName(rule, rest)
			o.detail = titleDetail(f.Title, o.name)
			if pods := podCount.FindString(f.Title); pods != "" {
				o.name += pods
				o.detail = strings.TrimSpace(strings.TrimPrefix(o.detail, strings.TrimSpace(pods)))
			}
		default:
			o.detail = titleDetail(f.Title, "")
		}
		if o != (named{}) {
			objects[i] = append(objects[i], o)
		}
	}
	for i := range out {
		list := objects[i]
		// A detail every object shares says nothing about any of them. Where a
		// security group is attached is what an operator ranks by, so it stays.
		same := len(list) > 0 && !out[i].unnamed && !strings.HasPrefix(list[0].detail, "(attached ") &&
			!slices.ContainsFunc(list, func(o named) bool { return o.detail != list[0].detail })
		for _, o := range list {
			if same {
				o.detail = ""
			}
			out[i].objects = append(out[i].objects, strings.TrimSpace(o.name+" "+o.detail))
		}
		slices.SortFunc(out[i].objects, func(a, b string) int {
			if x := openToAnyone.MatchString(a); x != openToAnyone.MatchString(b) {
				if x {
					return -1
				}
				return 1
			}
			return cmp.Compare(a, b)
		})
	}
	rank := func(p problem) int { return slices.Index(scanSeverities, p.severity) }
	slices.SortFunc(out, func(a, b problem) int {
		if a.platform != b.platform {
			if a.platform {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(b.count, a.count),
			cmp.Compare(a.rule, b.rule), cmp.Compare(a.fix, b.fix))
	})
	return out
}

var podCount = regexp.MustCompile(` \(x[0-9]+ pods\)`)

// titleDetail is what a finding's title says about its object and the object's
// name does not: how many pods it has, and a trailing "(...)".
func titleDetail(title, object string) string {
	pods := strings.TrimSpace(podCount.FindString(title))
	at := strings.LastIndex(title, " (")
	if at < 0 || !strings.HasSuffix(title, ")") {
		return pods
	}
	last := title[at+1:]
	if last == pods || strings.Contains(object, last[1:len(last)-1]) {
		return pods
	}
	return strings.TrimSpace(pods + " " + last)
}

// openToAnyone matches the objects listed before the others, so that "+N more"
// does not hide them: a binding of a subject that stands for anyone or for
// service accounts, and a security group in use on a public IP.
var openToAnyone = regexp.MustCompile(`\b(?:User|Group):system:(?:unauthenticated|anonymous|authenticated|serviceaccounts)\b` +
	`|, [1-9][0-9]* with a public IP\)`)

var subjectStart = regexp.MustCompile(`:(ServiceAccount|User|Group):`)

// powerSaid is what the short view says of each power of a k8s-power- rule.
var powerSaid = map[string]string{
	"grant":         "grant itself roles",
	"impersonate":   "impersonate",
	"kubelet":       "reach the kubelet",
	"exec":          "exec into pods",
	"run-workloads": "run workloads",
	"mint-tokens":   "mint tokens",
	"approve-certs": "approve certificates",
	"admission":     "change admission",
}

// pathRule is the rule of an escalation path, whose key holds its first subject
// and whose impact holds its steps, one per line.
const pathRule = "k8s-escalation-path"

const pathTitle = " can reach control of the cluster"

// pathSubject is the subject a path starts from. A key that was redacted or cut
// does not hold it whole, and the title, which is bounded on its own, is read.
func pathSubject(f findings.Finding) string {
	_, subject, _ := strings.Cut(f.Key, ":")
	if subject == "" || strings.Contains(subject, "[REDACTED]") || cutKey(f.Key) {
		return strings.TrimSuffix(f.Title, pathTitle)
	}
	return subject
}

func bindingRule(rule string) bool {
	if power, ok := strings.CutPrefix(rule, "k8s-power-"); ok {
		return powerSaid[power] != ""
	}
	switch rule {
	case "k8s-rbac-wildcard", "k8s-cluster-admin-binding", "k8s-rbac-secrets-access":
		return true
	}
	return false
}

// What the title of a binding finding can say is granted.
const grantedWhat = `(?:wildcard rules|Secrets access|role granting|impersonation|kubelet access|exec into pods|` +
	`workload creation|token minting|certificate approval|admission control changes)`

var (
	grantPhrase = regexp.MustCompile(` grants ` + grantedWhat + ` to `)
	grantTitle  = regexp.MustCompile(`^RBAC binding (.+?) grants ` + grantedWhat + ` to (.+)$`)
	// The closing bracket may have gone with what redaction took.
	adminTitle = regexp.MustCompile(`^Subject (.+?) bound to cluster-admin \((.+?)\)?$`)
	// The whole of a system ServiceAccount, so that nothing forged around it
	// passes for one.
	systemAccount = regexp.MustCompile(`^ServiceAccount:(?:kube-system|kube-public|kube-node-lease)/[a-z0-9.-]+$`)
	personMarker  = regexp.MustCompile(`:(?:User|Group):`)
	// What stableKey ends a key with when it changed it.
	keySuffix = regexp.MustCompile(`#[0-9a-f]{16}$`)
)

const (
	adminPhrase = " bound to cluster-admin ("
	// A title or a key this long may have been cut.
	cutText = 250
)

// binding is the binding and the subject of an RBAC finding. A key that says
// :User: or :Group: is split there, whatever the binding's name holds. Where
// redaction has eaten those out of the key, the title is read, and only if it
// says what it grants once.
func binding(f findings.Finding) (name, subject string, ok bool) {
	rule, rest, _ := strings.Cut(f.Key, ":")
	// A k8s-power key escapes what in a binding's name would start a subject.
	unescape := func(name string) string {
		if strings.HasPrefix(rule, "k8s-power-") {
			return strings.ReplaceAll(name, "%3A", ":")
		}
		return name
	}
	redacted := strings.Contains(rest, "[REDACTED]")
	// Whichever comes first: a user's or group's name may hold the other.
	if at := personMarker.FindStringIndex(rest); at != nil {
		subject = rest[at[0]+1:]
		if redacted {
			subject = keySuffix.ReplaceAllString(subject, "")
		}
		return unescape(rest[:at[0]]), subject, true
	}
	if !redacted {
		if i := strings.LastIndex(rest, ":ServiceAccount:"); i >= 0 {
			return unescape(rest[:i]), rest[i+1:], true
		}
		return "", "", false
	}
	if m := grantTitle.FindStringSubmatch(f.Title); m != nil && len(grantPhrase.FindAllString(f.Title, -1)) == 1 {
		return m[1], m[2], true
	}
	if m := adminTitle.FindStringSubmatch(f.Title); m != nil && strings.Count(f.Title, adminPhrase) == 1 {
		return m[2], m[1], true
	}
	return "", "", false
}

// platformFinding reports whether a finding is about one of Kubernetes' own
// components.
func platformFinding(f findings.Finding) bool {
	rule, rest, _ := strings.Cut(f.Key, ":")
	if !bindingRule(rule) {
		return platformObject(rule, rest)
	}
	if strings.Contains(rest, "[REDACTED]") {
		_, subject, ok := binding(f)
		return ok && len(f.Title) < cutText && systemAccount.MatchString(subject)
	}
	return !cutKey(f.Key) && platformObject(rule, rest)
}

// cutKey reports a key too long to have been kept whole. It may have lost who
// the subject really is.
func cutKey(key string) bool { return len(key) >= cutText && keySuffix.MatchString(key) }

// objectName is the rest of a finding key as it is shown.
func objectName(rule, rest string) string {
	if bindingRule(rule) {
		if name, subject, ok := binding(findings.Finding{Key: rule + ":" + rest}); ok {
			return name + " → " + subject
		}
	}
	// kind:route:service; a key cut short is left as it is.
	if parts := strings.Split(rest, ":"); len(parts) == 3 &&
		(rule == "k8s-exposed-admin-ui" || rule == "k8s-admin-ui-unknown-scheme") {
		return parts[0] + ":" + parts[1] + " → " + parts[2]
	}
	return rest
}

// platformObject reports whether the object of a key lives in one of
// Kubernetes' own namespaces. The namespace decides, never a name, which anyone
// who can create the object chooses. A key that does not say which namespace,
// such as a cut off one, is not platform.
func platformObject(rule, rest string) bool {
	var namespace string
	var found bool
	if bindingRule(rule) {
		// A user or group name may itself contain ":ServiceAccount:", and
		// redaction may take the ":User:" or ":Group:" before it.
		if strings.Contains(rest, ":User:") || strings.Contains(rest, ":Group:") || strings.Contains(rest, "[REDACTED]") {
			return false
		}
		const account = ":ServiceAccount:"
		if i := strings.LastIndex(rest, account); i >= 0 {
			namespace, _, found = strings.Cut(rest[i+len(account):], "/")
		}
		return found && systemNamespace(namespace)
	}
	switch rule {
	case "k8s-privileged-pod", "k8s-host-namespace-shared", "k8s-root-container", "k8s-hostpath-mount",
		"k8s-sa-token-mounted", "k8s-writable-rootfs", "k8s-exposed-ai-service",
		"k8s-plain-http-ingress", "k8s-plain-http-gateway", "k8s-open-loadbalancer", "k8s-internal-admin":
		namespace, _, found = strings.Cut(rest, "/")
	case "k8s-psa-missing", "k8s-psa-privileged", "k8s-default-allow-namespace",
		"k8s-namespace-ingress-open", "k8s-namespace-egress-open":
		namespace, found = rest, true
	case "k8s-irsa-role", "k8s-exposed-admin-ui", "k8s-admin-ui-unknown-scheme":
		parts := strings.Split(rest, ":")
		// An admin UI key is kind:route:service. Cut short, its last part is
		// not the service; and a route of the user's that exposes a system
		// service is the user's object.
		if rule != "k8s-irsa-role" {
			if len(parts) != 3 {
				return false
			}
			if route, _, _ := strings.Cut(parts[1], "/"); !systemNamespace(route) {
				return false
			}
		}
		namespace, _, found = strings.Cut(parts[len(parts)-1], "/")
	}
	return found && systemNamespace(namespace)
}

func systemNamespace(namespace string) bool {
	switch namespace {
	case "kube-system", "kube-public", "kube-node-lease":
		return true
	}
	return false
}

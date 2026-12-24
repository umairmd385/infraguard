package report

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// irsaKey reads the account and role name from a k8s.identity finding key.
var irsaKey = regexp.MustCompile(`^k8s-irsa-role:arn:aws[a-z-]*:iam::([0-9]{12}):role/(?:[\w+=,.@-]+/)*([\w+=,.@-]+):`)

// irsaChains links a workload to an IAM escalation edge only when its IRSA role
// is that principal, or that administrator role, in that account.
func irsaChains(all map[string]findings.Finding, ssoAdmins []string, trust map[string][]findings.RoleTrust) []AttackChain {
	byPrincipal := map[string][]string{} // account/role name -> AWS finding IDs
	admin := map[string]bool{}
	for id, f := range all {
		rest, ok := strings.CutPrefix(f.Key, "iam-escalation-path:role/")
		isAdmin := false
		if !ok {
			rest, isAdmin = strings.CutPrefix(f.Key, "iam-admin-role:")
		}
		if !ok && !isAdmin || f.Asset.Kind != "aws_account" {
			continue
		}
		name, _, _ := strings.Cut(rest, ":")
		admin[f.Asset.Name+"/"+name] = admin[f.Asset.Name+"/"+name] || isAdmin
		byPrincipal[f.Asset.Name+"/"+name] = append(byPrincipal[f.Asset.Name+"/"+name], id)
	}
	// These have no finding of their own: the workload's is the evidence.
	for _, role := range ssoAdmins {
		admin[role] = true
		if byPrincipal[role] == nil {
			byPrincipal[role] = []string{}
		}
	}
	// account/role name -> identity IDs
	allowed, unchecked := map[string][]string{}, map[string][]string{}
	for id, f := range all {
		if m := irsaKey.FindStringSubmatch(f.Key); m != nil && f.CheckID == "k8s.identity" {
			role := m[1] + "/" + m[2]
			if byPrincipal[role] == nil {
				continue
			}
			switch trusts(trust[role], f.ServiceAccounts) {
			case trustAllows:
				allowed[role] = append(allowed[role], id)
			case trustUnknown:
				unchecked[role] = append(unchecked[role], id)
			}
		}
	}
	var chains []AttackChain
	chain := func(role, suffix string, ids []string, confirmed bool) {
		account, name, _ := strings.Cut(role, "/")
		ids = append(ids, byPrincipal[role]...)
		slices.Sort(ids)
		link := "A workload's ServiceAccount is annotated with role/" + name + ", whose trust policy allows that ServiceAccount " +
			"(InfraGuard did not check that the trusted OIDC provider is this cluster's)"
		if !confirmed {
			link = "A workload's ServiceAccount is annotated with role/" + name
		}
		c := AttackChain{
			ID:          "chain.k8s-irsa-to-iam-escalation:" + account + ":role/" + name + suffix,
			Title:       "Kubernetes Workload IAM Role with a Privilege Escalation Edge",
			Severity:    "critical",
			Layers:      []string{"kubernetes", "cloud"},
			EvidenceIDs: ids,
			Summary:     link + ". The role has an IAM escalation edge: compromising the pod can reach higher AWS privileges.",
			Remediation: "Remove the escalation actions from the role, or give the workload a narrower role.",
		}
		if admin[role] {
			c.Title = "Kubernetes Workload Runs With an Administrator IAM Role"
			c.Summary = link + ". The role is an administrator: compromising the pod controls the AWS account."
			c.Remediation = "Give the workload a role limited to what it needs."
		}
		if !confirmed {
			c.Title = "Possible: " + c.Title
			c.Summary += " The role's trust policy was not checked (not collected, or not fully evaluated), so the workload may be unable to assume it."
		}
		chains = append(chains, c)
	}
	for role, ids := range allowed {
		chain(role, "", ids, true)
	}
	for role, ids := range unchecked {
		suffix := ""
		if allowed[role] != nil {
			suffix = ":unchecked"
		}
		chain(role, suffix, ids, false)
	}
	slices.SortFunc(chains, func(a, b AttackChain) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), slices.Compare(a.EvidenceIDs, b.EvidenceIDs))
	})
	return chains
}

// ssoAdminRoles lists, as account/role name, the administrator roles the AWS
// checks noted without raising a finding.
func ssoAdminRoles(reports []findings.Report) []string {
	var out []string
	for _, rep := range reports {
		for _, c := range rep.Checks {
			if c.ID != "aws.iam" {
				continue
			}
			for _, o := range c.Observations {
				if name, ok := strings.CutPrefix(o.ID, infra.AdminRoleObservation); ok {
					out = append(out, c.Target+"/"+name)
				}
			}
		}
	}
	return out
}

type trustResult int

const (
	trustUnknown trustResult = iota
	trustAllows
	trustDenies
)

// trusts says whether a role's trust policy, as the reports recorded it, allows
// any of the service account subjects.
func trusts(entries []findings.RoleTrust, subjects []string) trustResult {
	result := trustDenies
	if len(entries) == 0 || len(subjects) == 0 {
		result = trustUnknown
	}
	for _, e := range entries {
		for _, pattern := range e.Subjects {
			// IAM StringLike: * is any run of characters, ? any one.
			re := regexp.MustCompile("^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pattern)) + "$")
			if slices.ContainsFunc(subjects, re.MatchString) {
				return trustAllows
			}
		}
		if e.Unevaluated {
			result = trustUnknown
		}
	}
	return result
}

// roleTrust gathers, by account/role name, what the AWS checks recorded.
func roleTrust(reports []findings.Report) map[string][]findings.RoleTrust {
	out := map[string][]findings.RoleTrust{}
	for _, rep := range reports {
		for _, c := range rep.Checks {
			if c.ID != "aws.iam" {
				continue
			}
			for _, t := range c.RoleTrust {
				out[c.Target+"/"+t.Role] = append(out[c.Target+"/"+t.Role], t)
			}
		}
	}
	return out
}

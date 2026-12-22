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
func irsaChains(all map[string]findings.Finding, ssoAdmins []string) []AttackChain {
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
	linked := map[string][]string{} // account/role name -> identity IDs
	for id, f := range all {
		if m := irsaKey.FindStringSubmatch(f.Key); m != nil && f.CheckID == "k8s.identity" {
			if role := m[1] + "/" + m[2]; byPrincipal[role] != nil {
				linked[role] = append(linked[role], id)
			}
		}
	}
	var chains []AttackChain
	for role, ids := range linked {
		account, name, _ := strings.Cut(role, "/")
		ids = append(ids, byPrincipal[role]...)
		slices.Sort(ids)
		c := AttackChain{
			ID:          "chain.k8s-irsa-to-iam-escalation:" + account + ":role/" + name,
			Title:       "Kubernetes Workload IAM Role with a Privilege Escalation Edge",
			Severity:    "critical",
			Layers:      []string{"kubernetes", "cloud"},
			EvidenceIDs: ids,
			Summary:     "A workload's ServiceAccount assumes role/" + name + ", which has an IAM escalation edge: compromising the pod can reach higher AWS privileges.",
			Remediation: "Remove the escalation actions from the role, or give the workload a narrower role.",
		}
		if admin[role] {
			c.Title = "Kubernetes Workload Runs With an Administrator IAM Role"
			c.Summary = "A workload's ServiceAccount assumes role/" + name + ", an administrator: compromising the pod controls the AWS account."
			c.Remediation = "Give the workload a role limited to what it needs."
		}
		chains = append(chains, c)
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

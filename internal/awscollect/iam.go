package awscollect

import (
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type iamInline struct {
	Name     string `xml:"PolicyName"`
	Document string `xml:"PolicyDocument"`
}
type iamAttached struct {
	ARN string `xml:"PolicyArn"`
}
type iamIdentity struct {
	Name        string
	UserName    string        `xml:"UserName"`
	GroupName   string        `xml:"GroupName"`
	RoleName    string        `xml:"RoleName"`
	ARN         string        `xml:"Arn"`
	Groups      []string      `xml:"GroupList>member"`
	UserInline  []iamInline   `xml:"UserPolicyList>member"`
	GroupInline []iamInline   `xml:"GroupPolicyList>member"`
	RoleInline  []iamInline   `xml:"RolePolicyList>member"`
	Attached    []iamAttached `xml:"AttachedManagedPolicies>member"`
	Trust       string        `xml:"AssumeRolePolicyDocument"`
	Boundary    string        `xml:"PermissionsBoundary>PermissionsBoundaryArn"`
}
type iamManaged struct {
	ARN            string `xml:"Arn"`
	DefaultVersion string `xml:"DefaultVersionId"`
	Versions       []struct {
		ID       string `xml:"VersionId"`
		Document string `xml:"Document"`
		Default  bool   `xml:"IsDefaultVersion"`
	} `xml:"PolicyVersionList>member"`
}
type iamDocument struct {
	Statement json.RawMessage `json:"Statement"`
}
type iamStatement struct {
	Effect      string          `json:"Effect"`
	Action      json.RawMessage `json:"Action"`
	Resource    json.RawMessage `json:"Resource"`
	NotAction   json.RawMessage `json:"NotAction"`
	NotResource json.RawMessage `json:"NotResource"`
	Principal   json.RawMessage `json:"Principal"`
	Condition   json.RawMessage `json:"Condition"`
}

var iamARN = regexp.MustCompile(`^arn:aws(-us-gov|-cn)?:iam::(aws|[0-9]{12}):(user|group|role|policy)/[A-Za-z0-9_+=,.@/-]{1,512}$`)
var iamName = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,128}$`)

func stringList(raw json.RawMessage) ([]string, bool) {
	var single string
	if json.Unmarshal(raw, &single) == nil && single != "" {
		return []string{single}, true
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 || slices.Contains(list, "") {
		return nil, false
	}
	return list, true
}
func broadPrincipal(raw json.RawMessage) bool {
	var p any
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	var broad func(any) bool
	broad = func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == "*"
		case []any:
			for _, s := range x {
				if broad(s) {
					return true
				}
			}
		case map[string]any:
			for _, s := range x {
				if broad(s) {
					return true
				}
			}
		}
		return false
	}
	return broad(p)
}
func policySignals(document string, trust bool) ([]infra.IAMObservation, bool) {
	if len(document) == 0 || len(document) > 1<<20 {
		return nil, false
	}
	decoded := strings.TrimSpace(document)
	if !strings.HasPrefix(decoded, "{") {
		var err error
		decoded, err = url.PathUnescape(decoded)
		if err != nil {
			return nil, false
		}
	}
	var doc iamDocument
	if json.Unmarshal([]byte(decoded), &doc) != nil || len(doc.Statement) == 0 {
		return nil, false
	}
	var statements []iamStatement
	if doc.Statement[0] == '{' {
		var s iamStatement
		if json.Unmarshal(doc.Statement, &s) != nil {
			return nil, false
		}
		statements = []iamStatement{s}
	} else if json.Unmarshal(doc.Statement, &statements) != nil || statements == nil {
		return nil, false
	}
	if len(statements) > 1000 {
		return nil, false
	}
	deny := false
	for _, s := range statements {
		deny = deny || s.Effect == "Deny"
	}
	out := []infra.IAMObservation{}
	complete := true
	for _, s := range statements {
		if s.Effect == "Deny" {
			continue
		}
		if s.Effect != "Allow" || len(s.NotAction) > 0 || len(s.NotResource) > 0 {
			complete = false
			continue
		}
		conditional := len(s.Condition) > 0 && string(s.Condition) != "{}" && string(s.Condition) != "null"
		add := func(signal string) {
			out = append(out, infra.IAMObservation{Signal: signal, Conditional: conditional, PolicyHasDeny: deny})
		}
		if trust {
			if len(s.Principal) == 0 {
				complete = false
				continue
			}
			if broadPrincipal(s.Principal) {
				add("broad-trust")
			}
			continue
		}
		actions, ok := stringList(s.Action)
		resources, rok := stringList(s.Resource)
		if !ok || !rok {
			complete = false
			continue
		}
		wildAction, wildResource, allAction, allResource, sensitive := false, false, false, false, false
		for _, a := range actions {
			wildAction = wildAction || strings.Contains(a, "*")
			allAction = allAction || a == "*"
			switch strings.ToLower(a) {
			case "iam:passrole", "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:putrolepolicy", "sts:assumerole":
				sensitive = true
			}
		}
		for _, r := range resources {
			wildResource = wildResource || strings.Contains(r, "*")
			allResource = allResource || r == "*"
		}
		switch {
		case allAction && allResource:
			add("wildcard-admin")
		default:
			if wildAction {
				add("wildcard-action")
			}
			if allResource || wildResource {
				add("wildcard-resource")
			}
		}
		if sensitive {
			add("sensitive-action")
		}
	}
	return out, complete
}

// iamPosture resolves observed default managed policies and inline policies.
// It deliberately leaves effective access unknown.
func (c *collection) iamPosture(region string, snapshot map[string]any) {
	account, _ := c.a.Identity()
	belongs := func(arn string) bool {
		parts := strings.SplitN(arn, ":", 6)
		return len(parts) == 6 && (parts[4] == account || parts[4] == "aws" && strings.HasPrefix(parts[5], "policy/"))
	}
	identities := map[string]iamIdentity{}
	kinds := map[string]string{}
	managed := map[string]iamManaged{}
	complete := c.pages(netguard.AWSAuthorizationDetails, region, func(raw []byte) (string, bool) {
		var doc struct {
			Result struct {
				Users     []iamIdentity `xml:"UserDetailList>member"`
				Groups    []iamIdentity `xml:"GroupDetailList>member"`
				Roles     []iamIdentity `xml:"RoleDetailList>member"`
				Policies  []iamManaged  `xml:"Policies>member"`
				Truncated *bool         `xml:"IsTruncated"`
				Marker    string        `xml:"Marker"`
			} `xml:"GetAccountAuthorizationDetailsResult"`
		}
		if !decodeXML(raw, "GetAccountAuthorizationDetailsResponse", &doc) || doc.Result.Truncated == nil {
			return "", false
		}
		r := doc.Result
		for kind, items := range map[string][]iamIdentity{"user": r.Users, "group": r.Groups, "role": r.Roles} {
			for _, item := range items {
				name := item.UserName
				if kind == "group" {
					name = item.GroupName
				}
				if kind == "role" {
					name = item.RoleName
				}
				if !iamARN.MatchString(item.ARN) || !belongs(item.ARN) || !iamName.MatchString(name) || !strings.Contains(item.ARN, ":"+kind+"/") || item.ARN[strings.LastIndex(item.ARN, "/")+1:] != name {
					return "", false
				}
				if _, exists := identities[item.ARN]; exists {
					return "", false
				}
				item.Name = name
				identities[item.ARN], kinds[item.ARN] = item, kind
			}
		}
		for _, p := range r.Policies {
			if !iamARN.MatchString(p.ARN) || !belongs(p.ARN) || !strings.Contains(p.ARN, ":policy/") {
				return "", false
			}
			if _, exists := managed[p.ARN]; exists {
				return "", false
			}
			managed[p.ARN] = p
		}
		if len(identities)+len(managed) > maxItems {
			return "", false
		}
		if *r.Truncated && r.Marker == "" || !*r.Truncated && r.Marker != "" {
			return "", false
		}
		return r.Marker, true
	})
	posture := infra.IAMPosture{Principals: []infra.IAMPrincipal{}, Observations: []infra.IAMObservation{}}
	c.passwordPolicy(region, &posture)
	groupByName := map[string]iamIdentity{}
	for arn, item := range identities {
		if kinds[arn] == "group" {
			groupByName[item.Name] = item
		}
	}
	evaluations := 0
	evaluatedBytes := 0
	for _, arn := range slices.Sorted(maps.Keys(identities)) {
		if c.ctx.Err() != nil {
			c.incomplete["iam_posture"] = true
			return
		}
		item, kind := identities[arn], kinds[arn]
		principal := infra.IAMPrincipal{ARN: arn, Kind: kind, Boundary: item.Boundary}
		if item.Boundary != "" && !iamARN.MatchString(item.Boundary) {
			complete = false
			continue
		}
		docs := map[string]string{}
		trust := map[string]bool{}
		addIdentity := func(identity iamIdentity) {
			evaluations += 1 + len(identity.UserInline) + len(identity.GroupInline) + len(identity.RoleInline) + len(identity.Attached)
			if evaluations > 100000 {
				complete = false
				return
			}
			for _, p := range append(append(slices.Clone(identity.UserInline), identity.GroupInline...), identity.RoleInline...) {
				if !iamName.MatchString(p.Name) {
					complete = false
					continue
				}
				docs["inline:"+identity.ARN+":"+p.Name] = p.Document
			}
			for _, p := range identity.Attached {
				if !iamARN.MatchString(p.ARN) {
					complete = false
					continue
				}
				principal.Policies = append(principal.Policies, p.ARN)
				policy, ok := managed[p.ARN]
				if !ok {
					complete = false
					continue
				}
				found := false
				for _, v := range policy.Versions {
					if v.ID == policy.DefaultVersion && v.Default {
						if found {
							complete = false
						}
						docs[p.ARN] = v.Document
						found = true
					}
				}
				if !found {
					complete = false
				}
			}
		}
		addIdentity(item)
		for _, name := range item.Groups {
			if evaluations > 100000 {
				complete = false
				break
			}

			if !iamName.MatchString(name) {
				complete = false
				continue
			}
			group, ok := groupByName[name]
			if !ok {
				complete = false
				continue
			}
			principal.Groups = append(principal.Groups, group.ARN)
			addIdentity(group)
		}
		if kind == "role" {
			if item.Trust == "" {
				complete = false
			} else {
				docs["trust"] = item.Trust
				trust["trust"] = true
			}
		}
		slices.Sort(principal.Groups)
		slices.Sort(principal.Policies)
		principal.Policies = slices.Compact(principal.Policies)
		if kind == "user" && !c.stopped {
			c.credentialMetadata(region, item.Name, &principal)
		}
		posture.Principals = append(posture.Principals, principal)
		for _, name := range slices.Sorted(maps.Keys(docs)) {
			evaluations++
			if evaluations > 100000 {
				c.incomplete["iam_posture"] = true
				return
			}
			evaluatedBytes += len(docs[name])
			if evaluatedBytes > 128<<20 {
				c.incomplete["iam_posture"] = true
				return
			}
			signals, ok := policySignals(docs[name], trust[name])
			if !ok {
				complete = false
			}
			seen := map[string]bool{}
			for _, o := range signals {
				if seen[o.Signal] {
					continue
				}
				seen[o.Signal] = true
				o.Principal, o.Policy = arn, name
				posture.Observations = append(posture.Observations, o)
				if len(posture.Observations) > maxItems {
					c.incomplete["iam_posture"] = true
					return
				}
			}
		}
	}
	snapshot["iam_posture"] = posture
	if !complete {
		c.incomplete["iam_posture"] = true
	}
}

// Package awscollect turns the reads of a pinned account connection into a
// snapshot. It has no network access and no credential: the guard makes each
// request (ADR-0021). What it cannot read, or does not recognize, is named as
// incomplete and never written as an empty, secure result.
package awscollect

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const (
	maxPages = 100
	maxItems = 20000 // of one section
)

var errCollection = errors.New("aws collection failed")

// account is the part of netguard.AWS a collection uses.
type account interface {
	Read(ctx context.Context, read netguard.AWSRead, region, arg string) ([]byte, error)
	Reject(netguard.AWSRead) error
	Identity() (account, arn string)
	Regions() []string
}

// Guard is the part of netguard.Guard a collection uses.
type Guard interface {
	OpenAWS(account string) (*netguard.AWS, error)
}

// Collect reads the supported services of one granted account: IAM account
// summary, VPC security groups, EC2 instances and CloudTrail.
func Collect(ctx context.Context, g Guard, id string) ([]byte, error) {
	a, err := g.OpenAWS(id)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCollection, err)
	}
	defer a.Close()
	return collect(ctx, a)
}

type collection struct {
	ctx        context.Context
	a          account
	incomplete map[string]bool
	stopped    bool // a read was refused outright: nothing more is asked
}

// read returns a response, or false. A denial or failure leaves the rest to be
// read; anything else ends the collection.
func (c *collection) read(what netguard.AWSRead, region, arg string) ([]byte, bool) {
	if c.stopped {
		return nil, false
	}
	raw, err := c.a.Read(c.ctx, what, region, arg)
	if err != nil {
		c.stopped = !errors.Is(err, netguard.ErrAWSDenied) && !errors.Is(err, netguard.ErrAWSUnavailable)
		return nil, false
	}
	return raw, true
}

// decodeXML accepts only the response of the operation asked for.
func decodeXML(raw []byte, root string, into any) bool {
	var doc struct {
		XMLName xml.Name
		Inner   []byte `xml:",innerxml"`
	}
	if xml.Unmarshal(raw, &doc) != nil || doc.XMLName.Local != root {
		return false
	}
	return xml.Unmarshal(raw, into) == nil
}

// pages reads an EC2 list to its end. add returns the next token, and false for
// a response without the list.
func (c *collection) pages(what netguard.AWSRead, region string, add func([]byte) (string, bool)) bool {
	next, seen := "", map[string]bool{}
	for range maxPages {
		raw, ok := c.read(what, region, next)
		if !ok {
			return false
		}
		token, ok := add(raw)
		if !ok {
			_ = c.a.Reject(what)
			return false
		}
		if token == "" {
			return true
		}
		if seen[token] {
			break
		}
		seen[token], next = true, token
	}
	_ = c.a.Reject(what)
	return false
}

func collect(ctx context.Context, a account) ([]byte, error) {
	id, arn := a.Identity()
	regions := a.Regions()
	if len(regions) == 0 {
		return nil, errCollection
	}
	c := &collection{ctx: ctx, a: a, incomplete: map[string]bool{
		// Not collected by this build.
		"iam_users": true, "iam_escalation_paths": true, "s3_buckets": true}}

	// Before anything else: these keys are the account and caller bound.
	raw, ok := c.read(netguard.AWSCallerIdentity, regions[0], "")
	var who struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
		Arn     string `xml:"GetCallerIdentityResult>Arn"`
	}
	if !ok {
		return nil, errCollection
	}
	if !decodeXML(raw, "GetCallerIdentityResponse", &who) || who.Account != id || who.Arn != arn {
		_ = a.Reject(netguard.AWSCallerIdentity)
		return nil, fmt.Errorf("%w: credential identity mismatch", errCollection)
	}

	snapshot := map[string]any{}
	c.summary(regions[0], snapshot)
	excluded := c.excluded(regions)

	groups, instances, trails := []*group{}, []instance{}, map[string]*trail{}
	listed, unreadMultiRegion := false, map[string]bool{}
	for _, region := range regions {
		groups = append(groups, c.securityGroups(region)...)
		instances = append(instances, c.instances(region)...)
		if c.trails(region, trails, unreadMultiRegion) {
			listed = true
		}
		if len(groups) > maxItems || len(instances) > maxItems || len(trails) > maxItems {
			return nil, errCollection
		}
	}
	if c.stopped || ctx.Err() != nil {
		return nil, errCollection
	}

	list := []*trail{}
	for _, name := range slices.Sorted(maps.Keys(trails)) {
		list = append(list, trails[name])
	}
	meta := map[string]any{"exported_at": time.Now().UTC().Format(time.RFC3339), "target": id,
		"incomplete": slices.Sorted(maps.Keys(c.incomplete)), "regions": slices.Sorted(slices.Values(regions)),
		"regions_excluded": excluded, "world_ports_complete": true}
	// A multi-region trail shows up in every region, so one region's list is
	// enough to say that none is logging, unless its status was not read.
	if c.incomplete["cloud_trails"] && listed && len(unreadMultiRegion) == 0 {
		meta["trail_list_read"] = true
	}
	snapshot["metadata"], snapshot["security_groups"], snapshot["ec2_instances"], snapshot["cloud_trails"] = meta, groups, instances, list
	out, err := json.Marshal(snapshot)
	if err != nil || len(out) > infra.MaxSnapshot {
		return nil, errCollection
	}
	return out, nil
}

// summary records the root user's settings it was told, and no others.
func (c *collection) summary(region string, snapshot map[string]any) {
	raw, ok := c.read(netguard.AWSAccountSummary, region, "")
	if !ok {
		return
	}
	var doc struct {
		Entries []struct {
			Key   string `xml:"key"`
			Value string `xml:"value"`
		} `xml:"GetAccountSummaryResult>SummaryMap>entry"`
	}
	if !decodeXML(raw, "GetAccountSummaryResponse", &doc) {
		_ = c.a.Reject(netguard.AWSAccountSummary)
		return
	}
	for _, e := range doc.Entries {
		field := map[string]string{"AccountMFAEnabled": "root_mfa_enabled", "AccountAccessKeysPresent": "root_access_keys_active"}[e.Key]
		if n, err := strconv.Atoi(e.Value); field != "" && err == nil && n >= 0 {
			snapshot[field] = n > 0
		}
	}
}

// excluded names the enabled regions the grant leaves out.
func (c *collection) excluded(approved []string) []string {
	raw, ok := c.read(netguard.AWSRegions, approved[0], "")
	var doc struct {
		List *struct {
			Items []struct {
				Name string `xml:"regionName"`
			} `xml:"item"`
		} `xml:"regionInfo"`
	}
	if !ok || !decodeXML(raw, "DescribeRegionsResponse", &doc) || doc.List == nil {
		return []string{"unlisted"}
	}
	out := []string{}
	for _, r := range doc.List.Items {
		if r.Name != "" && len(r.Name) <= 32 && !slices.Contains(approved, r.Name) {
			out = append(out, r.Name)
		}
	}
	slices.Sort(out)
	return out
}

type group struct {
	ID               string            `json:"id"`
	DefaultVPC       bool              `json:"default_vpc"`
	IngressWorld     bool              `json:"ingress_world"`
	AllPorts         bool              `json:"all_ports"`
	Ports            []int             `json:"ports"`
	PortRanges       []infra.PortRange `json:"port_ranges"`
	Interfaces       *int              `json:"interfaces,omitempty"`
	PublicInterfaces int               `json:"public_interfaces,omitempty"`
}

type permission struct {
	Protocol string `xml:"ipProtocol"`
	From     *int   `xml:"fromPort"`
	To       *int   `xml:"toPort"`
	V4       []struct {
		CIDR string `xml:"cidrIp"`
	} `xml:"ipRanges>item"`
	V6 []struct {
		CIDR string `xml:"cidrIpv6"`
	} `xml:"ipv6Ranges>item"`
}

// securityGroups returns the groups of one region that admit the internet.
func (c *collection) securityGroups(region string) []*group {
	failed := func() { c.incomplete["security_groups"] = true }
	defaults := map[string]bool{}
	if !c.pages(netguard.AWSVpcs, region, func(raw []byte) (string, bool) {
		var doc struct {
			List *struct {
				Items []struct {
					ID      string `xml:"vpcId"`
					Default bool   `xml:"isDefault"`
				} `xml:"item"`
			} `xml:"vpcSet"`
			Next string `xml:"nextToken"`
		}
		if !decodeXML(raw, "DescribeVpcsResponse", &doc) || doc.List == nil {
			return "", false
		}
		for _, v := range doc.List.Items {
			defaults[v.ID] = defaults[v.ID] || v.Default
		}
		return doc.Next, true
	}) {
		failed()
	}
	var out []*group
	if !c.pages(netguard.AWSSecurityGroups, region, func(raw []byte) (string, bool) {
		var doc struct {
			List *struct {
				Items []struct {
					ID          string       `xml:"groupId"`
					VPC         string       `xml:"vpcId"`
					Permissions []permission `xml:"ipPermissions>item"`
				} `xml:"item"`
			} `xml:"securityGroupInfo"`
			Next string `xml:"nextToken"`
		}
		if !decodeXML(raw, "DescribeSecurityGroupsResponse", &doc) || doc.List == nil || len(out)+len(doc.List.Items) > maxItems {
			return "", false
		}
		for _, g := range doc.List.Items {
			if g.ID == "" {
				return "", false
			}
			if found, ok := worldPorts(g.Permissions); ok {
				found.ID, found.DefaultVPC, found.IngressWorld = g.ID, defaults[g.VPC], true
				out = append(out, found)
			}
		}
		return doc.Next, true
	}) {
		failed()
	}
	c.attach(region, out)
	return out
}

// attach counts the interfaces using each group. When they cannot all be read
// the counts are left out, and the rating does not drop.
func (c *collection) attach(region string, groups []*group) {
	if len(groups) == 0 {
		return
	}
	using, public := map[string]int{}, map[string]int{}
	if !c.pages(netguard.AWSNetworkInterfaces, region, func(raw []byte) (string, bool) {
		var doc struct {
			List *struct {
				Items []struct {
					Groups []struct {
						ID string `xml:"groupId"`
					} `xml:"groupSet>item"`
					PublicIP string `xml:"association>publicIp"`
				} `xml:"item"`
			} `xml:"networkInterfaceSet"`
			Next string `xml:"nextToken"`
		}
		if !decodeXML(raw, "DescribeNetworkInterfacesResponse", &doc) || doc.List == nil {
			return "", false
		}
		for _, i := range doc.List.Items {
			for _, g := range i.Groups {
				using[g.ID]++
				if i.PublicIP != "" {
					public[g.ID]++
				}
			}
		}
		return doc.Next, true
	}) {
		return
	}
	for _, g := range groups {
		n := using[g.ID]
		g.Interfaces, g.PublicInterfaces = &n, public[g.ID]
	}
}

// worldPorts is what a group opens to the whole internet, or false. Protocols
// without ports, such as ICMP, are not listed.
func worldPorts(permissions []permission) (*group, bool) {
	out := &group{Ports: []int{}, PortRanges: []infra.PortRange{}}
	spans := map[string][][2]int{}
	world, every := false, false
	for _, p := range permissions {
		open := false
		for _, r := range p.V4 {
			open = open || r.CIDR == "0.0.0.0/0"
		}
		for _, r := range p.V6 {
			open = open || r.CIDR == "::/0"
		}
		if !open {
			continue
		}
		world = true
		if p.Protocol == "-1" {
			every = true
			continue
		}
		proto := map[string]string{"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}[p.Protocol]
		if proto == "" {
			continue
		}
		lo, hi := 0, 65535
		if p.From != nil && p.To != nil && *p.From >= 0 && *p.To >= *p.From && *p.To <= 65535 {
			lo, hi = *p.From, *p.To
		}
		spans[proto] = append(spans[proto], [2]int{lo, hi})
	}
	if !world {
		return nil, false
	}
	if every {
		out.AllPorts = true
		return out, true
	}
	tcp := merged(spans["tcp"])
	if slices.ContainsFunc(tcp, func(s [2]int) bool { return s[0] <= 1 && s[1] == 65535 }) {
		out.AllPorts, tcp = true, nil
	}
	for _, s := range tcp {
		if s[0] == s[1] {
			out.Ports = append(out.Ports, s[0])
		} else {
			out.PortRanges = append(out.PortRanges, infra.PortRange{Protocol: "tcp", From: s[0], To: s[1]})
		}
	}
	for _, s := range merged(spans["udp"]) {
		out.PortRanges = append(out.PortRanges, infra.PortRange{Protocol: "udp", From: s[0], To: s[1]})
	}
	return out, true
}

// merged joins overlapping and adjacent ranges; nothing is dropped.
func merged(spans [][2]int) [][2]int {
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var out [][2]int
	for _, s := range spans {
		if n := len(out); n > 0 && s[0] <= out[n-1][1]+1 {
			out[n-1][1] = max(out[n-1][1], s[1])
		} else {
			out = append(out, s)
		}
	}
	return out
}

type instance struct {
	ID            string `json:"id"`
	IMDSv1Enabled bool   `json:"imdsv1_enabled"`
	PublicIP      bool   `json:"public_ip"`
}

func (c *collection) instances(region string) []instance {
	var out []instance
	if !c.pages(netguard.AWSInstances, region, func(raw []byte) (string, bool) {
		var doc struct {
			List *struct {
				Items []struct {
					Instances []struct {
						ID       string `xml:"instanceId"`
						State    string `xml:"instanceState>name"`
						PublicIP string `xml:"ipAddress"`
						Tokens   string `xml:"metadataOptions>httpTokens"`
						Endpoint string `xml:"metadataOptions>httpEndpoint"`
					} `xml:"instancesSet>item"`
				} `xml:"item"`
			} `xml:"reservationSet"`
			Next string `xml:"nextToken"`
		}
		if !decodeXML(raw, "DescribeInstancesResponse", &doc) || doc.List == nil {
			return "", false
		}
		for _, r := range doc.List.Items {
			for _, i := range r.Instances {
				if i.ID == "" || len(out) >= maxItems {
					return "", false
				}
				if i.State != "terminated" {
					out = append(out, instance{ID: i.ID, PublicIP: i.PublicIP != "",
						IMDSv1Enabled: i.Tokens != "required" && i.Endpoint != "disabled"})
				}
			}
		}
		return doc.Next, true
	}) {
		c.incomplete["ec2_instances"] = true
	}
	return out
}

type trail struct {
	Name              string `json:"name"`
	MultiRegion       bool   `json:"multi_region"`
	LogFileValidation bool   `json:"log_file_validation"`
	IsLogging         *bool  `json:"is_logging,omitempty"`
}

// trails adds the trails one region lists and reports whether it listed them.
func (c *collection) trails(region string, trails map[string]*trail, unreadMultiRegion map[string]bool) bool {
	failed := func() { c.incomplete["cloud_trails"] = true }
	raw, ok := c.read(netguard.AWSTrails, region, "")
	var doc struct {
		List []struct {
			Name, TrailARN, HomeRegion                   string
			IsMultiRegionTrail, LogFileValidationEnabled bool
		} `json:"trailList"`
	}
	if !ok {
		failed()
		return false
	}
	if json.Unmarshal(raw, &doc) != nil || doc.List == nil || len(doc.List) > maxItems {
		_ = c.a.Reject(netguard.AWSTrails)
		failed()
		return false
	}
	for _, t := range doc.List {
		found := trails[t.TrailARN]
		if found != nil && found.IsLogging != nil {
			continue
		}
		if t.Name == "" || t.TrailARN == "" {
			failed()
			continue
		}
		found = &trail{Name: t.Name, MultiRegion: t.IsMultiRegionTrail, LogFileValidation: t.LogFileValidationEnabled}
		trails[t.TrailARN] = found
		home := region
		if slices.Contains(c.a.Regions(), t.HomeRegion) {
			home = t.HomeRegion
		}
		var status struct{ IsLogging *bool }
		raw, ok := c.read(netguard.AWSTrailStatus, home, t.TrailARN)
		if !ok || json.Unmarshal(raw, &status) != nil || status.IsLogging == nil {
			failed()
			if t.IsMultiRegionTrail {
				unreadMultiRegion[t.TrailARN] = true
			}
			continue
		}
		found.IsLogging = status.IsLogging
		delete(unreadMultiRegion, t.TrailARN)
	}
	return true
}

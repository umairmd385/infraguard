package config

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/netaddr"
)

// Grant is one schema-valid authorization record. Being listed authorizes
// nothing: see package authz.
type Grant struct {
	ID, Activity, Network string
	Assets                []string
	CIDRs                 []netip.Prefix
	Ports                 []uint16
	Activities            []string
	VerificationToken     string
	NotBefore, NotAfter   time.Time
	Document              string
	DocumentSHA256        string
	ConnectionSHA256      string
	ConnectionIsolation   string
	Revoked               bool
}

// Closed vocabulary of CAPABILITY-MATRIX; values do not imply each other.
var grantActivities = map[string][]string{
	"baseline":   {"private-baseline"},
	"active":     {"port-scan-tcp-connect", "service-detection", "vuln-check-reviewed", "web-passive-scan"},
	"cloud":      {"aws-readonly-audit"},
	"kubernetes": {"k8s-readonly-audit"},
}

var (
	grantID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	token     = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const timeLayout = "2006-01-02T15:04:05Z"

// timestamp accepts exactly whole-second UTC, quoted or not (plan decision H1).
func (o object) timestamp(key string) time.Time {
	n := o.scalar(key, "a UTC time such as 2026-01-31T18:00:00Z", "!!str", "!!timestamp")
	if n == nil {
		return time.Time{}
	}
	t, err := time.Parse(timeLayout, n.Value)
	if err != nil || t.Format(timeLayout) != n.Value {
		o.d.fail(o.field(key), n, "must be a UTC time such as 2026-01-31T18:00:00Z")
		return time.Time{}
	}
	return t
}

// ParseGrants validates a grants file. Any invalid record rejects the file.
func ParseGrants(data []byte) ([]Grant, error) {
	tree, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	root := d.asObject("", tree, "version", "grants")
	root.require("version", "grants")
	root.integer("version", 0, 1, 1)

	var out []Grant
	if n := root.m["grants"]; n != nil {
		if n.Kind != sequenceNode || len(n.Content) == 0 {
			d.fail("grants", n, "must be a non-empty list")
		} else {
			seen := map[string]bool{}
			for i, item := range n.Content {
				g := d.grant("grants["+strconv.Itoa(i)+"]", item)
				if seen[g.ID] {
					d.fail("grants", item, "contains a duplicate id")
				}
				seen[g.ID] = true
				out = append(out, g)
			}
		}
	}
	if d.err != nil {
		return nil, d.err
	}
	return out, nil
}

func (d *decoder) grant(path string, n *node) Grant {
	o := d.asObject(path, n, "id", "activity", "network", "assets", "cidrs", "ports", "activities",
		"verification_token", "not_before", "not_after", "approved_by", "reference", "document",
		"document_sha256", "connection_sha256", "connection_isolation", "provider_terms_acknowledged", "revoked")
	o.require("id", "activity", "network", "activities", "not_before", "not_after",
		"approved_by", "reference", "document", "document_sha256")
	bad := func(key, msg string) { d.fail(o.field(key), o.m[key], msg) }

	g := Grant{
		ID:                  o.str("id", ""),
		Activity:            o.str("activity", ""),
		Network:             o.str("network", ""),
		CIDRs:               prefixes(d, o.field("cidrs"), o.list("cidrs")),
		Activities:          o.list("activities"),
		VerificationToken:   o.str("verification_token", ""),
		NotBefore:           o.timestamp("not_before"),
		NotAfter:            o.timestamp("not_after"),
		Document:            o.str("document", ""),
		DocumentSHA256:      o.str("document_sha256", ""),
		ConnectionSHA256:    o.str("connection_sha256", ""),
		ConnectionIsolation: o.str("connection_isolation", ""),
		Revoked:             o.boolean("revoked", false),
	}
	rawAssets := o.list("assets")
	switch g.Activity {
	case "cloud":
		g.Assets = validatePatternList(d, o.field("assets"), o.m["assets"], rawAssets, awsAccountID, false)
		if len(g.Assets) == 0 {
			bad("assets", "cloud grant requires at least one 12-digit AWS account ID")
		}
	case "kubernetes":
		g.Assets = validatePatternList(d, o.field("assets"), o.m["assets"], rawAssets, k8sClusterName, true)
		if len(g.Assets) == 0 {
			bad("assets", "kubernetes grant requires at least one cluster name")
		}
	default:
		g.Assets = canonicalNames(d, o.field("assets"), rawAssets)
	}
	if !grantID.MatchString(g.ID) {
		bad("id", "must be 1-64 letters, digits, '.', '_' or '-'")
	}
	allowed, known := grantActivities[g.Activity]
	if !known {
		bad("activity", "must be baseline, active, cloud, or kubernetes")
	}
	validNetwork := g.Network == "private" ||
		(g.Activity == "active" && g.Network == "public") ||
		(g.Activity == "cloud" && g.Network == "provider") ||
		(g.Activity == "kubernetes" && g.Network == "cluster")
	if !validNetwork {
		bad("network", "is not valid for this activity")
	}

	if g.Activity == "cloud" || g.Activity == "kubernetes" {
		if len(g.CIDRs) > 0 {
			bad("cidrs", "must be empty for cloud and kubernetes grants")
		}
	} else {
		if o.m["cidrs"] == nil {
			bad("cidrs", "is required")
		} else if len(g.CIDRs) == 0 {
			bad("cidrs", "must not be empty")
		}
	}
	for _, p := range g.CIDRs {
		if g.Network == "private" && !netaddr.InPrivateRanges(p) {
			bad("cidrs", "a private grant may name private ranges only")
		}
		if g.Network == "public" && netaddr.SpecialUse(p) {
			bad("cidrs", "a public grant may not name private or special-use ranges")
		}
	}

	if len(g.Activities) == 0 {
		bad("activities", "must not be empty")
	}
	for i, a := range g.Activities {
		if !slices.Contains(allowed, a) || slices.Contains(g.Activities[:i], a) {
			bad("activities", "contains an unknown, unsuitable or duplicate value")
		}
	}

	if p := o.m["ports"]; p != nil {
		switch {
		case g.Activity != "active":
			bad("ports", "must be absent for baseline grants")
		case p.Kind != sequenceNode:
			bad("ports", "must be a list of port numbers")
		default:
			for _, item := range p.Content {
				v, err := strconv.ParseUint(item.Value, 10, 16)
				if item.ShortTag() != "!!int" || err != nil || v == 0 || slices.Contains(g.Ports, uint16(v)) {
					bad("ports", "must be distinct numbers from 1 to 65535")
					break
				}
				g.Ports = append(g.Ports, uint16(v))
			}
		}
	}
	if g.Activity == "active" && len(g.Ports) == 0 {
		bad("ports", "is required for active grants")
	}

	activePublic := g.Activity == "active" && g.Network == "public"
	switch {
	case activePublic && !token.MatchString(g.VerificationToken):
		bad("verification_token", "must be 16-128 letters, digits, '_' or '-'")
	case !activePublic && o.m["verification_token"] != nil:
		bad("verification_token", "is only used by active public grants")
	}
	if terms := o.boolean("provider_terms_acknowledged", false); activePublic && !terms {
		bad("provider_terms_acknowledged", "must be true for active public grants")
	}

	longest := 90 * 24 * time.Hour
	if g.Activity == "active" {
		longest = 7 * 24 * time.Hour
	}
	if !g.NotAfter.After(g.NotBefore) || g.NotAfter.Sub(g.NotBefore) > longest {
		bad("not_after", "must be after not_before and within the maximum window")
	}

	for _, key := range []string{"approved_by", "reference"} {
		if v := o.str(key, ""); strings.TrimSpace(v) == "" || len(v) > 256 {
			bad(key, "must be 1 to 256 characters")
		}
	}
	if !isLocalFilePath(g.Document) {
		bad("document", "must be a relative path inside the configuration directory")
	}
	if !sha256Hex.MatchString(g.DocumentSHA256) {
		bad("document_sha256", "must be 64 lowercase hexadecimal characters")
	}
	pinnable := g.Activity == "kubernetes" || g.Activity == "cloud"
	if o.m["connection_sha256"] != nil && (!pinnable || !sha256Hex.MatchString(g.ConnectionSHA256)) {
		bad("connection_sha256", "requires a Kubernetes or cloud grant and 64 lowercase hexadecimal characters")
	}
	switch {
	case o.m["connection_isolation"] == nil:
	case g.ConnectionIsolation == "isolated_worker":
		bad("connection_isolation", "isolated_worker was removed (ADR-0020): replace it with application_only")
	case !pinnable || g.ConnectionSHA256 == "" || !ConnectionIsolationMode(g.ConnectionIsolation):
		bad("connection_isolation", "requires a pinned connection and explicit application_only acknowledgement")
	}
	return g
}

// ConnectionIsolationMode reports whether a grant acknowledges how a pinned
// connection runs: in this process, restricted by application code only.
func ConnectionIsolationMode(mode string) bool { return mode == "application_only" }

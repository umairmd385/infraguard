// Package authz turns a configuration file into one authorized Run and ends it
// when that stops being true (AUTHORIZATION-MODEL, ADR-0006, ADR-0013). It
// performs no network activity and verifies nothing live.
package authz

import (
	"net/netip"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/clusterbind"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/netaddr"
)

// watched is a file whose content the snapshot depends on.
type watched struct {
	path   string
	max    int64
	digest string
	secret bool
}

// snapshot is the immutable content of a run: what was read and what it allows.
// It never leaves this package.
type snapshot struct {
	runID, activity, network, grantID string
	activities, modules               []string
	repositories                      []string
	accounts, clusters, hosts         []string
	domains, excludedDomains          []string
	cidrs, excluded, grantCIDRs       []netip.Prefix
	grantPorts                        []uint16
	verificationToken                 string
	digests                           map[string]string
	files                             []watched
	settings                          config.Config
	clusterBinding                    *clusterbind.Binding
	connectionIsolation               string
	awsBinding                        *clusterbind.AWSBinding
	encryptionKey                     []byte
	exceptions                        findings.ExceptionSet

	notBefore, notAfter time.Time // zero without a grant

	wall0 time.Time
	mono0 time.Duration
}

func (s *snapshot) valid() bool { return s != nil && s.runID != "" }

func within(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s *snapshot) allowsName(name string) bool {
	c, err := hostname.Canonical(name)
	return s.valid() && err == nil && slices.Contains(s.domains, c) && !slices.Contains(s.excludedDomains, c)
}

func (s *snapshot) allowsAddressTarget(a netip.Addr) bool {
	return s.valid() && within(s.cidrs, a.Unmap()) && s.permitsDestination(a)
}

func (s *snapshot) permitsDestination(a netip.Addr) bool {
	a = a.Unmap()
	if !s.valid() || within(s.excluded, a) {
		return false
	}
	switch s.network {
	case "private":
		return netaddr.PrivateDestination(a, s.grantCIDRs)
	case "public", "provider":
		if !netaddr.PublicDestination(a) {
			return false
		}
		if s.activity == "active" {
			return within(s.grantCIDRs, a)
		}
		return true
	}
	return false
}

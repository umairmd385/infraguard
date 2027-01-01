package authz

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/clusterbind"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
)

// Limits of RESOURCE-LIMITS.
const (
	maxGrants   = config.MaxBytes
	maxDocument = 10 << 20
)

func refuse(field, msg string) error {
	return &config.Error{Kind: config.Unauthorized, Field: field, Msg: msg}
}

func fileError(field string, err error) error {
	if errors.Is(err, safefile.ErrUnsupported) {
		return &config.Error{Kind: config.Unsupported, Field: field, Msg: err.Error()}
	}
	return refuse(field, err.Error())
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// afterRead is called after each file is read, and once before the final
// re-check, so that tests can change things at exactly those moments.
var afterRead = func(string) {}

// readBeside safely reads a file named relative to the configuration file's
// directory. Absolute refuses "..", and nothing is cleaned away first.
func readBeside(c *config.Config, field, relative string, max int64) (string, []byte, error) {
	base := c.Source.Path[:strings.LastIndex(c.Source.Path, "/")+1]
	path, err := safefile.Absolute(base + relative)
	if err != nil {
		return "", nil, fileError(field, err)
	}
	data, err := safefile.Read(path, max)
	if err != nil {
		return "", nil, fileError(field, err)
	}
	return path, data, nil
}

// authorize applies the rules to a configuration this package loaded itself.
// It must stay unexported: its input is trusted to match the file.
func authorize(c *config.Config, now time.Time) (*snapshot, error) {
	if c == nil || c.Source.Path == "" || c.Source.Digest == "" {
		return nil, refuse("authorization", "configuration was not loaded from a file")
	}
	a := c.Assessment
	switch {
	case a.Activity == "baseline" && (a.Network == "public" || a.Network == "private"):
	case a.Activity == "passive" && a.Network == "provider":
		if len(c.Passive.Providers) == 0 {
			return nil, refuse("passive.providers", "passive activity requires explicit provider consent")
		}
	case a.Activity == "active" && (a.Network == "public" || a.Network == "private"):
	case a.Activity == "repository" && a.Network == "offline":
		if len(c.Scope.Repositories) == 0 {
			return nil, refuse("scope.repositories", "repository activity requires at least one path")
		}
	case a.Activity == "cloud" && a.Network == "provider":
		if len(c.Scope.Accounts) == 0 {
			return nil, refuse("scope.accounts", "cloud activity requires at least one AWS account ID")
		}
	case a.Activity == "kubernetes" && a.Network == "cluster":
		if len(c.Scope.Clusters) == 0 {
			return nil, refuse("scope.clusters", "kubernetes activity requires at least one cluster name")
		}
	case a.Activity == "host" && a.Network == "local":
		if len(c.Scope.Hosts) == 0 {
			return nil, refuse("scope.hosts", "host activity requires at least one host name")
		}
	default:
		return nil, refuse("authorization", "this build cannot authorize this activity and network")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, refuse("authorization", "cannot create a run identifier")
	}
	s := &snapshot{
		runID: hex.EncodeToString(id[:]), activity: a.Activity, network: a.Network,
		modules:         slices.Clone(a.Modules),
		repositories:    slices.Clone(c.Scope.Repositories),
		accounts:        slices.Clone(c.Scope.Accounts),
		clusters:        slices.Clone(c.Scope.Clusters),
		hosts:           slices.Clone(c.Scope.Hosts),
		excludedDomains: slices.Clone(c.Scope.ExcludeDomains),
		excluded:        slices.Clone(c.Scope.ExcludeCIDRs),
		digests:         map[string]string{"config": c.Source.Digest},
		files:           []watched{{path: c.Source.Path, max: config.MaxBytes, digest: c.Source.Digest}},
		wall0:           now,
		settings:        c.Clone(),
	}
	// Before the branches below, which return early.
	if err := s.loadExceptions(c); err != nil {
		return nil, err
	}
	if err := s.loadEncryptionKey(c); err != nil {
		return nil, err
	}
	if a.Activity == "repository" {
		for _, repoPath := range s.repositories {
			fd, err := safefile.OpenDir(repoPath)
			if err != nil {
				return nil, fileError("scope.repositories", err)
			}
			_ = os.NewFile(uintptr(fd), repoPath).Close()
		}
		return s, nil
	}
	if a.Activity == "host" {
		return s, nil
	}
	if a.Activity == "cloud" || a.Activity == "kubernetes" {
		if err := s.applyGrant(c); err != nil {
			return nil, err
		}
		return s, nil
	}
	// Exclusions win: an excluded name, or a range wholly excluded, is no target.
	for _, name := range c.Scope.Domains {
		if !slices.Contains(s.excludedDomains, name) {
			if a.Activity == "passive" && config.SpecialUseSuffix(name) {
				return nil, refuse("scope.domains", "passive activity refuses special-use suffix domains")
			}
			s.domains = append(s.domains, name)
		}
	}
	for _, p := range c.Scope.CIDRs {
		covered := slices.ContainsFunc(s.excluded, func(x netip.Prefix) bool {
			return x.Bits() <= p.Bits() && x.Contains(p.Addr())
		})
		if !covered {
			s.cidrs = append(s.cidrs, p)
		}
	}
	if len(s.domains)+len(s.cidrs) == 0 {
		return nil, refuse("scope", "nothing remains in scope after exclusions")
	}
	if a.Activity == "passive" && len(s.domains) == 0 {
		return nil, refuse("scope.domains", "passive activity requires at least one non-excluded domain")
	}

	if a.Network == "private" || a.Activity == "active" {
		if err := s.applyGrant(c); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// loadEncryptionKey reads the key a run encrypts its raw files with. A
// configured key that cannot be used refuses the run.
func (s *snapshot) loadEncryptionKey(c *config.Config) error {
	if c.Reporting.KeyVault != "" {
		selected, err := protection.SelectVault(c.Reporting.KeyVault)
		if err != nil {
			return refuse("key vault", "cannot select the active key")
		}
		raw, err := safefile.ReadSecret(selected.KeyFile, 256)
		if err != nil {
			clear(selected.Key)
			return refuse("key vault", "cannot read the selected private key")
		}
		key, err := protection.ParseKey(raw)
		if err != nil || !slices.Equal(key, selected.Key) {
			clear(raw)
			clear(key)
			clear(selected.Key)
			return refuse("key vault", "selected key changed")
		}
		s.encryptionKey = key
		s.files = append(s.files, watched{path: selected.KeyFile, max: 256, digest: digest(raw), secret: true},
			watched{path: selected.StateFile, max: 8192, digest: selected.StateSHA256, secret: true})
		clear(raw)
		clear(selected.Key)
		return nil
	}
	path := c.Reporting.EncryptionKeyFile
	if path == "" {
		return nil
	}
	raw, err := safefile.ReadSecret(path, 256)
	if err != nil {
		return refuse("encryption key", "cannot be read as a private file")
	}
	key, err := protection.ParseKey(raw)
	if err != nil {
		return refuse("encryption key", "must be 64 hexadecimal characters")
	}
	s.encryptionKey = key
	s.files = append(s.files, watched{path: path, max: 256, digest: digest(raw), secret: true})
	return nil
}

func (s *snapshot) applyGrant(c *config.Config) error {
	read := func(field, name, relative string, max int64) ([]byte, error) {
		path, data, err := readBeside(c, field, relative, max)
		if err != nil {
			return nil, err
		}
		s.digests[name] = digest(data)
		s.files = append(s.files, watched{path: path, max: max, digest: s.digests[name]})
		afterRead(name)
		return data, nil
	}

	data, err := read("grants file", "grants", c.Authorization.GrantsFile, maxGrants)
	if err != nil {
		return err
	}
	grants, err := config.ParseGrants(data)
	if err != nil {
		var e *config.Error
		if errors.As(err, &e) {
			return &config.Error{Kind: e.Kind, Field: "grants file: " + e.Field, Line: e.Line, Msg: e.Msg}
		}
		return err
	}
	// Exactly the one selected grant is considered; grants are never merged.
	i := slices.IndexFunc(grants, func(g config.Grant) bool { return g.ID == c.Authorization.GrantID })
	if i < 0 {
		return refuse("authorization.grant_id", "no grant with this id")
	}
	g := grants[i]
	now := s.wall0
	switch {
	case g.Activity != s.activity || g.Network != s.network:
		return refuse("grant", "does not cover this activity and network")
	case g.Revoked:
		return refuse("grant", "is revoked")
	case now.Before(g.NotBefore):
		return refuse("grant", "is not yet valid")
	case !now.Before(g.NotAfter):
		return refuse("grant", "has expired")
	case s.activity == "baseline" && !slices.Contains(g.Activities, "private-baseline"):
		return refuse("grant", "does not allow private-baseline")
	case s.activity == "cloud" && !slices.Contains(g.Activities, "aws-readonly-audit"):
		return refuse("grant", "does not allow aws-readonly-audit")
	case s.activity == "kubernetes" && !slices.Contains(g.Activities, "k8s-readonly-audit"):
		return refuse("grant", "does not allow k8s-readonly-audit")
	case s.activity == "active":
		if len(g.Ports) == 0 || len(g.Ports) > 1024 {
			return refuse("grant", "active grant requires 1 to 1024 ports")
		}
		for _, mod := range s.modules {
			need := activeModuleActivity[mod]
			if need == "" || !slices.Contains(g.Activities, need) {
				return refuse("grant", "does not permit requested active module "+mod)
			}
		}
	}
	for _, name := range s.domains {
		if !slices.Contains(g.Assets, name) {
			return refuse("grant", "does not list every domain in scope")
		}
	}
	for _, acct := range s.accounts {
		if !slices.Contains(g.Assets, acct) {
			return refuse("grant", "does not list every AWS account in scope")
		}
	}
	for _, cl := range s.clusters {
		if !slices.Contains(g.Assets, cl) {
			return refuse("grant", "does not list every Kubernetes cluster in scope")
		}
	}
	for _, p := range s.cidrs {
		inside := slices.ContainsFunc(g.CIDRs, func(x netip.Prefix) bool {
			return x.Bits() <= p.Bits() && x.Contains(p.Addr())
		})
		if !inside {
			return refuse("grant", "does not cover every CIDR in scope with a single range")
		}
	}

	doc, err := read("approval document", "document", g.Document, maxDocument)
	if err != nil {
		return err
	}
	if digest(doc) != g.DocumentSHA256 {
		return refuse("approval document", "digest does not match the grant")
	}

	if path := c.Infra.KubernetesConnectionFile; path != "" {
		if s.activity != "kubernetes" || len(s.clusters) != 1 || g.ConnectionSHA256 == "" || !config.ConnectionIsolationMode(g.ConnectionIsolation) {
			return refuse("connection binding", "requires one cluster, a pinned connection and an connection_isolation: application_only")
		}
		binding, tokenPath, tokenDigest, err := clusterbind.Load(path, g.ConnectionSHA256)
		if err != nil {
			return refuse("connection binding", err.Error())
		}
		s.clusterBinding = &binding
		s.connectionIsolation = g.ConnectionIsolation
		s.files = append(s.files, watched{path: path, max: 128 << 10, digest: g.ConnectionSHA256},
			watched{path: tokenPath, max: 64 << 10, digest: tokenDigest, secret: true})
		s.digests["connection"] = g.ConnectionSHA256
	}
	if path := c.Infra.AWSConnectionFile; path != "" {
		if s.activity != "cloud" || len(s.accounts) != 1 || g.ConnectionSHA256 == "" || !config.ConnectionIsolationMode(g.ConnectionIsolation) {
			return refuse("connection binding", "requires one account, a pinned connection and connection_isolation: application_only")
		}
		binding, secrets, err := clusterbind.LoadAWS(path, g.ConnectionSHA256)
		if err != nil {
			return refuse("connection binding", err.Error())
		}
		if binding.Account != s.accounts[0] {
			return refuse("connection binding", "is for another AWS account than the one in scope")
		}
		s.awsBinding = &binding
		s.files = append(s.files, watched{path: path, max: 128 << 10, digest: g.ConnectionSHA256})
		for _, f := range secrets {
			s.files = append(s.files, watched{path: f.Path, max: 64 << 10, digest: f.Digest, secret: true})
		}
		s.digests["connection"] = g.ConnectionSHA256
	}
	s.grantID = g.ID
	if s.activity == "baseline" {
		s.activities = []string{"private-baseline"}
	} else {
		s.activities = slices.Clone(g.Activities)
	}
	s.grantPorts = slices.Clone(g.Ports)
	s.verificationToken = g.VerificationToken
	s.grantCIDRs = slices.Clone(g.CIDRs)
	s.notBefore, s.notAfter = g.NotBefore.In(time.UTC), g.NotAfter.In(time.UTC)
	return nil
}

var activeModuleActivity = map[string]string{
	"port-scan":         "port-scan-tcp-connect",
	"service-detection": "service-detection",
	"vuln-check":        "vuln-check-reviewed",
	"web-passive":       "web-passive-scan",
}

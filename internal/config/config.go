// Package config loads and validates the configuration of
// CONFIG-SPECIFICATION version 1. It performs no network activity.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/netaddr"
	"github.com/umairmd385/infraguard/internal/safefile"
)

// Config is a validated configuration with defaults applied.
type Config struct {
	Version       int
	Project       Project
	Scope         Scope
	Assessment    Assessment
	Passive       Passive
	Infra         Infra
	Resolver      netip.AddrPort // zero: use the system resolver (M1-C)
	Authorization Authorization
	Policy        Policy
	Reporting     Reporting
	ShodanKeyEnv  string
	Source        Source // set by Load only
}

// Clone returns a copy that shares no memory with c.
func (c *Config) Clone() Config {
	if c == nil {
		return Config{}
	}
	out := *c
	out.Scope.Domains = slices.Clone(c.Scope.Domains)
	out.Scope.ExcludeDomains = slices.Clone(c.Scope.ExcludeDomains)
	out.Scope.Repositories = slices.Clone(c.Scope.Repositories)
	out.Scope.Accounts = slices.Clone(c.Scope.Accounts)
	out.Scope.Clusters = slices.Clone(c.Scope.Clusters)
	out.Scope.Hosts = slices.Clone(c.Scope.Hosts)
	out.Scope.CIDRs = slices.Clone(c.Scope.CIDRs)
	out.Scope.ExcludeCIDRs = slices.Clone(c.Scope.ExcludeCIDRs)
	if c.Scope.DKIMSelectors != nil {
		out.Scope.DKIMSelectors = make(map[string][]string, len(c.Scope.DKIMSelectors))
		for name, selectors := range c.Scope.DKIMSelectors {
			out.Scope.DKIMSelectors[name] = slices.Clone(selectors)
		}
	}
	out.Assessment.Modules = slices.Clone(c.Assessment.Modules)
	out.Passive.Providers = slices.Clone(c.Passive.Providers)
	out.Reporting.Formats = slices.Clone(c.Reporting.Formats)
	return out
}

// Source identifies the file a Config was read from.
type Source struct{ Path, Digest string }

// Project identifies the audit.
type Project struct{ Name, Environment string }

// Scope is the declared scope in canonical form.
type Scope struct {
	Domains, ExcludeDomains, Repositories []string
	Accounts, Clusters, Hosts             []string
	CIDRs, ExcludeCIDRs                   []netip.Prefix
	DKIMSelectors                         map[string][]string
}

// Assessment selects the activity and its limits.
type Assessment struct {
	Activity, Network                     string
	Modules                               []string
	Concurrency                           int
	TCPPerSecond, PerTargetTCPPerSecond   int
	HTTPPerSecond, PerTargetHTTPPerSecond int
	DNSPerSecond                          int
	OperationTimeout, RunTimeout          time.Duration
	CheckTimeout, DNSTimeout              time.Duration
	Retries, DNSRetries, MaxTargets       int
}

// Passive configures passive discovery providers (M3).
type Passive struct{ Providers []string }

// Infra configures offline posture snapshot ingestion for M7–M9.
type Infra struct {
	SnapshotFile             string
	KubernetesConnectionFile string
	AWSConnectionFile        string
	MaxSnapshotAge           time.Duration
}

// Authorization names a grant. Verification arrives at M1-B.
type Authorization struct{ GrantsFile, GrantID string }

// Policy is the CI policy (ADR-0008).
type Policy struct {
	FailOn, FailOnMinConfidence string
	MinConclusiveRatio          float64
	ExceptionsFile              string // relative to the configuration directory
}

// Reporting selects report output.
type Reporting struct {
	OutputDirectory string
	// EncryptionKeyFile holds the key a run encrypts its input and evidence
	// with; empty keeps them in plaintext.
	EncryptionKeyFile string
	// KeyVault selects a persistent private key vault for new runs.
	KeyVault     string
	Confidential bool
	Formats      []string
}

var (
	projectName     = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	envName         = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	selector        = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	awsAccountID    = regexp.MustCompile(`^[0-9]{12}$`)
	k8sClusterName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	hostNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,253}$`)

	// CAPABILITY-MATRIX: valid activity and network pairs.
	combinations = map[string][]string{
		"passive":    {"provider"},
		"baseline":   {"public", "private"},
		"active":     {"public", "private"},
		"repository": {"offline"},
		"cloud":      {"provider"},
		"kubernetes": {"cluster"},
		"host":       {"local"},
	}
	baselineModules  = []string{"dns", "email", "tls", "http"}
	passiveModules   = []string{"discovery"}
	activeModules    = []string{"port-scan", "service-detection", "vuln-check", "web-passive"}
	repoModules      = []string{"repo-secrets"}
	cloudModules     = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}
	k8sModules       = []string{"k8s-workloads", "k8s-rbac", "k8s-network"}
	hostModules      = []string{"docker-daemon", "host-sysctl", "host-ssh"}
	passiveProviders = []string{"subfinder", "amass", "shodan", "censys"}
)

// SpecialUseSuffix reports whether canonical name uses a special-use internal
// suffix (.local, .internal, .home.arpa) that must never be disclosed to
// external passive providers (CAPABILITY-MATRIX, R04).
func SpecialUseSuffix(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name == "local" || name == "internal" || name == "home.arpa" ||
		strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".internal") ||
		strings.HasSuffix(name, ".home.arpa")
}

// Load reads path safely, parses it and checks the paths it names.
func Load(path string) (*Config, error) {
	data, err := safefile.Read(path, MaxBytes)
	if err != nil {
		kind := Invalid
		if errors.Is(err, safefile.ErrUnsupported) {
			kind = Unsupported
		}
		return nil, &Error{Kind: kind, Field: "config file", Msg: err.Error()}
	}
	c, err := Parse(data)
	if err != nil {
		// A grant requirement is reported only for an otherwise valid file.
		return nil, err
	}
	out, err := outputDirectory(path, c.Reporting.OutputDirectory)
	if err == nil {
		err = safefile.CheckOutputPath(out)
	}
	if err != nil {
		return nil, invalid("reporting.output_directory", 0, err.Error())
	}
	c.Reporting.OutputDirectory = out
	if vault := c.Reporting.KeyVault; vault != "" {
		resolved, err := outputDirectory(path, vault)
		if err != nil || resolved == out || strings.HasPrefix(resolved, out+"/") || strings.HasPrefix(out, resolved+"/") {
			return nil, invalid("reporting.key_vault", 0, "key vault must be separate from the report directory")
		}
		c.Reporting.KeyVault = resolved
	}
	if key := c.Reporting.EncryptionKeyFile; key != "" {
		resolved, err := outputDirectory(path, key)
		if err != nil {
			return nil, invalid("reporting.encryption_key_file", 0, "encryption key: "+err.Error())
		}
		// A key kept with what it encrypts protects nothing.
		if strings.HasPrefix(resolved, out+"/") {
			return nil, invalid("reporting.encryption_key_file", 0, "encryption key must not be inside the report directory")
		}
		c.Reporting.EncryptionKeyFile = resolved
	}
	for i, rp := range c.Scope.Repositories {
		resolved, err := outputDirectory(path, rp)
		if err != nil {
			return nil, invalid("scope.repositories", 0, err.Error())
		}
		c.Scope.Repositories[i] = resolved
	}
	if c.Infra.SnapshotFile != "" {
		resolved, err := outputDirectory(path, c.Infra.SnapshotFile)
		if err != nil {
			return nil, invalid("infra.snapshot_file", 0, err.Error())
		}
		c.Infra.SnapshotFile = resolved
	}
	if c.Infra.KubernetesConnectionFile != "" {
		resolved, err := outputDirectory(path, c.Infra.KubernetesConnectionFile)
		if err != nil {
			return nil, invalid("infra.kubernetes_connection_file", 0, err.Error())
		}
		c.Infra.KubernetesConnectionFile = resolved
	}
	if c.Infra.AWSConnectionFile != "" {
		resolved, err := outputDirectory(path, c.Infra.AWSConnectionFile)
		if err != nil {
			return nil, invalid("infra.aws_connection_file", 0, err.Error())
		}
		c.Infra.AWSConnectionFile = resolved
	}
	abs, err := safefile.Absolute(path)
	if err != nil {
		return nil, &Error{Kind: Invalid, Field: "config file", Msg: err.Error()}
	}
	sum := sha256.Sum256(data)
	c.Source = Source{Path: abs, Digest: hex.EncodeToString(sum[:])}
	return c, nil
}

// outputDirectory resolves out against the configuration file's directory
// without removing any component (filepath.Join and Dir would).
func outputDirectory(configPath, out string) (string, error) {
	// Refuse ".." in the operator's own value before it is combined.
	if filepath.IsAbs(out) {
		return safefile.Absolute(out)
	}
	abs, err := safefile.Absolute(configPath)
	if err != nil {
		return "", err
	}
	return safefile.Absolute(abs[:strings.LastIndex(abs, "/")+1] + out)
}

// Parse validates a configuration document.
func Parse(data []byte) (*Config, error) {
	tree, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	c := &Config{}
	root := d.asObject("", tree, "version", "project", "scope", "assessment", "dns",
		"passive", "infra", "authorization", "policy", "reporting", "secrets")
	root.require("version", "project", "scope", "assessment")
	c.Version = root.integer("version", 0, 1, 1)

	project := root.child("project", "name", "environment")
	project.require("name", "environment")
	c.Project.Name = project.str("name", "")
	c.Project.Environment = project.str("environment", "")
	if !projectName.MatchString(c.Project.Name) {
		d.fail("project.name", nil, "must match [a-z0-9-]{1,64}")
	}
	if e := c.Project.Environment; strings.TrimSpace(e) == "" || len(e) > 64 {
		d.fail("project.environment", nil, "must be 1 to 64 characters")
	}

	c.assessment(d, root)
	c.scope(d, root)
	c.settings(d, root)
	grantErr := c.authorization(d, root)

	if d.err != nil {
		return nil, d.err
	}
	if grantErr != nil {
		return nil, grantErr
	}
	return c, nil
}

func (c *Config) assessment(d *decoder, root object) {
	o := root.child("assessment", "activity", "network", "modules", "concurrency",
		"tcp_per_second", "per_target_tcp_per_second", "http_per_second",
		"per_target_http_per_second", "dns_per_second", "operation_timeout", "run_timeout",
		"check_timeout", "dns_timeout", "retries", "dns_retries", "max_targets", "follow_redirects")
	o.require("activity", "network", "modules")
	a := &c.Assessment
	a.Activity = o.str("activity", "")
	a.Network = o.str("network", "")
	a.Modules = o.list("modules")

	networks, known := combinations[a.Activity]
	switch {
	case !known:
		d.fail("assessment.activity", o.m["activity"], "is not an accepted value")
	case !slices.Contains(networks, a.Network):
		d.fail("assessment.network", o.m["network"], "is not valid for this activity")
	}
	allowedMods := baselineModules
	switch a.Activity {
	case "passive":
		allowedMods = passiveModules
	case "active":
		allowedMods = activeModules
	case "repository":
		allowedMods = repoModules
	case "cloud":
		allowedMods = cloudModules
	case "kubernetes":
		allowedMods = k8sModules
	case "host":
		allowedMods = hostModules
	}
	if len(a.Modules) == 0 {
		d.fail("assessment.modules", o.m["modules"], "must list at least one module")
	}
	seen := map[string]bool{}
	for _, m := range a.Modules {
		if !slices.Contains(allowedMods, m) {
			d.fail("assessment.modules", o.m["modules"], "contains an unknown module")
		} else if seen[m] {
			d.fail("assessment.modules", o.m["modules"], "contains a duplicate")
		}
		seen[m] = true
	}

	a.Concurrency = o.integer("concurrency", 2, 1, 10)
	a.TCPPerSecond = o.integer("tcp_per_second", 2, 1, 20)
	a.PerTargetTCPPerSecond = o.integer("per_target_tcp_per_second", 1, 1, 5)
	a.HTTPPerSecond = o.integer("http_per_second", 2, 1, 20)
	a.PerTargetHTTPPerSecond = o.integer("per_target_http_per_second", 1, 1, 5)
	a.DNSPerSecond = o.integer("dns_per_second", 5, 1, 20)
	a.OperationTimeout = o.duration("operation_timeout", 10*time.Second, time.Minute)
	a.RunTimeout = o.duration("run_timeout", 15*time.Minute, 4*time.Hour)
	a.CheckTimeout = o.duration("check_timeout", 30*time.Second, 2*time.Minute)
	a.DNSTimeout = o.duration("dns_timeout", 3*time.Second, 10*time.Second)
	a.Retries = o.integer("retries", 0, 0, 1)
	a.DNSRetries = o.integer("dns_retries", 1, 0, 1)
	a.MaxTargets = o.integer("max_targets", 100, 1, 1000)
	if o.boolean("follow_redirects", false) {
		d.fail("assessment.follow_redirects", o.m["follow_redirects"], "is not available in this build")
	}
}

func validatePatternList(d *decoder, field string, nd *node, in []string, re *regexp.Regexp, lower bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		val := strings.TrimSpace(s)
		if lower {
			val = strings.ToLower(val)
		}
		switch {
		case !re.MatchString(val):
			d.fail(field, nd, "contains an invalid entry")
		case seen[val]:
			d.fail(field, nd, "contains a duplicate")
		default:
			seen[val] = true
			out = append(out, val)
		}
	}
	return out
}

func (c *Config) scopedPatternList(d *decoder, o object, key, activity string, re *regexp.Regexp, mixed, lower bool) []string {
	items := o.list(key)
	if len(items) > 0 && c.Assessment.Activity != activity {
		d.fail(o.field(key), o.m[key], "is only allowed for "+activity+" activity")
		return nil
	}
	if c.Assessment.Activity != activity {
		return nil
	}
	if len(items) == 0 {
		d.fail(o.field(key), o.m[key], activity+" activity requires at least one entry")
		return nil
	}
	if mixed {
		d.fail("scope", o.m[key], activity+" activity accepts only scope."+key)
	}
	return validatePatternList(d, o.field(key), o.m[key], items, re, lower)
}

func canonicalNames(d *decoder, field string, in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		name, err := hostname.Canonical(s)
		switch {
		case err != nil:
			d.fail(field, nil, "contains a name that is not a valid hostname")
		case seen[name]:
			d.fail(field, nil, "contains a duplicate")
		default:
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func prefixes(d *decoder, field string, in []string) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil || p.Addr().Is4In6():
			d.fail(field, nil, "contains an entry that is not a CIDR")
		case p != p.Masked():
			d.fail(field, nil, "contains a CIDR with host bits set")
		case seen[p]:
			d.fail(field, nil, "contains a duplicate")
		default:
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) scope(d *decoder, root object) {
	o := root.child("scope", "domains", "cidrs", "exclude_domains", "exclude_cidrs",
		"repositories", "accounts", "clusters", "hosts", "dkim_selectors")
	s := &c.Scope
	s.Domains = canonicalNames(d, "scope.domains", o.list("domains"))
	s.ExcludeDomains = canonicalNames(d, "scope.exclude_domains", o.list("exclude_domains"))
	s.CIDRs = prefixes(d, "scope.cidrs", o.list("cidrs"))
	s.ExcludeCIDRs = prefixes(d, "scope.exclude_cidrs", o.list("exclude_cidrs"))
	repos := o.list("repositories")
	if len(repos) > 0 && c.Assessment.Activity != "repository" {
		d.fail("scope.repositories", o.m["repositories"], "is only allowed for repository activity")
	} else if c.Assessment.Activity == "repository" {
		if len(repos) == 0 {
			d.fail("scope.repositories", o.m["repositories"], "repository activity requires at least one path")
		}
		seenRepo := map[string]bool{}
		for _, r := range repos {
			if r == "" || strings.ContainsRune(r, 0) || slices.Contains(strings.Split(r, "/"), "..") || seenRepo[r] {
				d.fail("scope.repositories", o.m["repositories"], "contains an invalid or duplicate repository path")
				break
			}
			seenRepo[r] = true
			s.Repositories = append(s.Repositories, r)
		}
		if len(s.Domains)+len(s.CIDRs) > 0 {
			d.fail("scope", o.m["domains"], "repository activity accepts only scope.repositories")
		}
	}
	s.Accounts = c.scopedPatternList(d, o, "accounts", "cloud", awsAccountID, len(s.Domains)+len(s.CIDRs)+len(s.Repositories) > 0, false)
	s.Clusters = c.scopedPatternList(d, o, "clusters", "kubernetes", k8sClusterName, len(s.Domains)+len(s.CIDRs)+len(s.Repositories)+len(s.Accounts) > 0, true)
	s.Hosts = c.scopedPatternList(d, o, "hosts", "host", hostNamePattern, len(s.Domains)+len(s.CIDRs)+len(s.Repositories)+len(s.Accounts)+len(s.Clusters) > 0, true)
	for _, name := range s.ExcludeDomains {
		if slices.Contains(s.Domains, name) {
			d.fail("scope.exclude_domains", nil, "an item is both included and excluded")
		}
	}
	for _, p := range s.ExcludeCIDRs {
		if slices.Contains(s.CIDRs, p) {
			d.fail("scope.exclude_cidrs", nil, "an item is both included and excluded")
		}
	}
	if len(s.Domains)+len(s.CIDRs)+len(s.Repositories)+len(s.Accounts)+len(s.Clusters)+len(s.Hosts) == 0 {
		d.fail("scope", o.m["domains"], "needs at least one domain, CIDR, repository, account, cluster, or host")
	}
	if c.Assessment.Activity == "passive" {
		if len(s.Domains) == 0 {
			d.fail("scope.domains", o.m["domains"], "passive activity requires at least one domain")
		}
		for _, dom := range s.Domains {
			if SpecialUseSuffix(dom) {
				d.fail("scope.domains", o.m["domains"], "passive activity refuses special-use suffix domains")
				break
			}
		}
	}

	// Targets are names plus the addresses covered by CIDRs (design gap G5).
	// Each step is bounded, so the sum cannot overflow.
	limit := c.Assessment.MaxTargets
	targets := len(s.Domains) + len(s.Repositories) + len(s.Accounts) + len(s.Clusters) + len(s.Hosts)
	for _, p := range s.CIDRs {
		hostBits := p.Addr().BitLen() - p.Bits()
		private := netaddr.InPrivateRanges(p)
		if !private && hostBits > 8 {
			d.fail("scope.cidrs", nil, "a public range may be no larger than /24 or /120")
		}
		if hostBits > 20 {
			targets = limit + 1
		} else if targets <= limit {
			targets += 1 << hostBits
		}
	}
	if targets > limit {
		d.fail("scope", nil, "has more targets than assessment.max_targets")
	}

	if n := o.m["dkim_selectors"]; n != nil {
		c.dkim(d, o)
	}
}

func (c *Config) dkim(d *decoder, scope object) {
	const field = "scope.dkim_selectors"
	n := scope.m["dkim_selectors"]
	keys := []string{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		keys = append(keys, n.Content[i].Value)
	}
	o := d.asObject(field, n, keys...)
	c.Scope.DKIMSelectors = map[string][]string{}
	for _, key := range keys {
		name, err := hostname.Canonical(key)
		if err != nil || !slices.Contains(c.Scope.Domains, name) {
			d.fail(field, o.m[key], "keys must be domains listed in scope.domains")
			continue
		}
		if _, dup := c.Scope.DKIMSelectors[name]; dup {
			d.fail(field, o.m[key], "contains a duplicate")
		}
		list := d.list(field, o.m[key])
		distinct := map[string]bool{}
		for _, s := range list {
			if !selector.MatchString(s) {
				d.fail(field, o.m[key], "contains an invalid selector")
			}
			distinct[strings.ToLower(s)] = true
		}
		// The check asks no more than this, so the rest would pass unexamined.
		if len(distinct) > findings.MaxObservations {
			d.fail(field, o.m[key], "has more selectors for one domain than a run can check (16)")
		}
		c.Scope.DKIMSelectors[name] = list
	}
}

func (c *Config) settings(d *decoder, root object) {
	dns := root.child("dns", "resolver")
	if v := dns.str("resolver", ""); v != "" {
		ap, err := netaddr.ParseResolver(v)
		if err != nil {
			d.fail("dns.resolver", dns.m["resolver"], err.Error())
		}
		c.Resolver = ap
	}

	passive := root.child("passive", "providers")
	providers := passive.list("providers")
	if c.Assessment.Activity != "passive" {
		if len(providers) > 0 {
			d.fail("passive.providers", passive.m["providers"], "must be empty unless the activity is passive")
		}
	} else {
		if len(providers) == 0 {
			d.fail("passive.providers", passive.m["providers"], "must list at least one provider for passive activity")
		}
		seenProv := map[string]bool{}
		for _, p := range providers {
			if !slices.Contains(passiveProviders, p) {
				d.fail("passive.providers", passive.m["providers"], "contains an unknown provider")
			} else if seenProv[p] {
				d.fail("passive.providers", passive.m["providers"], "contains a duplicate provider")
			}
			seenProv[p] = true
		}
		c.Passive.Providers = providers
	}

	infra := root.child("infra", "snapshot_file", "max_snapshot_age", "kubernetes_connection_file", "aws_connection_file")
	snap := infra.str("snapshot_file", "")
	connection := infra.str("kubernetes_connection_file", "")
	if connection != "" {
		if c.Assessment.Activity != "kubernetes" || snap != "" || !isLocalFilePath(connection) {
			d.fail("infra.kubernetes_connection_file", infra.m["kubernetes_connection_file"], "requires kubernetes activity, no snapshot_file, and a relative path")
		}
		c.Infra.KubernetesConnectionFile = connection
	}
	if aws := infra.str("aws_connection_file", ""); aws != "" {
		if c.Assessment.Activity != "cloud" || snap != "" || !isLocalFilePath(aws) {
			d.fail("infra.aws_connection_file", infra.m["aws_connection_file"], "requires cloud activity, no snapshot_file, and a relative path")
		}
		c.Infra.AWSConnectionFile = aws
	}
	maxAge := infra.duration("max_snapshot_age", 0, 720*time.Hour)
	isInfraActivity := c.Assessment.Activity == "cloud" || c.Assessment.Activity == "kubernetes" || c.Assessment.Activity == "host"
	if snap != "" {
		if !isInfraActivity {
			d.fail("infra.snapshot_file", infra.m["snapshot_file"], "is only allowed for cloud, kubernetes, or host activity")
		} else if !isLocalFilePath(snap) {
			d.fail("infra.snapshot_file", infra.m["snapshot_file"], "must be a relative path inside the configuration directory")
		}
		c.Infra.SnapshotFile = snap
	}
	if maxAge > 0 {
		if !isInfraActivity {
			d.fail("infra.max_snapshot_age", infra.m["max_snapshot_age"], "is only allowed for cloud, kubernetes, or host activity")
		}
		c.Infra.MaxSnapshotAge = maxAge
	}

	policy := root.child("policy", "fail_on", "fail_on_min_confidence",
		"min_conclusive_ratio", "additional_mandatory_checks", "exceptions_file")
	c.Policy.FailOn = policy.enum("fail_on", "high", "info", "low", "medium", "high", "critical", "never")
	c.Policy.FailOnMinConfidence = policy.enum("fail_on_min_confidence", "medium", "low", "medium", "high")
	c.Policy.MinConclusiveRatio = policy.ratio("min_conclusive_ratio", 0.8)
	if c.Policy.FailOn == "" || c.Policy.FailOnMinConfidence == "" {
		d.fail("policy", nil, "values must not be empty")
	}
	if n := policy.m["exceptions_file"]; n != nil {
		c.Policy.ExceptionsFile = policy.str("exceptions_file", "")
		if !isLocalFilePath(c.Policy.ExceptionsFile) {
			d.fail("policy.exceptions_file", n, "must be a relative path inside the configuration directory")
		}
	}
	if len(policy.list("additional_mandatory_checks")) > 0 {
		d.fail("policy.additional_mandatory_checks", policy.m["additional_mandatory_checks"], "names no check known to this build")
	}

	reporting := root.child("reporting", "output_directory", "formats", "encryption_key_file", "key_vault", "confidential")
	c.Reporting.Confidential = reporting.boolean("confidential", false)
	c.Reporting.OutputDirectory = reporting.str("output_directory", "./reports")
	if c.Reporting.OutputDirectory == "" {
		d.fail("reporting.output_directory", reporting.m["output_directory"], "must not be empty")
	}
	if key := reporting.str("encryption_key_file", ""); key != "" {
		if !isLocalFilePath(key) {
			d.fail("reporting.encryption_key_file", reporting.m["encryption_key_file"], "encryption key must be a relative path inside the configuration directory")
		}
		c.Reporting.EncryptionKeyFile = key
	}
	if vault := reporting.str("key_vault", ""); vault != "" {
		if !isLocalFilePath(vault) {
			d.fail("reporting.key_vault", reporting.m["key_vault"], "key vault must be a relative path inside the configuration directory")
		}
		c.Reporting.KeyVault = vault
	}
	if c.Reporting.KeyVault != "" && c.Reporting.EncryptionKeyFile != "" {
		d.fail("reporting.key_vault", reporting.m["key_vault"], "choose key_vault or encryption_key_file")
	}
	if c.Reporting.Confidential && c.Reporting.EncryptionKeyFile == "" && c.Reporting.KeyVault == "" {
		d.fail("reporting.confidential", reporting.m["confidential"], "confidential reporting requires an encryption key")
	}
	if c.Reporting.Confidential && c.Assessment.Activity == "passive" {
		d.fail("reporting.confidential", reporting.m["confidential"], "confidential reporting does not support the plaintext discovery inventory")
	}
	c.Reporting.Formats = []string{"json"}
	if reporting.m["formats"] != nil {
		formats := reporting.list("formats")
		seenFmt := map[string]bool{}
		hasJSON := false
		for _, f := range formats {
			if (f != "json" && f != "html") || seenFmt[f] {
				d.fail("reporting.formats", reporting.m["formats"], "must be unique entries from [json, html]")
				break
			}
			seenFmt[f] = true
			if f == "json" {
				hasJSON = true
			}
		}
		if len(formats) == 0 || !hasJSON {
			d.fail("reporting.formats", reporting.m["formats"], "must include json (and optionally html)")
		}
		c.Reporting.Formats = formats
	}
	if c.Reporting.Confidential && slices.Contains(c.Reporting.Formats, "html") {
		d.fail("reporting.formats", reporting.m["formats"], "confidential reporting cannot write plaintext HTML")
	}

	secrets := root.child("secrets", "shodan_api_key_env")
	c.ShodanKeyEnv = secrets.str("shodan_api_key_env", "")
	if v := c.ShodanKeyEnv; v != "" && !envName.MatchString(v) {
		d.fail("secrets.shodan_api_key_env", secrets.m["shodan_api_key_env"], "must be the name of an environment variable")
	}
}

// authorization checks that a grant is named exactly when one is needed.
// Naming a grant authorizes nothing: package authz verifies it.
func (c *Config) authorization(d *decoder, root object) *Error {
	o := root.child("authorization", "grants_file", "grant_id")
	a := &c.Authorization
	a.GrantsFile = o.str("grants_file", "")
	a.GrantID = o.str("grant_id", "")
	if (a.GrantsFile == "") != (a.GrantID == "") {
		d.fail("authorization", nil, "grants_file and grant_id are required together")
	}
	if a.GrantsFile != "" && !isLocalFilePath(a.GrantsFile) {
		d.fail("authorization.grants_file", o.m["grants_file"], "must be inside the configuration directory")
	}
	needsGrant := c.Assessment.Network == "private" || c.Assessment.Activity == "active" ||
		c.Assessment.Activity == "cloud" || c.Assessment.Activity == "kubernetes"
	switch {
	case !needsGrant && a.GrantsFile != "":
		d.fail("authorization", nil, "must be empty for this activity and network")
	case needsGrant && a.GrantsFile == "":
		return &Error{Kind: Unauthorized, Field: "authorization", Msg: "a grant is required for this network"}
	}
	return nil
}

// isLocalFilePath reports whether p is a relative, non-directory-only path
// inside the configuration directory.
func isLocalFilePath(p string) bool {
	if !filepath.IsLocal(p) || slices.Contains(strings.Split(p, "/"), "..") {
		return false
	}
	return p != "." && !strings.HasSuffix(p, "/") && !strings.HasSuffix(p, "/.")
}

// Package bootstrap creates a new assessment workspace for `infraguard init`.
// It works offline and runs nothing: it validates what the operator asked for,
// writes configuration, grants, the collectors and a script, and never
// overwrites a file or changes an existing directory.
package bootstrap

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/umairmd385/infraguard/internal/active"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/netaddr"
	"github.com/umairmd385/infraguard/internal/store"
	infrascripts "github.com/umairmd385/infraguard/scripts/infra"
)

// Why an init was refused. Match with errors.Is.
var (
	ErrInput    = errors.New("invalid input")
	ErrApproval = errors.New("approval required")
	ErrHost     = errors.New("this location cannot hold a workspace")
)

type refusal struct {
	kind error
	msg  string
}

func (r refusal) Error() string        { return r.msg }
func (r refusal) Is(target error) bool { return target == r.kind }

func refuse(kind error, format string, args ...any) error {
	return refusal{kind, fmt.Sprintf(format, args...)}
}

// Approval is a human decision recorded outside InfraGuard.
type Approval struct {
	Document, ApprovedBy, Reference string
	ValidDays                       int
}

// Options is what the operator asked for.
type Options struct {
	Dir, Project, Environment string
	Domains                   []string // host and mail checks
	WebDomains                []string // host checks without the email module
	PrivateDomains, CIDRs     []string // private network, with the ranges they resolve to
	Cluster, Account, Host    string
	ScanDomain                string   // web server to scan; CIDRs then hold its addresses
	ScanPorts                 []string // HTTPS ports to scan; none means 443
	ProviderTerms             bool     // the operator's statement, needed for public addresses
	Docker                    bool     // include the Docker daemon checks
	Resolver                  string
	Approval                  Approval
	Binary                    string // what run.sh calls by default
}

// Result describes what was written.
type Result struct {
	Dir     string
	Configs []string // relative to Dir
	Files   []string // every file written, relative to Dir
	Created []string // directories that did not exist before
	Hints   []string
	Expires time.Time // zero without a grant
	// The DNS TXT record to publish before a public scan.
	DNSName, DNSValue string
}

type file struct {
	path string
	data []byte
	mode fs.FileMode
}

var (
	clusterName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	hostName    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,253}$`)
	accountID   = regexp.MustCompile(`^[0-9]{12}$`)
	eksARN      = regexp.MustCompile(`^arn:aws[a-z-]*:eks:[a-z0-9-]+:[0-9]{12}:cluster/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$`)
	projectName = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	unsafeName  = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	nonProject  = regexp.MustCompile(`[^a-z0-9]+`)
)

const (
	maxDocument  = 10 << 20
	maxValidDays = 90
	maxTargets   = 1000
	// defaultTargets is what config allows without assessment.max_targets.
	defaultTargets = 100

	// What a scan needs to finish: see README and LIMITATIONS.
	scanRate      = 5
	scanTimeout   = 2 * time.Minute
	maxScanDays   = 7 // the longest an active grant may last
	httpPortPlain = 80
	httpPortAlt   = 8080
)

// Create validates o completely, then writes the workspace.
func Create(o Options, now time.Time) (Result, error) {
	res, files, dirs, err := plan(o, now)
	if err != nil {
		return Result{}, err
	}
	if res.Created, err = write(res.Dir, dirs, files); err != nil {
		return Result{}, err
	}
	return res, nil
}

// Remove deletes the files of a workspace that turned out not to validate, and
// the directories that were created for it if nothing else is in them.
func Remove(r Result) {
	for _, name := range r.Files {
		_ = os.Remove(filepath.Join(r.Dir, name))
	}
	removeEmpty(r.Created)
}

func removeEmpty(dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i]) // fails, harmlessly, on a directory with content
	}
}

func plan(o Options, now time.Time) (Result, []file, []string, error) {
	var res Result
	fail := func(err error) (Result, []file, []string, error) { return Result{}, nil, nil, err }

	dir, err := filepath.Abs(o.Dir)
	if err != nil || o.Dir == "" {
		return fail(refuse(ErrInput, "--dir is required"))
	}
	if strings.ContainsAny(dir, ",\n") {
		return fail(refuse(ErrInput, "--dir may not contain a comma or a newline"))
	}
	res.Dir = dir
	if o.Project == "" {
		o.Project = defaultProject(dir)
	}
	if o.Environment == "" {
		o.Environment = "staging"
	}

	if !projectName.MatchString(o.Project) {
		return fail(refuse(ErrInput, "--project must be 1 to 64 lower case letters, digits or '-'"))
	}
	if strings.TrimSpace(o.Environment) == "" || len(o.Environment) > 64 {
		return fail(refuse(ErrInput, "--environment must be 1 to 64 characters"))
	}

	seen := map[string]bool{}
	names := func(in []string) ([]string, error) {
		var out []string
		for _, d := range in {
			if d = strings.TrimSpace(d); d == "" {
				continue
			}
			if strings.Contains(d, "*") {
				return nil, refuse(ErrInput, "%q is a wildcard; list each host name you want assessed", d)
			}
			c, err := hostname.Canonical(d)
			if err != nil {
				return nil, refuse(ErrInput, "%q is not a valid domain name", d)
			}
			if slices.Contains(out, c) {
				continue
			}
			if seen[c] {
				return nil, refuse(ErrInput, "%s is listed under more than one of --domain, --web-domain and --private-domain", c)
			}
			seen[c] = true
			out = append(out, c)
		}
		return out, nil
	}
	domains, err := names(o.Domains)
	if err != nil {
		return fail(err)
	}
	web, err := names(o.WebDomains)
	if err != nil {
		return fail(err)
	}
	private, err := names(o.PrivateDomains)
	if err != nil {
		return fail(err)
	}
	var scan scanTarget
	var cidrs []string
	if o.ScanDomain != "" {
		if len(private) > 0 {
			return fail(refuse(ErrInput, "--scan-domain cannot be combined with --private-domain: --cidr would not say which it is for. Give each its own --dir"))
		}
		if scan, err = parseScan(o); err != nil {
			return fail(err)
		}
	} else {
		if len(o.ScanPorts) > 0 || o.ProviderTerms {
			return fail(refuse(ErrInput, "--scan-port and --provider-terms-acknowledged go with --scan-domain"))
		}
		for _, c := range o.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil || p != p.Masked() || !netaddr.InPrivateRanges(p) {
				return fail(refuse(ErrInput, "--cidr %q must be a private range written as its network address, such as 10.20.0.0/16", c))
			}
			cidrs = append(cidrs, p.String())
		}
		if len(private) > 0 != (len(cidrs) > 0) {
			return fail(refuse(ErrInput, "--private-domain and --cidr go together: the names to assess and the private ranges they resolve to"))
		}
	}
	for _, g := range []struct {
		flag  string
		count int
	}{{"--domain", len(domains)}, {"--web-domain", len(web)}} {
		if g.count > maxTargets {
			return fail(refuse(ErrInput, "%s lists %d hosts; one assessment takes at most %d, so split them across several workspaces", g.flag, g.count, maxTargets))
		}
	}
	// Every address of a range counts as a target (assessment.max_targets).
	targets := len(private)
	for _, c := range cidrs {
		p := netip.MustParsePrefix(c)
		if bits := p.Addr().BitLen() - p.Bits(); bits > 10 {
			targets = maxTargets + 1
		} else {
			targets += 1 << bits
		}
	}
	if targets > maxTargets {
		return fail(refuse(ErrInput, "the --cidr ranges and private names add up to more than %d addresses; give narrower ranges", maxTargets))
	}
	// contextName is how kubectl knows the cluster; InfraGuard's own names are
	// lower case.
	var clusterARN, contextName string
	if m := eksARN.FindStringSubmatch(o.Cluster); m != nil {
		clusterARN, contextName, o.Cluster = o.Cluster, m[1], strings.ToLower(m[1])
		res.Hints = append(res.Hints, "InfraGuard calls this cluster "+o.Cluster+"; run.sh requires the kubectl context to be this ARN")
	} else {
		contextName = o.Cluster
	}
	if o.Cluster != "" && !clusterName.MatchString(o.Cluster) {
		return fail(refuse(ErrInput, "cluster name must be lower case letters, digits, '.', '_' or '-'"))
	}
	if o.Account != "" && !accountID.MatchString(o.Account) {
		return fail(refuse(ErrInput, "AWS account ID must be 12 digits"))
	}
	if o.Host != "" && !hostName.MatchString(o.Host) {
		return fail(refuse(ErrInput, "host name must be lower case letters, digits, '.', '_' or '-'; set it with --host"))
	}
	if o.Resolver != "" {
		if _, err := netaddr.ParseResolver(o.Resolver); err != nil {
			return fail(refuse(ErrInput, "--dns-resolver: not a usable resolver address: %v", err))
		}
	}
	if len(domains)+len(web)+len(private) == 0 && o.Cluster == "" && o.Account == "" && o.Host == "" && scan.name == "" {
		return fail(refuse(ErrInput, "nothing to assess: give --domain, --cluster, --account or --host"))
	}

	var grants []grant
	var document []byte
	var documentName string
	needsGrant := o.Cluster != "" || o.Account != "" || len(private) > 0 || scan.name != ""
	a := o.Approval
	if needsGrant {
		if a.Document == "" || strings.TrimSpace(a.ApprovedBy) == "" || strings.TrimSpace(a.Reference) == "" || a.ValidDays == 0 {
			return fail(refuse(ErrApproval, "private, cluster, account and scan checks need an approval you already have: "+
				"--approval-document FILE --approved-by \"name, role\" --reference TICKET --valid-days N. "+
				"InfraGuard records it; it does not write one for you"))
		}
		if a.ValidDays < 1 || a.ValidDays > maxValidDays {
			return fail(refuse(ErrInput, "--valid-days must be 1 to %d", maxValidDays))
		}
		if scan.name != "" && a.ValidDays > maxScanDays {
			return fail(refuse(ErrInput, "a scan grant lasts at most %d days: give --valid-days 1 to %d, or keep longer-lived checks in their own --dir", maxScanDays, maxScanDays))
		}
		if len(a.ApprovedBy) > 256 || len(a.Reference) > 256 {
			return fail(refuse(ErrInput, "--approved-by and --reference take at most 256 characters"))
		}
		if document, err = readDocument(a.Document); err != nil {
			return fail(err)
		}
		documentName = "approvals/" + strings.TrimLeft(unsafeName.ReplaceAllString(filepath.Base(a.Document), "-"), ".-")
		if documentName == "approvals/" {
			documentName = "approvals/approval"
		}
	} else if a != (Approval{}) {
		res.Hints = append(res.Hints, "no grant is needed for these targets, so the approval options were not used")
	}

	var files []file
	dirs := []string{"snapshots", "reports", "collect"}
	add := func(name string, data []byte, mode fs.FileMode) { files = append(files, file{name, data, mode}) }

	start := now.UTC().Truncate(time.Second)
	end := start.AddDate(0, 0, a.ValidDays)
	digest := sha256.Sum256(document)
	newGrant := func(id, activity, network string, assets []string, permits string) string {
		const layout = "2006-01-02T15:04:05Z"
		grants = append(grants, grant{ID: id, Activity: activity, Network: network, Assets: assets,
			Activities: []string{permits}, NotBefore: start.Format(layout), NotAfter: end.Format(layout),
			ApprovedBy: a.ApprovedBy, Reference: a.Reference, Document: documentName,
			DocumentSHA256: hex.EncodeToString(digest[:])})
		res.Expires = end
		return id
	}

	configure := func(name string, c config) error {
		c.Version, c.Project = 1, project{o.Project, o.Environment}
		c.Reporting = reporting{"./reports/" + name, []string{"json", "html"}}
		c.Policy = &policy{"exceptions.yaml"}
		data, err := yaml.Marshal(c)
		if err != nil {
			return err
		}
		add(name+".yaml", data, 0o600)
		res.Configs = append(res.Configs, name+".yaml")
		dirs = append(dirs, "reports/"+name)
		return nil
	}
	snapshot := func(name string) *infra { return &infra{"snapshots/" + name + ".json", "1h"} }
	collector := func(script string) error {
		data, err := infrascripts.Collectors.ReadFile(script)
		if err != nil {
			return err
		}
		add("collect/"+script, data, 0o700)
		return nil
	}

	var errs []error
	if len(domains) > 0 {
		c := config{Scope: scope{Domains: domains},
			Assessment: assessment{Activity: "baseline", Network: "public", Modules: []string{"dns", "email", "tls", "http"}, MaxTargets: hostTargets(len(domains))}}
		if o.Resolver != "" {
			c.DNS = &dns{o.Resolver}
		}
		errs = append(errs, configure("baseline", c))
		for _, d := range domains {
			if _, parent, ok := strings.Cut(d, "."); ok && strings.Contains(parent, ".") && !slices.Contains(domains, parent) {
				hint := "email policy (DMARC) may be inherited from " + parent + "; if you own it, add --domain " + parent
				if !slices.Contains(res.Hints, hint) {
					res.Hints = append(res.Hints, hint)
				}
			}
		}
	}
	if len(web) > 0 {
		c := config{Scope: scope{Domains: web},
			Assessment: assessment{Activity: "baseline", Network: "public", Modules: []string{"dns", "tls", "http"}, MaxTargets: hostTargets(len(web))}}
		if o.Resolver != "" {
			c.DNS = &dns{o.Resolver}
		}
		errs = append(errs, configure("web", c))
	}
	if len(private) > 0 {
		id := newGrant("GR-PRIVATE", "baseline", "private", private, "private-baseline")
		grants[len(grants)-1].CIDRs = cidrs
		c := config{Scope: scope{Domains: private, CIDRs: cidrs},
			Assessment:    assessment{Activity: "baseline", Network: "private", Modules: []string{"dns", "tls", "http"}, MaxTargets: targets},
			Authorization: &authorization{"grants.yaml", id}}
		if o.Resolver != "" {
			c.DNS = &dns{o.Resolver}
		}
		errs = append(errs, configure("private", c))
	}
	if o.Cluster != "" {
		c := config{Scope: scope{Clusters: []string{o.Cluster}},
			Assessment:    assessment{Activity: "kubernetes", Network: "cluster", Modules: []string{"k8s-workloads", "k8s-rbac", "k8s-network"}},
			Infra:         snapshot("k8s"),
			Authorization: &authorization{"grants.yaml", newGrant("GR-K8S", "kubernetes", "cluster", []string{o.Cluster}, "k8s-readonly-audit")}}
		errs = append(errs, configure("k8s", c), collector("collect-k8s.sh"))
	}
	if o.Account != "" {
		c := config{Scope: scope{Accounts: []string{o.Account}},
			Assessment:    assessment{Activity: "cloud", Network: "provider", Modules: []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}},
			Infra:         snapshot("aws"),
			Authorization: &authorization{"grants.yaml", newGrant("GR-AWS", "cloud", "provider", []string{o.Account}, "aws-readonly-audit")}}
		errs = append(errs, configure("aws", c), collector("collect-aws.sh"))
	}
	if scan.name != "" {
		id := newGrant("GR-SCAN", "active", scan.network, []string{scan.name}, "vuln-check-reviewed")
		g := &grants[len(grants)-1]
		g.CIDRs, g.Ports = scan.cidrs, scan.ports
		if scan.network == "public" {
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return fail(err)
			}
			g.VerificationToken, g.ProviderTerms = hex.EncodeToString(secret[:]), true
			res.DNSName, res.DNSValue = "_infraguard."+scan.name, "infraguard-verify="+g.VerificationToken
		}
		c := config{Scope: scope{Domains: []string{scan.name}},
			Assessment: assessment{Activity: "active", Network: scan.network, Modules: []string{"vuln-check"},
				HTTPPerSecond: scanRate, PerTargetHTTPPerSecond: scanRate, CheckTimeout: "2m"},
			Authorization: &authorization{"grants.yaml", id}}
		if o.Resolver != "" {
			c.DNS = &dns{o.Resolver}
		}
		errs = append(errs, configure("active", c))
	}
	if o.Host != "" {
		modules := []string{"host-sysctl", "host-ssh"}
		if o.Docker {
			modules = append([]string{"docker-daemon"}, modules...)
		} else {
			res.Hints = append(res.Hints, "Docker was not found, so the Docker daemon checks are left out")
		}
		c := config{Scope: scope{Hosts: []string{o.Host}},
			Assessment: assessment{Activity: "host", Network: "local", Modules: modules}, Infra: snapshot("host")}
		errs = append(errs, configure("host", c), collector("collect-snapshots.sh"))
	}
	if needsGrant {
		data, err := yaml.Marshal(grantsFile{1, grants})
		errs = append(errs, err)
		add("grants.yaml", data, 0o600)
		add(documentName, document, 0o600)
		dirs = append(dirs, "approvals")
	}
	add("exceptions.yaml", []byte("# Accepted findings. See CONFIG-SPECIFICATION.md; each entry is copied from a report.\nversion: 1\nexceptions: []\n"), 0o600)
	var audits []string
	for _, group := range []struct {
		name  string
		hosts []string
	}{{"baseline.yaml", domains}, {"web.yaml", web}, {"private.yaml", private}} {
		if len(group.hosts) > 0 {
			audits = append(audits, group.name)
		}
	}
	if scan.name != "" {
		audits = append(audits, "active.yaml")
	}
	add("run.sh", runScript(o, audits, clusterARN, contextName), 0o700)
	// A workspace inside a project must not have its reports committed with it.
	add(".gitignore", []byte("*\n"), 0o600)
	if err := errors.Join(errs...); err != nil {
		return fail(err)
	}
	for _, f := range files {
		res.Files = append(res.Files, f.path)
	}
	return res, files, dirs, nil
}

// scanTarget is what --scan-domain, --cidr and --scan-port ask to have scanned.
type scanTarget struct {
	name, network string
	cidrs         []string
	ports         []uint16
}

func parseScan(o Options) (scanTarget, error) {
	var t scanTarget
	if strings.Contains(o.ScanDomain, "*") {
		return t, refuse(ErrInput, "%q is a wildcard; name the one host to scan", o.ScanDomain)
	}
	name, err := hostname.Canonical(strings.TrimSpace(o.ScanDomain))
	if err != nil {
		return t, refuse(ErrInput, "%q is not a valid domain name", o.ScanDomain)
	}
	t.name = name
	if len(o.CIDRs) == 0 {
		return t, refuse(ErrInput, "--scan-domain needs --cidr: every address %s resolves to, such as 203.0.114.7/32", name)
	}
	for _, c := range o.CIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		network := "public"
		if err == nil && netaddr.InPrivateRanges(p) {
			network = "private"
		}
		if err != nil || p != p.Masked() || network == "public" && netaddr.SpecialUse(p) {
			return t, refuse(ErrInput, "--cidr %q must be a private or public range written as its network address, such as 10.20.0.7/32", c)
		}
		if t.network != "" && t.network != network {
			return t, refuse(ErrInput, "the --cidr ranges of a scan must be all private or all public")
		}
		t.network = network
		if !slices.Contains(t.cidrs, p.String()) {
			t.cidrs = append(t.cidrs, p.String())
		}
	}
	switch {
	case t.network == "public" && !o.ProviderTerms:
		return t, refuse(ErrInput, "a public scan needs --provider-terms-acknowledged, by which you state that the terms of whoever hosts these addresses (cloud, CDN or hosting provider) allow this testing")
	case t.network == "private" && o.ProviderTerms:
		return t, refuse(ErrInput, "--provider-terms-acknowledged is for a scan of public addresses only")
	}
	for _, v := range o.ScanPorts {
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
		if err != nil || n == 0 {
			return t, refuse(ErrInput, "--scan-port %q is not a port number", v)
		}
		if n == httpPortPlain || n == httpPortAlt {
			return t, refuse(ErrInput, "--scan-port %d is not scanned: the check covers HTTPS ports only", n)
		}
		if !slices.Contains(t.ports, uint16(n)) {
			t.ports = append(t.ports, uint16(n))
		}
	}
	if len(t.ports) == 0 {
		t.ports = []uint16{443}
	}
	slices.Sort(t.ports)
	if limit := active.MaxPorts(scanRate, scanTimeout); len(t.ports) > limit {
		return t, refuse(ErrInput, "one scan takes at most %d ports, or it cannot finish within its time limit", limit)
	}
	return t, nil
}

// hostTargets is the assessment.max_targets that n names need: zero leaves the
// default of config.
func hostTargets(n int) int {
	if n > defaultTargets {
		return n
	}
	return 0
}

// defaultProject labels reports after the workspace directory.
func defaultProject(dir string) string {
	// Every workspace made in a project folder has the same name; use the folder's.
	if filepath.Base(dir) == "infraguard-workspace" {
		dir = filepath.Dir(dir)
	}
	return ProjectName(dir)
}

// ProjectName is a folder's name reduced to what a project name allows.
func ProjectName(dir string) string {
	name := nonProject.ReplaceAllString(strings.ToLower(filepath.Base(dir)), "-")
	name = strings.TrimLeft(name, "-")
	name = strings.TrimRight(name[:min(len(name), 64)], "-")
	if name == "" {
		return "infraguard"
	}
	return name
}

// readDocument takes the operator's approval from wherever it is. Only its
// bytes matter: they are copied unchanged and hashed.
func readDocument(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return nil, refuse(ErrInput, "--approval-document is a symbolic link; give the real path")
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxDocument {
		return nil, refuse(ErrInput, "--approval-document must be a readable, non-empty file of at most 10 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, refuse(ErrInput, "--approval-document cannot be read")
	}
	defer func() { _ = f.Close() }()
	// The path may have been swapped since it was checked.
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, refuse(ErrInput, "--approval-document cannot be read")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil || len(data) > maxDocument {
		return nil, refuse(ErrInput, "--approval-document cannot be read")
	}
	return data, nil
}

func write(root string, dirs []string, files []file) (_ []string, failed error) {
	all := []string{root}
	for _, d := range dirs {
		all = append(all, filepath.Join(root, d))
	}
	for _, d := range all {
		info, err := os.Lstat(d)
		switch {
		case err != nil:
		case info.Mode()&fs.ModeSymlink != 0:
			return nil, refuse(ErrHost, "%s is a symbolic link; give the real path", d)
		case !info.IsDir() || info.Mode().Perm() != 0o700:
			return nil, refuse(ErrHost, "%s exists and is not a private directory: choose another --dir, or if it is meant to be the workspace run: chmod 700 %s", d, quote(d))
		}
	}
	// Look before creating anything.
	var taken []string
	for _, f := range files {
		if _, err := os.Lstat(filepath.Join(root, f.path)); err == nil {
			taken = append(taken, f.path)
		}
	}
	if len(taken) > 0 {
		return nil, refuse(ErrInput, "these files already exist and are never overwritten: %s. To change what is assessed, run init with a new --dir and list every target", strings.Join(taken, ", "))
	}
	// Not a named result: a failing return would clear it before the cleanup.
	var created []string
	for d := filepath.Dir(root); ; d = filepath.Dir(d) { // parents are created too
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		created = append(created, d)
	}
	slices.Reverse(created)
	for _, d := range all {
		if _, err := os.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			created = append(created, d)
		}
	}
	defer func() {
		if failed != nil {
			removeEmpty(created)
		}
	}()
	for _, d := range all {
		if err := store.QualifyDir(d); err != nil {
			return nil, refuse(ErrHost, "%s: %v (a workspace needs Linux ext2, ext3 or ext4 and no group- or world-writable parent)", d, err)
		}
	}
	var written []string
	for _, f := range files {
		path := filepath.Join(root, f.path)
		if err := exclusive(path, f.data, f.mode); err != nil {
			for _, w := range written {
				_ = os.Remove(w)
			}
			return nil, fmt.Errorf("write %s: %w", f.path, err)
		}
		written = append(written, path)
	}
	return created, nil
}

func exclusive(path string, data []byte, mode fs.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	// The umask may only narrow the mode; set exactly the one intended.
	if err := f.Chmod(mode); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

type project struct {
	Name        string `yaml:"name"`
	Environment string `yaml:"environment"`
}
type scope struct {
	Domains  []string `yaml:"domains,omitempty"`
	Clusters []string `yaml:"clusters,omitempty"`
	Accounts []string `yaml:"accounts,omitempty"`
	Hosts    []string `yaml:"hosts,omitempty"`
	CIDRs    []string `yaml:"cidrs,omitempty"`
}
type policy struct {
	ExceptionsFile string `yaml:"exceptions_file"`
}
type assessment struct {
	Activity   string   `yaml:"activity"`
	Network    string   `yaml:"network"`
	Modules    []string `yaml:"modules,flow"`
	MaxTargets int      `yaml:"max_targets,omitempty"`

	HTTPPerSecond          int    `yaml:"http_per_second,omitempty"`
	PerTargetHTTPPerSecond int    `yaml:"per_target_http_per_second,omitempty"`
	CheckTimeout           string `yaml:"check_timeout,omitempty"`
}
type dns struct {
	Resolver string `yaml:"resolver"`
}
type infra struct {
	SnapshotFile   string `yaml:"snapshot_file"`
	MaxSnapshotAge string `yaml:"max_snapshot_age"`
}
type authorization struct {
	GrantsFile string `yaml:"grants_file"`
	GrantID    string `yaml:"grant_id"`
}
type reporting struct {
	OutputDirectory string   `yaml:"output_directory"`
	Formats         []string `yaml:"formats,flow"`
}
type config struct {
	Version       int            `yaml:"version"`
	Project       project        `yaml:"project"`
	Scope         scope          `yaml:"scope"`
	Assessment    assessment     `yaml:"assessment"`
	DNS           *dns           `yaml:"dns,omitempty"`
	Infra         *infra         `yaml:"infra,omitempty"`
	Authorization *authorization `yaml:"authorization,omitempty"`
	Policy        *policy        `yaml:"policy,omitempty"`
	Reporting     reporting      `yaml:"reporting"`
}
type grant struct {
	ID             string   `yaml:"id"`
	Activity       string   `yaml:"activity"`
	Network        string   `yaml:"network"`
	Assets         []string `yaml:"assets"`
	CIDRs          []string `yaml:"cidrs,omitempty"`
	Activities     []string `yaml:"activities"`
	NotBefore      string   `yaml:"not_before"`
	NotAfter       string   `yaml:"not_after"`
	ApprovedBy     string   `yaml:"approved_by"`
	Reference      string   `yaml:"reference"`
	Document       string   `yaml:"document"`
	DocumentSHA256 string   `yaml:"document_sha256"`

	Ports             []uint16 `yaml:"ports,omitempty"`
	VerificationToken string   `yaml:"verification_token,omitempty"`
	ProviderTerms     bool     `yaml:"provider_terms_acknowledged,omitempty"`
}
type grantsFile struct {
	Version int     `yaml:"version"`
	Grants  []grant `yaml:"grants"`
}

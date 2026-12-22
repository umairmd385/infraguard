// Package bootstrap creates a new assessment workspace for `infraguard init`.
// It works offline and runs nothing: it validates what the operator asked for,
// writes configuration, grants, the collectors and a script, and never
// overwrites a file or changes an existing directory.
package bootstrap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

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
	Domains                   []string
	Cluster, Account, Host    string
	Docker                    bool // include the Docker daemon checks
	Resolver                  string
	Approval                  Approval
	Binary                    string // what run.sh calls by default
}

// Result describes what was written.
type Result struct {
	Dir     string
	Configs []string // relative to Dir
	Files   []string // every file written, relative to Dir
	Hints   []string
	Expires time.Time // zero without a grant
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
)

const (
	maxDocument  = 10 << 20
	maxValidDays = 90
)

// Create validates o completely, then writes the workspace.
func Create(o Options, now time.Time) (Result, error) {
	res, files, dirs, err := plan(o, now)
	if err != nil {
		return Result{}, err
	}
	if err := write(res.Dir, dirs, files); err != nil {
		return Result{}, err
	}
	return res, nil
}

// Remove deletes the files of a workspace that turned out not to validate.
func Remove(r Result) {
	for _, name := range r.Files {
		_ = os.Remove(filepath.Join(r.Dir, name))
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
		o.Project = "infraguard"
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

	var domains []string
	for _, d := range o.Domains {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if strings.Contains(d, "*") {
			return fail(refuse(ErrInput, "%q is a wildcard; list each host name you want assessed", d))
		}
		c, err := hostname.Canonical(d)
		if err != nil {
			return fail(refuse(ErrInput, "%q is not a valid domain name", d))
		}
		if !slices.Contains(domains, c) {
			domains = append(domains, c)
		}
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
	if len(domains) == 0 && o.Cluster == "" && o.Account == "" && o.Host == "" {
		return fail(refuse(ErrInput, "nothing to assess: give --domain, --cluster, --account or --host"))
	}

	var grants []grant
	var document []byte
	var documentName string
	needsGrant := o.Cluster != "" || o.Account != ""
	a := o.Approval
	if needsGrant {
		if a.Document == "" || strings.TrimSpace(a.ApprovedBy) == "" || strings.TrimSpace(a.Reference) == "" || a.ValidDays == 0 {
			return fail(refuse(ErrApproval, "cluster and account checks need an approval you already have: "+
				"--approval-document FILE --approved-by \"name, role\" --reference TICKET --valid-days N. "+
				"InfraGuard records it; it does not write one for you"))
		}
		if a.ValidDays < 1 || a.ValidDays > maxValidDays {
			return fail(refuse(ErrInput, "--valid-days must be 1 to %d", maxValidDays))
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
	newGrant := func(id, activity, network, asset, permits string) string {
		const layout = "2006-01-02T15:04:05Z"
		grants = append(grants, grant{ID: id, Activity: activity, Network: network, Assets: []string{asset},
			Activities: []string{permits}, NotBefore: start.Format(layout), NotAfter: end.Format(layout),
			ApprovedBy: a.ApprovedBy, Reference: a.Reference, Document: documentName,
			DocumentSHA256: hex.EncodeToString(digest[:])})
		res.Expires = end
		return id
	}

	configure := func(name string, c config) error {
		c.Version, c.Project = 1, project{o.Project, o.Environment}
		c.Reporting = reporting{"./reports/" + name, []string{"json", "html"}}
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
			Assessment: assessment{"baseline", "public", []string{"dns", "email", "tls", "http"}}}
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
	if o.Cluster != "" {
		c := config{Scope: scope{Clusters: []string{o.Cluster}},
			Assessment:    assessment{"kubernetes", "cluster", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}},
			Infra:         snapshot("k8s"),
			Authorization: &authorization{"grants.yaml", newGrant("GR-K8S", "kubernetes", "cluster", o.Cluster, "k8s-readonly-audit")}}
		errs = append(errs, configure("k8s", c), collector("collect-k8s.sh"))
	}
	if o.Account != "" {
		c := config{Scope: scope{Accounts: []string{o.Account}},
			Assessment:    assessment{"cloud", "provider", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}},
			Infra:         snapshot("aws"),
			Authorization: &authorization{"grants.yaml", newGrant("GR-AWS", "cloud", "provider", o.Account, "aws-readonly-audit")}}
		errs = append(errs, configure("aws", c), collector("collect-aws.sh"))
	}
	if o.Host != "" {
		modules := []string{"host-sysctl", "host-ssh"}
		if o.Docker {
			modules = append([]string{"docker-daemon"}, modules...)
		} else {
			res.Hints = append(res.Hints, "Docker was not found, so the Docker daemon checks are left out")
		}
		c := config{Scope: scope{Hosts: []string{o.Host}},
			Assessment: assessment{"host", "local", modules}, Infra: snapshot("host")}
		errs = append(errs, configure("host", c), collector("collect-snapshots.sh"))
	}
	if needsGrant {
		data, err := yaml.Marshal(grantsFile{1, grants})
		errs = append(errs, err)
		add("grants.yaml", data, 0o600)
		add(documentName, document, 0o600)
		dirs = append(dirs, "approvals")
	}
	add("run.sh", runScript(o, domains, clusterARN, contextName), 0o700)
	if err := errors.Join(errs...); err != nil {
		return fail(err)
	}
	for _, f := range files {
		res.Files = append(res.Files, f.path)
	}
	return res, files, dirs, nil
}

// readDocument takes the operator's approval from wherever it is. Only its
// bytes matter: they are copied unchanged and hashed.
func readDocument(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxDocument {
		return nil, refuse(ErrInput, "--approval-document must be a readable, non-empty file of at most 10 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, refuse(ErrInput, "--approval-document cannot be read")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil || len(data) > maxDocument {
		return nil, refuse(ErrInput, "--approval-document cannot be read")
	}
	return data, nil
}

func write(root string, dirs []string, files []file) error {
	all := []string{root}
	for _, d := range dirs {
		all = append(all, filepath.Join(root, d))
	}
	for _, d := range all {
		info, err := os.Lstat(d)
		switch {
		case err != nil:
		case info.Mode()&fs.ModeSymlink != 0:
			return refuse(ErrHost, "%s is a symbolic link; give the real path", d)
		case !info.IsDir() || info.Mode().Perm() != 0o700:
			return refuse(ErrHost, "%s exists and is not a private directory: choose another --dir, or if it is meant to be the workspace run: chmod 700 %s", d, quote(d))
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
		return refuse(ErrInput, "these files already exist and are never overwritten: %s. To change what is assessed, run init with a new --dir and list every target", strings.Join(taken, ", "))
	}
	for _, d := range all {
		if err := store.QualifyDir(d); err != nil {
			return refuse(ErrHost, "%s: %v (a workspace needs Linux ext2, ext3 or ext4 and no group- or world-writable parent)", d, err)
		}
	}
	var written []string
	for _, f := range files {
		path := filepath.Join(root, f.path)
		if err := exclusive(path, f.data, f.mode); err != nil {
			for _, w := range written {
				_ = os.Remove(w)
			}
			return fmt.Errorf("write %s: %w", f.path, err)
		}
		written = append(written, path)
	}
	return nil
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
}
type assessment struct {
	Activity string   `yaml:"activity"`
	Network  string   `yaml:"network"`
	Modules  []string `yaml:"modules,flow"`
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
	Reporting     reporting      `yaml:"reporting"`
}
type grant struct {
	ID             string   `yaml:"id"`
	Activity       string   `yaml:"activity"`
	Network        string   `yaml:"network"`
	Assets         []string `yaml:"assets"`
	Activities     []string `yaml:"activities"`
	NotBefore      string   `yaml:"not_before"`
	NotAfter       string   `yaml:"not_after"`
	ApprovedBy     string   `yaml:"approved_by"`
	Reference      string   `yaml:"reference"`
	Document       string   `yaml:"document"`
	DocumentSHA256 string   `yaml:"document_sha256"`
}
type grantsFile struct {
	Version int     `yaml:"version"`
	Grants  []grant `yaml:"grants"`
}

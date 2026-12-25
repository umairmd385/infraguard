package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/bootstrap"
	"github.com/umairmd385/infraguard/internal/output"
)

type initFlags struct {
	options  bootstrap.Options
	thisHost bool
}

func parseInitFlags(args []string) (initFlags, bool) {
	var f initFlags
	o := &f.options
	single := map[string]*string{
		"--dir": &o.Dir, "--project": &o.Project, "--environment": &o.Environment,
		"--scan-domain": &o.ScanDomain, "--cluster": &o.Cluster, "--account": &o.Account, "--host": &o.Host, "--dns-resolver": &o.Resolver,
		"--approval-document": &o.Approval.Document, "--approved-by": &o.Approval.ApprovedBy, "--reference": &o.Approval.Reference,
	}
	list := map[string]*[]string{
		"--domain": &o.Domains, "--web-domain": &o.WebDomains, "--private-domain": &o.PrivateDomains, "--cidr": &o.CIDRs,
		"--scan-port": &o.ScanPorts,
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name, value, joined := strings.Cut(args[i], "=")
		if name == "--this-host" && !joined {
			f.thisHost = true
			continue
		}
		if name == "--provider-terms-acknowledged" && !joined {
			o.ProviderTerms = true
			continue
		}
		if !joined {
			if i+1 >= len(args) {
				return f, false
			}
			i++
			value = args[i]
		}
		if value == "" {
			return f, false
		}
		switch {
		case list[name] != nil:
			*list[name] = append(*list[name], strings.Split(value, ",")...)
			continue
		case name == "--valid-days":
			n, err := strconv.Atoi(value)
			if err != nil || n == 0 || seen[name] {
				return f, false
			}
			o.Approval.ValidDays = n
		case single[name] != nil && !seen[name]:
			*single[name] = value
		default:
			return f, false
		}
		seen[name] = true
	}
	return f, true
}

func runInit(f initFlags, env Env, out, diag *output.Sink) int {
	o := f.options
	// Without --dir the workspace goes into the current folder, so that each
	// project has its own; project is that folder.
	project := ""
	if o.Dir == "" {
		if env.Getwd != nil {
			if wd, err := env.Getwd(); err == nil && filepath.IsAbs(wd) {
				project = wd
			}
		}
		if project != "" {
			o.Dir = filepath.Join(project, "infraguard-workspace")
		} else if o.Dir = perProjectDir(env, ""); o.Dir == "" {
			diag.Line("init: HOME is not set; give --dir")
			return ExitInvalid
		}
	}
	if f.thisHost && o.Host != "" {
		diag.Line("init: give --this-host or --host, not both")
		return ExitInvalid
	}
	// With no target at all, check the machine we are on.
	if f.thisHost || len(o.Domains)+len(o.WebDomains)+len(o.PrivateDomains)+len(o.CIDRs) == 0 && o.Cluster == "" && o.Account == "" && o.Host == "" && o.ScanDomain == "" {
		if env.Hostname == nil {
			diag.Line("init: the host name is unavailable; give --host")
			return ExitInvalid
		}
		name, err := env.Hostname()
		if err != nil {
			diag.Line("init: the host name is unavailable; give --host")
			return ExitInvalid
		}
		o.Host = strings.ToLower(name)
	}
	o.Docker = env.HasDocker != nil && env.HasDocker()
	if env.Executable != nil {
		if path, err := env.Executable(); err == nil {
			o.Binary = path
		}
	}

	res, err := bootstrap.Create(o, time.Now())
	moved := false
	// The current folder cannot hold a workspace (another user could change it,
	// or it is not on ext4). One that already exists there is never bypassed.
	if project != "" && errors.Is(err, bootstrap.ErrHost) {
		if _, statErr := os.Lstat(o.Dir); errors.Is(statErr, fs.ErrNotExist) {
			if dir := perProjectDir(env, project); dir != "" {
				o.Dir, moved = dir, true
				res, err = bootstrap.Create(o, time.Now())
			}
		}
	}
	if err != nil {
		diag.Line("init: %s", err)
		if dir := unsafeFolder(err.Error(), o.Dir); dir != "" {
			diag.Line("the folder is: %s", dir)
			diag.Line("if it is yours, run: chmod go-w '%s'", strings.ReplaceAll(dir, "'", `'\''`))
		}
		switch {
		case errors.Is(err, bootstrap.ErrInput):
			return ExitInvalid
		case errors.Is(err, bootstrap.ErrApproval):
			return ExitUnauthorized
		case errors.Is(err, bootstrap.ErrHost):
			return ExitUnmet
		}
		return ExitInternal
	}
	// What was written must pass the same checks an audit applies.
	for _, name := range res.Configs {
		run, err := env.Open(context.Background(), filepath.Join(res.Dir, name), env.Clock)
		if err != nil {
			bootstrap.Remove(res)
			return refusal(diag, err)
		}
		run.Cancel()
	}

	if moved {
		out.Line("note: %s is not safe for a workspace (another user could change it, or it is not on ext4), so this one is kept in your home folder", project)
	}
	out.Line("created %s", res.Dir)
	for _, name := range res.Files {
		out.Line("  %s", name)
	}
	if !res.Expires.IsZero() {
		out.Line("the grant expires %s", res.Expires.Format("2006-01-02 15:04 MST"))
	}
	for _, hint := range res.Hints {
		out.Line("note: %s", hint)
	}
	if o.ScanDomain != "" {
		scanNotes(env, out)
	}
	if res.DNSName != "" {
		out.Line("Next, add this DNS TXT record; the scan checks it to see that you control the name:")
		out.Line("  name:  %s", res.DNSName)
		out.Line("  value: %s", res.DNSValue)
		out.Line("Every address the name resolves to must be inside --cidr.")
	}
	out.Line("Nothing was contacted. Review the files, then collect and audit with:")
	out.Line("  '%s/run.sh'", strings.ReplaceAll(res.Dir, "'", `'\''`))
	if o.Environment == "" {
		out.Line("note: the environment is labelled staging; set --environment for anything else")
	}
	return ExitOK
}

const installNuclei = "curl -fsSL https://raw.githubusercontent.com/umairmd385/infraguard/main/scripts/install.sh | bash -s -- --with-nuclei"

// scanNotes says what on this machine would stop a scan. Nothing is run or read:
// audit verifies the scanner itself.
func scanNotes(env Env, out *output.Sink) {
	if env.System.GOARCH != "amd64" {
		out.Line("note: the vulnerability check runs on linux/amd64 only; on this machine it is skipped")
		return
	}
	dirs := env.ScannerDirs
	if len(dirs) == 0 {
		dirs = []string{"/usr/local/bin", "/usr/bin"}
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(dir, "nuclei")); err == nil {
			return
		}
	}
	out.Line("note: Nuclei is not installed, so the scan would be skipped. Install it with:")
	out.Line("  %s", installNuclei)
}

// perProjectDir is the workspace kept in the home folder for a project folder:
// its name plus a few bytes of its path, so two projects never share one. With
// no project folder it is the single default workspace. "" without HOME.
func perProjectDir(env Env, project string) string {
	home, ok := env.LookupEnv("HOME")
	if !ok || home == "" {
		return ""
	}
	if project == "" {
		return filepath.Join(home, "infraguard-workspace")
	}
	sum := sha256.Sum256([]byte(project))
	return filepath.Join(home, "infraguard-workspaces", fmt.Sprintf("%s-%x", bootstrap.ProjectName(project), sum[:3]))
}

var unsafeLevel = regexp.MustCompile(`\(level (\d+) below /\)`)

// unsafeFolder turns "level N below /" in a refusal about path into the folder
// it means, or "" when the refusal names none.
func unsafeFolder(refusal, path string) string {
	m := unsafeLevel.FindStringSubmatch(refusal)
	if m == nil || !filepath.IsAbs(path) {
		return ""
	}
	level, err := strconv.Atoi(m[1])
	parts := strings.Split(strings.Trim(filepath.Clean(path), "/"), "/")
	if err != nil || level > len(parts) {
		return ""
	}
	return "/" + strings.Join(parts[:level], "/")
}

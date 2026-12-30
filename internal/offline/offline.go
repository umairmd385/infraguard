// Package offline assesses local files without executing or contacting them.
package offline

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	MaxFile     = 1 << 20
	MaxTotal    = 32 << 20
	MaxFiles    = 4096
	MaxDepth    = 12
	MaxFindings = 10000
)

var ErrInput = errors.New("cannot safely read the requested path")

// Rule describes an implemented offline check.
type Rule struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Provider    string `json:"provider"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Evidence    string `json:"required_evidence"`
	Remediation string `json:"remediation"`
	Reference   string `json:"reference"`
	Limitations string `json:"limitations"`
}

var rules = []Rule{
	{"iac-k8s-privileged", "1", "kubernetes", "Privileged container", "high", "securityContext.privileged", "Disable privileged mode.", "https://kubernetes.io/docs/concepts/security/pod-security-standards/", "Admission defaults are not evaluated."},
	{"iac-k8s-root", "1", "kubernetes", "Container explicitly runs as root", "high", "runAsUser", "Set a nonzero runAsUser and require runAsNonRoot.", "https://kubernetes.io/docs/concepts/security/pod-security-standards/", "Image user is not inspected."},
	{"iac-k8s-host", "1", "kubernetes", "Workload uses a host namespace or host path", "high", "host namespace or hostPath", "Remove host access or constrain it to a reviewed exception.", "https://kubernetes.io/docs/concepts/security/pod-security-standards/", "Only declared configuration is assessed."},
	{"iac-k8s-capabilities", "1", "kubernetes", "Container adds a dangerous capability", "high", "capabilities.add", "Drop unnecessary Linux capabilities.", "https://kubernetes.io/docs/concepts/security/pod-security-standards/", "Only explicitly added capabilities are assessed."},
	{"iac-k8s-limits", "1", "kubernetes", "Container lacks CPU or memory limits", "medium", "resources.limits", "Set appropriate CPU and memory limits.", "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/", "Namespace LimitRanges are not read."},
	{"iac-docker-mutable", "1", "dockerfile", "Base image has no digest pin", "medium", "FROM", "Pin the base image by digest.", "https://docs.docker.com/build/building/best-practices/", "Local build stages are excluded."},
	{"iac-docker-root", "1", "dockerfile", "Dockerfile explicitly selects root", "high", "USER", "Select a dedicated non-root user.", "https://docs.docker.com/build/building/best-practices/", "Inherited image users are unknown."},
	{"iac-tf-s3-public-block", "1", "terraform", "Disabled S3 public block setting", "high", "literal public access block flag", "Enable all four block settings.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"iac-tf-s3-public-acl", "1", "terraform", "Public S3 ACL", "high", "literal bucket ACL", "Remove public ACLs.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"iac-tf-db-public", "1", "terraform", "Public database configuration", "high", "literal publicly_accessible", "Disable public access where possible.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"iac-tf-db-encryption", "1", "terraform", "Database encryption disabled", "high", "literal storage_encrypted", "Enable storage encryption.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"iac-tf-ingress-world", "1", "terraform", "Internet-wide security group ingress", "high", "literal ingress CIDR", "Restrict ingress to required sources.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"iac-tf-imdsv1", "1", "terraform", "EC2 metadata tokens optional", "high", "literal http_tokens", "Require metadata session tokens.", "https://docs.aws.amazon.com/security/", "Literal configuration only; expressions and deployed state are not evaluated."},
	{"secret-private-key", "1", "secrets", "Private key marker", "critical", "private key marker", "Remove the key and rotate it if exposed.", "https://owasp.org/www-community/controls/Password_Plaintext_Storage", "A marker alone does not establish a usable key."},
	{"secret-github-token", "1", "secrets", "GitHub token shape", "high", "token format", "Revoke the token and remove it from the source.", "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure", "Token validity is not checked."},
	{"secret-aws-key-id", "1", "secrets", "AWS access key identifier", "low", "access key identifier", "Check whether the identifier is intentional and rotate associated credentials if exposed.", "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html", "An identifier alone is not a secret access key."},
	{"secret-assignment", "1", "secrets", "Possible hardcoded credential", "medium", "credential assignment", "Move the value to a secret manager and rotate it if exposed.", "https://owasp.org/www-project-secrets-management-cheat-sheet/", "Heuristic matching can produce false positives."},
	{"dependency-known-vulnerability", "1", "dependencies", "Package matches an offline advisory", "high", "package URL, version and pinned advisory range", "Review the advisory and upgrade to a fixed version.", "https://osv.dev/", "A version match does not establish exploitability or reachability."},
}

// Rules returns a copy of the offline rule catalogue.
func Rules() []Rule { return slices.Clone(rules) }

// Finding contains locations and rule metadata, never matched values.
type Finding struct {
	RuleID       string `json:"rule_id"`
	Path         string `json:"path"`
	Line         int    `json:"line"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	Remediation  string `json:"remediation"`
	Advisory     string `json:"advisory,omitempty"`
	Component    string `json:"component,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Confidence   string `json:"confidence,omitempty"`
}

// Result describes the coverage of a bounded offline assessment.
type Result struct {
	Version    string      `json:"version"`
	Files      int         `json:"files_assessed"`
	Bytes      int64       `json:"bytes_read"`
	Skipped    int         `json:"files_skipped"`
	Incomplete bool        `json:"incomplete"`
	Coverage   Coverage    `json:"coverage"`
	Findings   []Finding   `json:"findings"`
	SBOMs      []Inventory `json:"sboms,omitempty"`
}

// Coverage counts the source types actually assessed.
type Coverage struct {
	SecretFiles int `json:"secret_files"`
	Workloads   int `json:"kubernetes_workloads"`
	Dockerfiles int `json:"dockerfiles"`
	Unsupported int `json:"unsupported_files"`
}

type assessor struct {
	Result
	seen                    map[string]bool
	comparisons, components int
}

func (a *assessor) add(id, path string, line int) {
	if line < 1 {
		line = 1
	}
	key := fmt.Sprintf("%s\x00%s\x00%d", id, path, line)
	if a.seen[key] {
		return
	}
	if len(a.Findings) >= MaxFindings {
		a.Incomplete = true
		return
	}
	for _, r := range rules {
		if r.ID == id {
			path = safePath(path)
			a.Findings = append(a.Findings, Finding{RuleID: id, Path: path, Line: line, Severity: r.Severity, Title: r.Title, Remediation: r.Remediation})
			a.seen[key] = true
			return
		}
	}
	a.Incomplete = true
}

var (
	githubToken = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	awsID       = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	assignment  = regexp.MustCompile(`(?i)(?:password|passwd|api[_-]?key|client[_-]?secret|secret[_-]?key|token)\s*[:=]\s*["']?([A-Za-z0-9_./+!@#$%=-]{12,})`)
	digest      = regexp.MustCompile(`@sha256:[a-fA-F0-9]{64}$`)
)

func (a *assessor) secrets(path string, data []byte) {
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "-----BEGIN ") && strings.Contains(line, "PRIVATE KEY-----") {
			a.add("secret-private-key", path, i+1)
		}
		if githubToken.MatchString(line) {
			a.add("secret-github-token", path, i+1)
		}
		if awsID.MatchString(line) {
			a.add("secret-aws-key-id", path, i+1)
		}
		for _, m := range assignment.FindAllStringSubmatch(line, -1) {
			v := strings.ToLower(m[1])
			if !strings.Contains(v, "example") && !strings.Contains(v, "changeme") && !strings.Contains(v, "placeholder") && !strings.HasPrefix(v, "env.") {
				a.add("secret-assignment", path, i+1)
			}
		}
	}
}

func (a *assessor) docker(path string, data []byte) {
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 4096), MaxFile)
	stages := map[string]bool{}
	line := 0
	for s.Scan() {
		line++
		if strings.Contains(s.Text(), "<<") || strings.HasSuffix(strings.TrimSpace(s.Text()), "\\") {
			a.Incomplete = true
			return
		}
		fields := strings.Fields(s.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "--") {
				i++
			}
			if i >= len(fields) {
				a.Incomplete = true
				continue
			}
			image := fields[i]
			if strings.Contains(image, "$") {
				a.Incomplete = true
				continue
			}
			if image != "scratch" && !stages[strings.ToLower(image)] && !digest.MatchString(image) {
				a.add("iac-docker-mutable", path, line)
			}
			if i+2 < len(fields) && strings.EqualFold(fields[i+1], "as") {
				stages[strings.ToLower(fields[i+2])] = true
			}
		case "USER":
			user := strings.Split(fields[1], ":")[0]
			if strings.Contains(user, "$") {
				a.Incomplete = true
				continue
			}
			if user == "root" || user == "0" {
				a.add("iac-docker-root", path, line)
			}
		}
	}
	if s.Err() != nil {
		a.Incomplete = true
	}
}

func validateNode(n *yaml.Node, depth int, count *int) bool {
	*count++
	if depth > 48 || *count > 100000 || n.Kind == yaml.AliasNode {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || seen[k.Value] || k.Value == "<<" {
				return false
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if !validateNode(c, depth+1, count) {
			return false
		}
	}
	return true
}
func field(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func val(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}
func pathField(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		n = field(n, k)
	}
	return n
}

func (a *assessor) kube(path string, data []byte) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for docs := 0; ; docs++ {
		if docs >= 256 {
			a.Incomplete = true
			return
		}
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return
		}
		count := 0
		if err != nil || !validateNode(&doc, 0, &count) {
			a.Incomplete = true
			return
		}
		if len(doc.Content) == 0 {
			continue
		}
		a.kubeResource(path, doc.Content[0], 0)
	}
}

func (a *assessor) kubeResource(path string, root *yaml.Node, depth int) {
	kind := val(field(root, "kind"))
	var spec *yaml.Node
	switch kind {
	case "List":
		items := field(root, "items")
		if items == nil || items.Kind != yaml.SequenceNode || depth >= 16 {
			a.Incomplete = true
			return
		}
		for _, item := range items.Content {
			a.kubeResource(path, item, depth+1)
		}
		return
	case "Pod":
		spec = field(root, "spec")
	case "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet":
		spec = pathField(root, "spec", "template", "spec")
	case "CronJob":
		spec = pathField(root, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		if kind == "" {
			a.Incomplete = true
		}
		return
	}
	if spec == nil {
		a.Incomplete = true
		return
	}
	a.Coverage.Workloads++
	for _, key := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		n := field(spec, key)
		if val(n) == "true" {
			a.add("iac-k8s-host", path, n.Line)
		}
	}
	if n := field(spec, "volumes"); n != nil && n.Kind == yaml.SequenceNode {
		for _, v := range n.Content {
			if h := field(v, "hostPath"); h != nil {
				a.add("iac-k8s-host", path, h.Line)
			}
		}
	}
	for _, group := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list := field(spec, group)
		if list == nil || list.Kind != yaml.SequenceNode {
			if group == "containers" {
				a.Incomplete = true
			}
			continue
		}
		for _, c := range list.Content {
			sc := field(c, "securityContext")
			if n := field(sc, "privileged"); val(n) == "true" {
				a.add("iac-k8s-privileged", path, n.Line)
			}
			user := field(sc, "runAsUser")
			if user == nil {
				user = pathField(spec, "securityContext", "runAsUser")
			}
			if user != nil && user.Value == "0" {
				a.add("iac-k8s-root", path, user.Line)
			}
			if caps := pathField(sc, "capabilities", "add"); caps != nil && caps.Kind == yaml.SequenceNode {
				for _, cap := range caps.Content {
					if slices.Contains([]string{"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}, strings.ToUpper(cap.Value)) {
						a.add("iac-k8s-capabilities", path, cap.Line)
					}
				}
			}
			limits := pathField(c, "resources", "limits")
			if field(limits, "cpu") == nil || field(limits, "memory") == nil {
				a.add("iac-k8s-limits", path, c.Line)
			}
		}
	}
}

// Assess reads an explicitly selected file or directory. Symlinks are skipped,
// excluded directories are never traversed, and all limits affect coverage.
func Assess(path string, databases ...*Database) (Result, error) {
	if !supported {
		return Result{}, ErrInput
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return Result{}, ErrInput
	}
	rootPath := path
	single := ""
	if !info.IsDir() {
		rootPath = filepath.Dir(path)
		single = filepath.Base(path)
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return Result{}, ErrInput
	}
	defer root.Close()
	a := assessor{Result: Result{Version: "1", Findings: []Finding{}}, seen: map[string]bool{}}
	visit := func(name string) {
		if a.Files+a.Skipped >= MaxFiles {
			a.Incomplete = true
			return
		}
		f, err := openRootFile(root, name)
		if err != nil {
			a.Skipped++
			a.Incomplete = true
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > MaxFile || a.Bytes+st.Size() > MaxTotal {
			a.Skipped++
			a.Incomplete = true
			return
		}
		raw, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
		if err != nil || len(raw) > MaxFile || a.Bytes+int64(len(raw)) > MaxTotal {
			a.Skipped++
			a.Incomplete = true
			return
		}
		defer clear(raw)
		if bytes.IndexByte(raw, 0) >= 0 {
			a.Skipped++
			a.Incomplete = true
			return
		}
		a.Bytes += int64(len(raw))
		a.Files++
		a.Coverage.SecretFiles++
		name = filepath.ToSlash(name)
		a.secrets(name, raw)
		base := strings.ToLower(filepath.Base(name))
		if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
			a.Coverage.Dockerfiles++
			a.docker(name, raw)
		}
		if strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tf.json") {
			a.terraform(name, raw)
		}
		if strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") {
			a.kube(name, raw)
		}
		if strings.HasSuffix(base, ".json") {
			var db *Database
			if len(databases) > 0 {
				db = databases[0]
			}
			a.sbom(name, raw, db)
		}
	}
	if single != "" {
		visit(single)
	} else {
		entries := 0
		var walk func(string, int)
		walk = func(dir string, depth int) {
			f, err := openRootFile(root, dir)
			if err != nil {
				a.Incomplete = true
				return
			}
			items, err := f.ReadDir(MaxFiles + 1)
			_ = f.Close()
			if err != nil && !errors.Is(err, io.EOF) || len(items) > MaxFiles || entries+len(items) > MaxFiles {
				a.Incomplete = true
				return
			}
			entries += len(items)
			slices.SortFunc(items, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
			for _, d := range items {
				name := filepath.Join(dir, d.Name())
				if d.Type()&os.ModeSymlink != 0 {
					a.Skipped++
					a.Incomplete = true
					continue
				}
				if d.IsDir() {
					if slices.Contains([]string{".git", "node_modules", "vendor"}, d.Name()) {
						continue
					}
					if depth >= MaxDepth {
						a.Skipped++
						a.Incomplete = true
						continue
					}
					walk(name, depth+1)
				} else {
					visit(name)
				}
			}
		}
		walk(".", 0)
	}
	slices.SortFunc(a.Findings, func(x, y Finding) int {
		if c := strings.Compare(x.Path, y.Path); c != 0 {
			return c
		}
		if x.Line < y.Line {
			return -1
		}
		if x.Line > y.Line {
			return 1
		}
		return strings.Compare(x.RuleID, y.RuleID)
	})
	return a.Result, nil
}

// SARIF writes a self-contained SARIF 2.1.0 document.
func SARIF(w io.Writer, result Result) error {
	type message struct {
		Text string `json:"text"`
	}
	type artifact struct {
		URI string `json:"uri"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type physical struct {
		Artifact artifact `json:"artifactLocation"`
		Region   region   `json:"region"`
	}
	type location struct {
		Physical physical `json:"physicalLocation"`
	}
	type finding struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   message    `json:"message"`
		Locations []location `json:"locations"`
	}
	results := make([]finding, 0, len(result.Findings))
	for _, f := range result.Findings {
		level := "warning"
		if f.Severity == "high" || f.Severity == "critical" {
			level = "error"
		}
		text := f.Title + ". " + f.Remediation
		if f.Advisory != "" {
			text += " " + f.Advisory + " " + f.Component + " fixed in " + f.FixedVersion + "."
		}
		uri := (&url.URL{Path: f.Path}).String()
		results = append(results, finding{f.RuleID, level, message{text}, []location{{physical{artifact{uri}, region{f.Line}}}}})
	}
	doc := map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{
		"tool":    map[string]any{"driver": map[string]any{"name": "InfraGuard offline", "rules": rulesForSARIF()}},
		"results": results, "invocations": []any{map[string]any{"executionSuccessful": !result.Incomplete}},
	}}}
	return json.NewEncoder(w).Encode(doc)
}
func rulesForSARIF() []any {
	out := []any{}
	for _, r := range rules {
		out = append(out, map[string]any{"id": r.ID, "shortDescription": map[string]string{"text": r.Title}, "help": map[string]string{"text": r.Remediation}, "helpUri": r.Reference})
	}
	return out
}

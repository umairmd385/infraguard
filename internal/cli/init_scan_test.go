package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
)

// scanInit is init with a scan target and an approval. Nuclei counts as
// installed unless a test says otherwise.
func scanInit(t *testing.T) (root, doc string, e Env) {
	t.Helper()
	root = workspaceRoot(t)
	doc = filepath.Join(root, "a.txt")
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{doc: "approved", filepath.Join(bin, "nuclei"): "x"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e = initEnv(nil)
	e.ScannerDirs = []string{bin}
	return root, doc, e
}

func approvalArgs(doc, days string) []string {
	return []string{"--approval-document", doc, "--approved-by", "A, lead", "--reference", "CHG-1", "--valid-days", days}
}

func initArgs(ws, doc string, more ...string) []string {
	return append(append([]string{"init", "--dir", ws}, more...), approvalArgs(doc, "7")...)
}

// mustContain reports every part the file does not hold.
func mustContain(t *testing.T, path string, parts ...string) string {
	t.Helper()
	body := read(t, path)
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("%s lacks %q:\n%s", filepath.Base(path), p, body)
		}
	}
	return body
}

func TestInitScanWritesAPrivateScan(t *testing.T) {
	root, doc, e := scanInit(t)
	ws := filepath.Join(root, "ws")
	code, out, errs := run(e, initArgs(ws, doc, "--scan-domain", "App.Example.com", "--cidr", "10.20.0.7/32")...)
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	cfg := mustContain(t, filepath.Join(ws, "active.yaml"),
		"- app.example.com", "activity: active", "network: private", "modules: [vuln-check]",
		"http_per_second: 5", "per_target_http_per_second: 5", "check_timeout: 2m", "grant_id: GR-SCAN")
	if strings.Contains(cfg, "10.20.0.7") {
		t.Errorf("a range in the scope is a second target:\n%s", cfg)
	}
	grants := mustContain(t, filepath.Join(ws, "grants.yaml"),
		"id: GR-SCAN", "activity: active", "network: private", "- app.example.com", "- 10.20.0.7/32",
		"- vuln-check-reviewed", "- 443", "document: approvals/a.txt")
	if strings.Contains(grants, "verification_token") || strings.Contains(out, "_infraguard") {
		t.Errorf("a private scan has no DNS step:\n%s%s", grants, out)
	}
	mustContain(t, filepath.Join(ws, "run.sh"), "if allowed active.yaml; then audit active.yaml; fi")
	if _, err := os.Stat(filepath.Join(ws, "host.yaml")); err == nil {
		t.Error("a scan is a target; this host was not asked for")
	}
	if strings.Contains(out, "--with-nuclei") {
		t.Errorf("Nuclei is there: %s", out)
	}
	code, out, errs = run(e, "plan", "--config", filepath.Join(ws, "active.yaml"))
	if code != ExitOK || !strings.Contains(out, "check active.vuln-check app.example.com") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	// The only note left is that the system resolver is used.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "blocker ") && !strings.Contains(line, "system resolver") {
			t.Errorf("plan: %s", line)
		}
	}
}

func TestInitScanPublicGivesTheDNSStep(t *testing.T) {
	root, doc, e := scanInit(t)
	token := regexp.MustCompile(`verification_token: ([A-Za-z0-9_-]+)\n`)
	var tokens []string
	for _, name := range []string{"one", "two"} {
		ws := filepath.Join(root, name)
		code, out, errs := run(e, initArgs(ws, doc, "--scan-domain", "app.example.com",
			"--cidr", "93.184.216.34/32", "--cidr", "2606:2800:220:1:248:1893:25c8:1946/128",
			"--scan-port", "8443,443", "--scan-port", "8443", "--provider-terms-acknowledged",
			"--dns-resolver", "192.0.2.53")...)
		if code != ExitOK {
			t.Fatalf("exit %d: %s%s", code, out, errs)
		}
		grants := mustContain(t, filepath.Join(ws, "grants.yaml"), "network: public",
			"- 93.184.216.34/32", "provider_terms_acknowledged: true", "- 443", "- 8443")
		if strings.Count(grants, "- 8443") != 1 {
			t.Errorf("a port listed twice:\n%s", grants)
		}
		mustContain(t, filepath.Join(ws, "active.yaml"), "network: public", "resolver: 192.0.2.53")
		m := token.FindStringSubmatch(grants)
		if m == nil || len(m[1]) < 32 {
			t.Fatalf("no token:\n%s", grants)
		}
		tokens = append(tokens, m[1])
		// Exactly what netguard looks for.
		for _, want := range []string{"DNS TXT record", "_infraguard.app.example.com", "infraguard-verify=" + m[1]} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in:\n%s", want, out)
			}
		}
		if code, out, errs := run(e, "plan", "--config", filepath.Join(ws, "active.yaml")); code != ExitOK {
			t.Errorf("plan: %d %s%s", code, out, errs)
		}
	}
	if tokens[0] == tokens[1] {
		t.Error("the token is not random")
	}
}

func TestInitScanAlongsideOtherChecks(t *testing.T) {
	root, doc, e := scanInit(t)
	ws := filepath.Join(root, "ws")
	code, out, errs := run(e, initArgs(ws, doc, "--domain", "app.example.com", "--account", "123456789012",
		"--scan-domain", "app.example.com", "--cidr", "10.20.0.0/24")...)
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, cfg := range []string{"baseline.yaml", "aws.yaml", "active.yaml"} {
		if code, o, errs := run(e, "validate", "--config", filepath.Join(ws, cfg)); code != ExitOK {
			t.Errorf("%s does not validate: %d %s%s", cfg, code, o, errs)
		}
		mustContain(t, filepath.Join(ws, "run.sh"), "audit "+cfg)
	}
}

func TestInitScanRefusals(t *testing.T) {
	root, doc, e := scanInit(t)
	name := []string{"--scan-domain", "app.example.com"}
	private := append(name, "--cidr", "10.20.0.7/32")
	public := append(name, "--cidr", "93.184.216.34/32")
	with := func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }
	for label, tc := range map[string]struct {
		args []string
		days string // "" gives no approval
		code int
		want string
	}{
		"no range":             {name, "7", ExitInvalid, "--cidr"},
		"no approval":          {private, "", ExitUnauthorized, "--approval-document"},
		"longer than a week":   {private, "8", ExitInvalid, "7"},
		"wildcard":             {[]string{"--scan-domain", "*.example.com", "--cidr", "10.0.0.1/32"}, "7", ExitInvalid, "wildcard"},
		"two names":            {with(private, "--scan-domain", "b.example.com"), "7", ExitInvalid, "invalid command"},
		"private names too":    {with(private, "--private-domain", "int.example.com"), "7", ExitInvalid, "--private-domain"},
		"public and private":   {with(private, "--cidr", "93.184.216.34/32"), "7", ExitInvalid, "all private or all public"},
		"special-use range":    {with(name, "--cidr", "127.0.0.1/32"), "7", ExitInvalid, "--cidr"},
		"everything":           {with(name, "--cidr", "0.0.0.0/0"), "7", ExitInvalid, "--cidr"},
		"host bits":            {with(name, "--cidr", "10.20.0.7/24"), "7", ExitInvalid, "network address"},
		"terms not accepted":   {public, "7", ExitInvalid, "--provider-terms-acknowledged"},
		"terms for private":    {with(private, "--provider-terms-acknowledged"), "7", ExitInvalid, "public"},
		"plain HTTP port":      {with(private, "--scan-port", "80"), "7", ExitInvalid, "HTTPS"},
		"other plain port":     {with(private, "--scan-port", "8080"), "7", ExitInvalid, "HTTPS"},
		"no such port":         {with(private, "--scan-port", "70000"), "7", ExitInvalid, "--scan-port"},
		"port zero":            {with(private, "--scan-port", "0"), "7", ExitInvalid, "--scan-port"},
		"too many ports":       {with(private, "--scan-port", "1,2,3,4,5"), "7", ExitInvalid, "at most 4"},
		"port without a scan":  {[]string{"--domain", "example.com", "--scan-port", "443"}, "", ExitInvalid, "--scan-domain"},
		"terms without a scan": {[]string{"--domain", "example.com", "--provider-terms-acknowledged"}, "", ExitInvalid, "--scan-domain"},
	} {
		ws := filepath.Join(root, strings.ReplaceAll(label, " ", "-"))
		args := append([]string{"init", "--dir", ws}, tc.args...)
		if tc.days != "" {
			args = append(args, approvalArgs(doc, tc.days)...)
		}
		code, _, errs := run(e, args...)
		if code != tc.code || !strings.Contains(errs, tc.want) {
			t.Errorf("%s: exit %d, want %d with %q: %s", label, code, tc.code, tc.want, errs)
		}
		if _, err := os.Stat(ws); err == nil {
			t.Errorf("%s: created the workspace before refusing", label)
		}
	}
}

func TestInitScanSaysHowToInstallNuclei(t *testing.T) {
	root, doc, e := scanInit(t)
	e.ScannerDirs = []string{filepath.Join(root, "empty")}
	e.System.GOARCH = "amd64"
	code, out, errs := run(e, initArgs(filepath.Join(root, "ws"), doc, "--scan-domain", "app.example.com", "--cidr", "10.20.0.7/32")...)
	if code != ExitOK || !strings.Contains(out, "bash -s -- --with-nuclei") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	e.System.GOARCH = "arm64"
	code, out, errs = run(e, initArgs(filepath.Join(root, "arm"), doc, "--scan-domain", "app.example.com", "--cidr", "10.20.0.7/32")...)
	if code != ExitOK || !strings.Contains(out, "amd64 only") || strings.Contains(out, "--with-nuclei") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
}

func TestRunScriptNeverScansWithoutACurrentGrant(t *testing.T) {
	r := newScriptRun(t, "--scan-domain", "app.example.com", "--cidr", "10.20.0.7/32")
	out, code, calls := r.run("FAKE_VALIDATE=3")
	if code != engine.ExitIncomplete || strings.Contains(calls, "audit ") || !strings.Contains(out, "NOT ASSESSED: active.yaml") {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
	if out, code, calls = r.run(); code != engine.ExitFindings || !strings.Contains(calls, "audit --config "+r.ws+"/active.yaml") {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
}

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/engine"
)

func initEnv(vars map[string]string) Env {
	e := env(vars)
	e.Hostname = func() (string, error) { return "Dev-Box", nil }
	e.HasDocker = func() bool { return false }
	return e
}

// workspaceRoot is a trusted 0700 directory to create workspaces in.
func workspaceRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestInitWithNoTargetSetsUpThisHost(t *testing.T) {
	root := workspaceRoot(t)
	code, out, errs := run(initEnv(map[string]string{"HOME": root}), "init")
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	ws := filepath.Join(root, "infraguard-workspace")
	cfg := read(t, filepath.Join(ws, "host.yaml"))
	if !strings.Contains(cfg, "dev-box") || strings.Contains(cfg, "docker-daemon") {
		t.Fatalf("host config:\n%s", cfg)
	}
	for path, want := range map[string]os.FileMode{"": 0o700, "host.yaml": 0o600, "run.sh": 0o700, "collect": 0o700,
		"collect/collect-snapshots.sh": 0o700, "snapshots": 0o700, "reports/host": 0o700} {
		if got := mode(t, filepath.Join(ws, path)); got != want {
			t.Errorf("%q mode %o, want %o", path, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(ws, "grants.yaml")); err == nil {
		t.Error("a host check needs no grant")
	}
	if !strings.Contains(out, "run.sh") {
		t.Errorf("no next step: %s", out)
	}
}

func TestInitNeverOverwritesAndNeverChangesExistingDirectories(t *testing.T) {
	root := workspaceRoot(t)
	ws := filepath.Join(root, "ws")
	if code, out, errs := run(initEnv(nil), "init", "--dir", ws, "--host", "node-1"); code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	if err := os.WriteFile(filepath.Join(ws, "host.yaml"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(initEnv(nil), "init", "--dir", ws, "--host", "node-1", "--domain", "example.com")
	if code != ExitInvalid || !strings.Contains(errs, "already exist") || read(t, filepath.Join(ws, "host.yaml")) != "mine" {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(ws, "baseline.yaml")); err == nil {
		t.Fatal("a refused init wrote a file")
	}
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errs = run(initEnv(nil), "init", "--dir", open, "--host", "node-1")
	if code != ExitUnmet || !strings.Contains(errs, "chmod 700") || mode(t, open) != 0o755 {
		t.Fatalf("exit %d mode %o: %s", code, mode(t, open), errs)
	}
}

func TestInitRefusesBadInputBeforeCreatingAnything(t *testing.T) {
	root := workspaceRoot(t)
	doc := filepath.Join(root, "ticket.txt")
	if err := os.WriteFile(doc, []byte("approved"), 0o644); err != nil {
		t.Fatal(err)
	}
	approval := []string{"--approval-document", doc, "--approved-by", "A, lead", "--reference", "CHG-1", "--valid-days", "7"}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"wildcard":               {[]string{"--domain", "*.example.com"}, ExitInvalid, "wildcard"},
		"bad domain":             {[]string{"--domain", "exa mple"}, ExitInvalid, "domain"},
		"bad account":            {append([]string{"--account", "12"}, approval...), ExitInvalid, "12 digits"},
		"cluster needs approval": {[]string{"--cluster", "prod"}, ExitUnauthorized, "--approval-document"},
		"account needs approval": {[]string{"--account", "123456789012"}, ExitUnauthorized, "--approval-document"},
		"half an approval":       {[]string{"--cluster", "prod", "--approval-document", doc}, ExitUnauthorized, "--approved-by"},
		"window too long":        {[]string{"--cluster", "prod", "--approval-document", doc, "--approved-by", "a", "--reference", "r", "--valid-days", "91"}, ExitInvalid, "90"},
		"shell in cluster":       {append([]string{"--cluster", "a;id"}, approval...), ExitInvalid, "cluster"},
		"bad resolver":           {[]string{"--domain", "example.com", "--dns-resolver", "nope"}, ExitInvalid, "resolver"},
	} {
		ws := filepath.Join(root, strings.ReplaceAll(name, " ", "-"))
		code, _, errs := run(initEnv(nil), append([]string{"init", "--dir", ws}, tc.args...)...)
		if code != tc.code || !strings.Contains(errs, tc.want) {
			t.Errorf("%s: exit %d, want %d with %q: %s", name, code, tc.code, tc.want, errs)
		}
		if _, err := os.Stat(ws); err == nil {
			t.Errorf("%s: created the workspace before refusing", name)
		}
	}
}

func TestInitEveryProfileValidatesWithoutEditing(t *testing.T) {
	root := workspaceRoot(t)
	ws := filepath.Join(root, "ws")
	doc := filepath.Join(root, "My Approval (v2).txt")
	if err := os.WriteFile(doc, []byte("approved by the lead\n"), 0o664); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(initEnv(nil), "init", "--dir", ws, "--domain", "api.example.com", "--domain=example.com",
		"--cluster", "arn:aws:eks:ap-south-1:123456789012:cluster/stage", "--account", "123456789012", "--host", "node-1",
		"--approval-document", doc, "--approved-by", `A: "lead" #1`, "--reference", "CHG-1", "--valid-days", "30",
		"--dns-resolver", "192.0.2.53")
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, cfg := range []string{"baseline.yaml", "k8s.yaml", "aws.yaml", "host.yaml"} {
		if code, o, e := run(initEnv(nil), "validate", "--config", filepath.Join(ws, cfg)); code != ExitOK {
			t.Errorf("%s does not validate: %d %s%s", cfg, code, o, e)
		}
	}
	if got := read(t, filepath.Join(ws, "approvals", "My-Approval--v2-.txt")); got != "approved by the lead\n" {
		t.Errorf("the approval was altered: %q", got)
	}
	if !strings.Contains(read(t, filepath.Join(ws, "k8s.yaml")), "stage") || strings.Contains(read(t, filepath.Join(ws, "k8s.yaml")), "arn:") {
		t.Error("the EKS ARN was not reduced to the cluster name")
	}
	if strings.Contains(out, "add --domain") {
		t.Errorf("the parent is already declared: %s", out)
	}
	code, out, _ = run(initEnv(nil), "init", "--dir", filepath.Join(root, "ws2"), "--domain", "api.example.com")
	if code != ExitOK || !strings.Contains(out, "--domain example.com") {
		t.Errorf("no parent hint: %d %s", code, out)
	}
}

// The generated script is what a new user runs, so it is run here against a
// stand-in binary and stand-in cluster tools.
type scriptRun struct {
	root, ws, bin string
}

func newScriptRun(t *testing.T, args ...string) scriptRun {
	t.Helper()
	root := workspaceRoot(t)
	r := scriptRun{root: root, ws: filepath.Join(root, "ws with space"), bin: filepath.Join(root, "bin")}
	doc := filepath.Join(root, "a.txt")
	if err := os.WriteFile(doc, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	args = append([]string{"init", "--dir", r.ws, "--approval-document", doc, "--approved-by", "a", "--reference", "r", "--valid-days", "1"}, args...)
	if code, out, errs := run(initEnv(nil), args...); code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	if err := os.Mkdir(r.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	r.stub(t, "kubectl", `if [ "$1" = config ]; then [ -n "$FAKE_CONTEXT" ] || exit 1; echo "$FAKE_CONTEXT"; else echo "kubectl $*" >> "`+root+`/calls"; echo '{"items":[]}'; fi`)
	r.stub(t, "infraguard", `echo "$*" >> "`+root+`/calls"
case "$1" in
validate) exit "${FAKE_VALIDATE:-0}" ;;
correlate) exit "${FAKE_CORRELATE:-0}" ;;
esac
echo "report /r/$$/report.json"; exit "${FAKE_AUDIT:-5}"`)
	return r
}

func (r scriptRun) stub(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func (r scriptRun) run(vars ...string) (string, int, string) {
	_ = os.Remove(filepath.Join(r.root, "calls"))
	cmd := exec.Command("bash", filepath.Join(r.ws, "run.sh"))
	cmd.Env = append(append(os.Environ(), "PATH="+r.bin+":"+os.Getenv("PATH"), "INFRAGUARD=infraguard", "INFRAGUARD_KUBE_CONTEXT=",
		"INFRAGUARD_UNSAFE_LEGACY_COLLECTION=1"), vars...)
	out, _ := cmd.CombinedOutput()
	calls, _ := os.ReadFile(filepath.Join(r.root, "calls"))
	return string(out), cmd.ProcessState.ExitCode(), string(calls)
}

func TestRunScriptCollectsNothingWithoutTheUnsafeOptIn(t *testing.T) {
	r := newScriptRun(t, "--cluster", "stage")
	out, code, calls := r.run("FAKE_CONTEXT=stage", "INFRAGUARD_UNSAFE_LEGACY_COLLECTION=")
	if code != engine.ExitIncomplete || strings.Contains(calls, "kubectl get") || strings.Contains(calls, "audit ") {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
}

func TestRunScriptNeverAuditsTheWrongCluster(t *testing.T) {
	bare := newScriptRun(t, "--cluster", "stage")
	for _, context := range []string{"", "prod", "stage-2"} {
		out, code, calls := bare.run("FAKE_CONTEXT=" + context)
		if code != engine.ExitIncomplete || strings.Contains(calls, "kubectl get") || strings.Contains(calls, "audit ") {
			t.Errorf("context %q: exit %d\n%s\n%s", context, code, out, calls)
		}
	}
	out, code, calls := bare.run("FAKE_CONTEXT=dev/stage")
	if code != engine.ExitFindings || !strings.Contains(calls, "--context dev/stage") || !strings.Contains(calls, "audit ") {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
	if !strings.Contains(read(t, filepath.Join(bare.ws, "snapshots", "k8s.json")), `"target": "stage"`) {
		t.Fatal("the snapshot does not name its cluster")
	}

	arn := "arn:aws:eks:us-east-1:123456789012:cluster/Stage"
	exact := newScriptRun(t, "--cluster", arn)
	if out, code, calls := exact.run("FAKE_CONTEXT=arn:aws:eks:eu-west-1:999999999999:cluster/Stage"); code != engine.ExitIncomplete || strings.Contains(calls, "kubectl get") {
		t.Fatalf("another account's cluster was accepted: %d %s", code, out)
	}
	if out, code, _ := exact.run("FAKE_CONTEXT=" + arn); code != engine.ExitFindings {
		t.Fatalf("exit %d %s", code, out)
	}
	// An explicit context is the operator's own statement.
	if out, code, _ := exact.run("FAKE_CONTEXT=my-alias", "INFRAGUARD_KUBE_CONTEXT=my-alias"); code != engine.ExitFindings {
		t.Fatalf("exit %d %s", code, out)
	}
}

func TestRunScriptReportsWhatWasNotAssessed(t *testing.T) {
	r := newScriptRun(t, "--cluster", "stage", "--domain", "example.com")
	out, code, calls := r.run("FAKE_CONTEXT=stage", "FAKE_VALIDATE=3")
	if code != engine.ExitIncomplete || strings.Contains(calls, "kubectl get") || !strings.Contains(out, "expired") {
		t.Fatalf("collected without a valid grant: %d\n%s\n%s", code, out, calls)
	}
	out, code, _ = r.run("FAKE_CONTEXT=wrong")
	if code != engine.ExitIncomplete || !strings.Contains(out, "NOT ASSESSED: k8s.yaml") {
		t.Fatalf("findings elsewhere hid a skipped audit: %d\n%s", code, out)
	}
	if out, code, _ = r.run("FAKE_CONTEXT=stage", "FAKE_AUDIT=0", "FAKE_CORRELATE=2"); code != 2 {
		t.Fatalf("a failed correlate was ignored: %d\n%s", code, out)
	}
	if out, code, calls = r.run("FAKE_CONTEXT=stage", "INFRAGUARD=no-such-binary"); code == 0 || calls != "" || !strings.Contains(out, "INFRAGUARD=") {
		t.Fatalf("collected with no binary to audit with: %d\n%s", code, out)
	}
}

func TestInitFriendlyRefusals(t *testing.T) {
	root := workspaceRoot(t)
	ws := filepath.Join(root, "ws")
	for _, args := range [][]string{
		{"--project", "bad name!", "--host", "a"}, {"--this-host", "--host", "mine"},
	} {
		if code, _, errs := run(initEnv(nil), append([]string{"init", "--dir", ws}, args...)...); code != ExitInvalid {
			t.Errorf("%v: exit %d %s", args, code, errs)
		}
		if _, err := os.Stat(ws); err == nil {
			t.Errorf("%v: left directories behind", args)
		}
	}
	code, out, errs := run(initEnv(nil), "init", "--dir", ws, "--domain", "a.example.com, example.com")
	if code != ExitOK || !strings.Contains(out, "'"+ws+"/run.sh'") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	if code, _, errs := run(initEnv(nil), "init", "--dir", ws, "--host", "a"); code != ExitInvalid || !strings.Contains(errs, "new --dir") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(initEnv(nil), "init", "--dir", link, "--host", "a"); code != ExitUnmet || !strings.Contains(errs, "symbolic link") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if code, _, errs := run(initEnv(nil), "init", "--nope"); code != ExitInvalid || !strings.Contains(errs, "help init") {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestInitWebPrivateAndExceptions(t *testing.T) {
	root := workspaceRoot(t)
	ws := filepath.Join(root, "ws")
	doc := filepath.Join(root, "a.txt")
	if err := os.WriteFile(doc, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(initEnv(nil), "init", "--dir", ws, "--domain", "example.com", "--web-domain", "api.example.com",
		"--private-domain", "int.example.com", "--cidr", "10.20.0.0/24",
		"--approval-document", doc, "--approved-by", "a", "--reference", "r", "--valid-days", "3")
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, cfg := range []string{"baseline.yaml", "web.yaml", "private.yaml"} {
		if code, o, e := run(initEnv(nil), "validate", "--config", filepath.Join(ws, cfg)); code != ExitOK {
			t.Errorf("%s does not validate: %d %s%s", cfg, code, o, e)
		}
		if !strings.Contains(read(t, filepath.Join(ws, cfg)), "exceptions_file: exceptions.yaml") {
			t.Errorf("%s has no exceptions file", cfg)
		}
		if !strings.Contains(read(t, filepath.Join(ws, "run.sh")), cfg) {
			t.Errorf("run.sh does not audit %s", cfg)
		}
	}
	if strings.Contains(read(t, filepath.Join(ws, "web.yaml")), "email") {
		t.Error("web hosts must not get the email checks")
	}
	if mode(t, filepath.Join(ws, "exceptions.yaml")) != 0o600 {
		t.Error("exceptions.yaml is not private")
	}
	for name, args := range map[string][]string{
		"private without range": {"--private-domain", "int.example.com"},
		"range without name":    {"--cidr", "10.0.0.0/8"},
		"public range":          {"--private-domain", "int.example.com", "--cidr", "8.8.8.0/24"},
		"host bits set":         {"--private-domain", "int.example.com", "--cidr", "10.20.1.1/16"},
		"listed twice":          {"--domain", "example.com", "--web-domain", "example.com"},
		"range too large":       {"--private-domain", "int.example.com", "--cidr", "10.20.0.0/16"},
	} {
		dir := filepath.Join(root, strings.ReplaceAll(name, " ", "-"))
		full := append([]string{"init", "--dir", dir, "--approval-document", doc, "--approved-by", "a", "--reference", "r", "--valid-days", "3"}, args...)
		if code, _, errs := run(initEnv(nil), full...); code != ExitInvalid {
			t.Errorf("%s: exit %d %s", name, code, errs)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%s: created the workspace", name)
		}
	}
}

// A workspace that fails its own validation must not leave empty folders behind.
func TestInitRemovesWhatItCreatedWhenValidationFails(t *testing.T) {
	root := workspaceRoot(t)
	ws := filepath.Join(root, "ws")
	e := initEnv(nil)
	e.Open = func(context.Context, string, authz.Clock) (*authz.Run, error) {
		return nil, &config.Error{Kind: config.Invalid, Field: "test", Msg: "forced"}
	}
	if code, _, errs := run(e, "init", "--dir", ws, "--host", "node-1"); code != ExitInvalid {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(ws); err == nil {
		t.Fatal("the workspace was left behind")
	}
}

func TestInitRefusesASymlinkedApprovalDocument(t *testing.T) {
	root := workspaceRoot(t)
	doc, link, ws := filepath.Join(root, "a.txt"), filepath.Join(root, "link.txt"), filepath.Join(root, "ws")
	if err := os.WriteFile(doc, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(doc, link); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(initEnv(nil), "init", "--dir", ws, "--account", "123456789012",
		"--approval-document", link, "--approved-by", "a", "--reference", "r", "--valid-days", "1")
	if code != ExitInvalid || !strings.Contains(errs, "symbolic link") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(ws); err == nil {
		t.Error("created the workspace")
	}
}

func TestInitNamesTheProjectAfterTheWorkspace(t *testing.T) {
	root := workspaceRoot(t)
	for _, c := range []struct{ dir, flag, want string }{
		{"My_Workspace (2)", "", "my-workspace-2"},
		{"___", "", "infraguard"},
		{strings.Repeat("a", 63) + "-b", "", strings.Repeat("a", 63)},
		{"other", "chosen", "chosen"},
	} {
		ws := filepath.Join(root, c.dir)
		args := []string{"init", "--dir", ws, "--host", "node-1"}
		if c.flag != "" {
			args = append(args, "--project", c.flag)
		}
		if code, out, errs := run(initEnv(nil), args...); code != ExitOK {
			t.Fatalf("%q: exit %d: %s%s", c.dir, code, out, errs)
		}
		if cfg := read(t, filepath.Join(ws, "host.yaml")); !strings.Contains(cfg, "name: "+c.want+"\n") {
			t.Errorf("%q: want project %q:\n%s", c.dir, c.want, cfg)
		}
	}
}

func TestRunScriptRemovesItsLogWhenInterrupted(t *testing.T) {
	r := newScriptRun(t, "--domain", "example.com")
	r.stub(t, "infraguard", `kill -TERM "$PPID"`)
	tmp := filepath.Join(r.root, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	out, code, _ := r.run("TMPDIR=" + tmp)
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if code != 143 || len(left) != 0 {
		t.Fatalf("exit %d, left %v\n%s", code, left, out)
	}
}

func TestRunScriptStopsAtTheWrongAccount(t *testing.T) {
	r := newScriptRun(t, "--account", "123456789012")
	r.stub(t, "aws", `echo "aws $*" >> "`+r.root+`/calls"; echo '{"Account": "999999999999"}'`)
	out, code, calls := r.run()
	if code != engine.ExitIncomplete || strings.Contains(calls, "aws iam") || strings.Contains(calls, "audit ") {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
}

func TestInitSizesMaxTargetsToTheHosts(t *testing.T) {
	root := workspaceRoot(t)
	hosts := func(prefix string, n int) string {
		list := make([]string, n)
		for i := range list {
			list[i] = fmt.Sprintf("%s%d.example.com", prefix, i)
		}
		return strings.Join(list, ",")
	}
	ws := filepath.Join(root, "ws")
	code, out, errs := run(initEnv(nil), "init", "--dir", ws, "--domain", hosts("b", 101), "--web-domain", hosts("w", 1000))
	if code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for name, want := range map[string]string{"baseline.yaml": "max_targets: 101\n", "web.yaml": "max_targets: 1000\n"} {
		if cfg := read(t, filepath.Join(ws, name)); !strings.Contains(cfg, want) {
			t.Errorf("%s lacks %q", name, want)
		}
	}
	for _, flag := range []string{"--domain", "--web-domain"} {
		other := filepath.Join(root, "big"+flag)
		code, _, errs = run(initEnv(nil), "init", "--dir", other, flag, hosts("h", 1001))
		if code != ExitInvalid || !strings.Contains(errs, "1000") || !strings.Contains(errs, flag) {
			t.Fatalf("%s: exit %d: %s", flag, code, errs)
		}
		if _, err := os.Stat(other); err == nil {
			t.Fatal("a refused init created the workspace")
		}
	}
}

func TestRunScriptSaysWhereToReadTheFindings(t *testing.T) {
	r := newScriptRun(t, "--domain", "example.com")
	r.stub(t, "infraguard", `case "$1" in
validate) exit 0 ;;
esac
echo "report /r/1/report.json"; echo "report_html /r/1/report.html"; exit 5`)
	out, code, _ := r.run()
	if code != engine.ExitFindings || !strings.HasSuffix(strings.TrimSpace(out), "Read the findings and fixes in:\n  /r/1/report.html") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

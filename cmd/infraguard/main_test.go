package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ig-bin")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "infraguard")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func runBinary(t *testing.T, env []string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

const valid = `version: 1
project: {name: example-audit, environment: production}
scope: {domains: [example.com]}
assessment: {activity: baseline, network: public, modules: [dns]}
`

func TestBinaryExitCodesAndNoSecretLeak(t *testing.T) { // AT-17, N30
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const secret = "SEEDSECRET123"
	put := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := put("good.yaml", valid)
	cases := []struct {
		env  []string
		args []string
		want int
	}{
		{nil, []string{"validate", "--config", good}, 0},
		{[]string{"HTTP_PROXY=http://u:" + secret + "@192.0.2.1", "HTTPS_PROXY=x"}, []string{"validate", "--config", good}, 0},
		{[]string{"GODEBUG=" + secret}, []string{"version"}, 6},
		{[]string{"SSL_CERT_FILE=" + secret, "SSL_CERT_DIR=" + secret}, []string{"doctor"}, 0},
		{nil, []string{secret}, 2},
		{nil, []string{"validate", "--password=" + secret}, 2},
		{nil, []string{"validate", "--config", filepath.Join(dir, secret)}, 2},
		{nil, []string{"validate", "--config", put("a", valid+secret+": 1\n")}, 2},
		{nil, []string{"validate", "--config", put("b", valid+"secrets: {shodan_api_key_env: "+secret+"-x}\n")}, 2},
		{nil, []string{"validate", "--config", put("c", "version: ["+secret+"\n")}, 2},
		{nil, []string{"validate", "--config", put("d", strings.Replace(valid, "[dns]", "["+secret+"]", 1))}, 2},
	}
	for i, c := range cases {
		code, out := runBinary(t, c.env, c.args...)
		if code != c.want {
			t.Errorf("case %d: exit %d, want %d: %s", i, code, c.want, out)
		}
		if strings.Contains(out, secret) {
			t.Errorf("case %d leaks the seeded secret: %s", i, out)
		}
	}
}

// AT-21: from M1-D the binary links netguard, so it holds networking code. It
// must reach it only through netguard. Of everything that is not the standard
// library, only internal/collect may import os/exec, for `scan` (ADR-0015).
// That the built `audit` sends nothing is shown by TestShippedAuditSendsNoPacket.
func TestShippedBinaryNetworksOnlyThroughNetguard(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", `{{.ImportPath}} {{.Standard}} {{join .Imports " "}}`, ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	const module = "github.com/umairmd385/infraguard/"
	var seen []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg, rest, _ := strings.Cut(line, " ")
		standard, imports, _ := strings.Cut(rest, " ")
		seen = append(seen, pkg)
		if pkg == "plugin" {
			t.Errorf("binary imports %s", pkg)
		}
		if standard != "true" && pkg != module+"internal/collect" && slices.Contains(strings.Fields(imports), "os/exec") {
			t.Errorf("%s imports os/exec", pkg)
		}
		if !strings.HasPrefix(pkg, module) || pkg == module+"internal/netguard" {
			continue
		}
		for _, imp := range strings.Fields(imports) {
			if slices.Contains([]string{"net", "net/http", "crypto/tls", "github.com/miekg/dns"}, imp) {
				t.Errorf("%s imports %s", pkg, imp)
			}
		}
	}
	if !slices.Contains(seen, module+"internal/cli") || !slices.Contains(seen, module+"internal/netguard") {
		t.Fatal("dependency list looks wrong")
	}
}

func TestBinaryOutputFailureIsExit1(t *testing.T) { // H01
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("/dev/full is not available")
	}
	defer full.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close() // writing now raises EPIPE, and SIGPIPE unless ignored
	defer w.Close()
	for name, stdout := range map[string]*os.File{"/dev/full": full, "closed pipe": w} {
		cmd := exec.Command(binary, "version")
		cmd.Env = []string{}
		cmd.Stdout = stdout
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("%s: %v, want exit status 1", name, err)
		}
	}
}

// H03 with real execution: a 386 build runs on an amd64 kernel.
func TestUnsupportedArchitectureBinaryRefuses(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("needs linux/amd64 to execute a 386 binary")
	}
	bin386 := filepath.Join(t.TempDir(), "ig386")
	build := exec.Command("go", "build", "-o", bin386, ".")
	build.Env = append(os.Environ(), "GOARCH=386", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	for args, want := range map[string]int{"version": 0, "doctor": 6, "validate --config=x": 6} {
		cmd := exec.Command(bin386, strings.Fields(args)...)
		cmd.Env = []string{}
		out, err := cmd.CombinedOutput()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Skipf("this kernel cannot execute 386 binaries: %v", err)
		}
		if code != want {
			t.Errorf("%s: exit %d, want %d: %s", args, code, want, out)
		}
	}
}

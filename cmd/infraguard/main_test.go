package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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
		{[]string{"SSL_CERT_FILE=" + secret}, []string{"doctor"}, 6},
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

// AT-21 for M1-A: the shipped binary has no means to reach a target or run a
// program.
func TestShippedBinaryHasNoNetworkOrExecCapability(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "example.invalid/infraguard/internal/cli") {
		t.Fatal("dependency list looks wrong")
	}
	for _, banned := range []string{"net", "net/http", "crypto/tls", "os/exec", "plugin"} {
		if slices.Contains(deps, banned) {
			t.Errorf("binary imports %s", banned)
		}
	}
}

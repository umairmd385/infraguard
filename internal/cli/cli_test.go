package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/platform"
)

const valid = `version: 1
project: {name: example-audit, environment: production}
scope: {domains: [example.com]}
assessment: {activity: baseline, network: public, modules: [dns, tls]}
`

func env(vars map[string]string) Env {
	ok := func() error { return nil }
	return Env{
		LookupEnv: func(k string) (string, bool) { v, found := vars[k]; return v, found },
		System:    platform.System{GOOS: "linux", GOARCH: "amd64", Openat2: ok, RenameNoReplace: ok, FileModes: ok},
		Load:      config.Load,
	}
}

func run(e Env, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb, e)
	return code, out.String(), errb.String()
}

func file(t *testing.T, body string) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExitCodes(t *testing.T) {
	good := file(t, valid)
	private := file(t, strings.Replace(valid, "network: public", "network: private", 1))
	bad := file(t, valid+"extra: 1\n")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"version"}, 0},
		{[]string{"help"}, 0},
		{[]string{"doctor"}, 0},
		{[]string{"validate", "--config", good}, 0},
		{[]string{"validate", "--config=" + good}, 0},
		{[]string{"validate", "--config", private}, 3},
		{[]string{"validate", "--config", bad}, 2},
		{[]string{"validate", "--config", good + ".none"}, 2},
		{nil, 2},
		{[]string{"validate"}, 2},
		{[]string{"validate", "--config"}, 2},
		{[]string{"validate", "--config="}, 2},
		{[]string{"validate", "--config", good, "--activity", "active"}, 2},
		{[]string{"version", "x"}, 2},
		{[]string{"doctor", "--fix"}, 2},
		{[]string{"audit", "--config", good}, 2},
		{[]string{"plan"}, 2},
	} {
		if code, _, errs := run(env(nil), c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.want, errs)
		}
	}
}

func TestValidateDoesNotOverclaim(t *testing.T) {
	_, out, _ := run(env(nil), "validate", "--config", file(t, valid))
	for _, want := range []string{"configuration valid", "Not checked", "grants", "No assessment"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	private := file(t, strings.Replace(valid, "network: public", "network: private", 1)+
		"authorization: {grants_file: g.yaml, grant_id: G1}\n")
	code, out, errs := run(env(nil), "validate", "--config", private)
	if code != 3 || out != "" || !strings.Contains(errs, "NOT VERIFIED") || strings.Contains(errs, "REDACTED") {
		t.Errorf("code %d, out %q, errs %q", code, out, errs)
	}
}

func TestEnvironmentRefusedBeforeAnyCommand(t *testing.T) { // N30
	for _, k := range []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		for _, cmd := range []string{"version", "doctor", "validate"} {
			e := env(map[string]string{k: "x"})
			e.Load = func(string) (*config.Config, error) { t.Fatal("config was read"); return nil, nil }
			if code, _, _ := run(e, cmd); code != 6 {
				t.Errorf("%s %s: exit %d, want 6", k, cmd, code)
			}
		}
	}
}

func TestDoctorFailsClosed(t *testing.T) { // AT-24
	e := env(nil)
	e.System.GOOS = "darwin"
	if code, out, _ := run(e, "doctor"); code != 6 || !strings.Contains(out, "FAIL") {
		t.Errorf("exit %d: %s", code, out)
	}
}

func TestPanicBecomesExit1WithoutItsValue(t *testing.T) {
	e := env(nil)
	e.Load = func(string) (*config.Config, error) { panic("SEEDSECRET") }
	code, out, errs := run(e, "validate", "--config", "x")
	if code != 1 || strings.Contains(out+errs, "SEEDSECRET") {
		t.Errorf("exit %d: %s%s", code, out, errs)
	}
}

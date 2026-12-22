package platform

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func ok() error { return nil }

func system() System {
	return System{GOOS: "linux", GOARCH: "amd64", Openat2: ok, RenameNoReplace: ok, FileModes: ok}
}

func TestSupported(t *testing.T) { // AT-24, O-7
	for _, a := range []string{"amd64", "arm64"} {
		if err := Supported("linux", a); err != nil {
			t.Errorf("linux/%s: %v", a, err)
		}
	}
	for _, c := range [][2]string{{"darwin", "arm64"}, {"windows", "amd64"}, {"linux", "386"}, {"linux", "riscv64"}} {
		if Supported(c[0], c[1]) == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestProbeRefusesEachMissingFeature(t *testing.T) { // AT-24
	if !Passed(Probe(system())) {
		t.Fatal("healthy system refused")
	}
	bad := func() error { return errors.New("not available") }
	for name, mutate := range map[string]func(*System){
		"openat2":  func(s *System) { s.Openat2 = bad },
		"rename":   func(s *System) { s.RenameNoReplace = bad },
		"modes":    func(s *System) { s.FileModes = bad },
		"nil func": func(s *System) { s.Openat2 = nil },
		"platform": func(s *System) { s.GOOS = "darwin" },
	} {
		s := system()
		mutate(&s)
		if Passed(Probe(s)) {
			t.Errorf("%s: passed", name)
		}
	}
	if Passed(nil) {
		t.Error("no results must not pass")
	}
}

func TestRealHostProbes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	for _, r := range Probe(Host()) {
		if !r.OK {
			t.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
}

func TestCheckEnv(t *testing.T) { // N30
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	if err := CheckEnv(env(map[string]string{
		"HTTP_PROXY":    "x",
		"PATH":          "y",
		"SSL_CERT_FILE": "/custom/ca.pem",
		"SSL_CERT_DIR":  "/custom/certs",
	})); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"SEEDSECRET", ""} {
		err := CheckEnv(env(map[string]string{"GODEBUG": v}))
		if err == nil || !strings.Contains(err.Error(), "GODEBUG") || strings.Contains(err.Error(), "SEEDSECRET") {
			t.Errorf("GODEBUG=%q: %v", v, err)
		}
	}
}

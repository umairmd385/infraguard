package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditRefusesAHostThatFailsAPlatformProbe(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("host.json", `{"sysctl":{"kptr_restrict":2,"suid_dumpable":0}}`)
	cfg := write("host.yaml", `version: 1
project: {name: probe, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [host-sysctl]}
infra: {snapshot_file: host.json}
reporting: {output_directory: ./reports}
`)
	e := env(nil)
	e.System.RenameNoReplace = func() error { return errors.New("rename without replace is not supported") }
	code, _, errs := run(e, "audit", "--config", cfg)
	if code != ExitUnmet {
		t.Fatalf("exit %d, want %d: %s", code, ExitUnmet, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "reports")); err == nil {
		t.Fatal("audit created output before refusing")
	}
	if code, _, errs := run(env(nil), "audit", "--config", cfg); code != 0 {
		t.Fatalf("healthy host: exit %d: %s", code, errs)
	}
}

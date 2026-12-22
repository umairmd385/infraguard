package repo

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

type capture struct {
	spec   sandbox.Spec
	config string
	err    error
	runs   int
}

func (c *capture) Run(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	c.spec, c.runs = spec, c.runs+1
	b, _ := os.ReadFile(filepath.Join(spec.InputDir, "gitleaks.toml"))
	c.config = string(b)
	return sandbox.Result{Stdout: []byte("[]")}, c.err
}

func scanWith(t *testing.T, dir string, c *capture) Output {
	t.Helper()
	return scan(context.Background(), Request{RepoDir: dir, Runner: c}, sandbox.Entry{Name: "gitleaks"}, "/usr/bin/gitleaks")
}

func TestScanObeysNothingFromTheRepository(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".gitleaks.toml", ".gitleaksignore"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("hostile"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &capture{}
	if out := scanWith(t, dir, c); out.Check.State != findings.Pass {
		t.Fatalf("check = %+v", out.Check)
	}
	flags := strings.Join(c.spec.Flags, " ")
	for _, want := range []string{"--config /input/gitleaks.toml", "--ignore-gitleaks-allow", "--gitleaks-ignore-path /input"} {
		if !strings.Contains(flags, want) {
			t.Errorf("flags lack %q: %s", want, flags)
		}
	}
	if !strings.Contains(c.config, "useDefault = true") {
		t.Errorf("config = %q", c.config)
	}
	if !slices.Equal(c.spec.MaskFiles, []string{".gitleaksignore"}) || c.spec.CheckID != "repo.secrets" {
		t.Errorf("mask=%q check=%q", c.spec.MaskFiles, c.spec.CheckID)
	}
	if _, err := os.Stat(c.spec.InputDir); !os.IsNotExist(err) {
		t.Errorf("configuration directory left behind: %v", err)
	}
}

func TestScanWithoutIgnoreFileMasksNothing(t *testing.T) {
	c := &capture{}
	scanWith(t, t.TempDir(), c)
	if c.runs != 1 || len(c.spec.MaskFiles) != 0 {
		t.Fatalf("runs=%d mask=%q", c.runs, c.spec.MaskFiles)
	}
}

// Masking through a link would hide whatever it points at.
func TestScanSkipsWhenTheIgnoreFileCannotBeMasked(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("secrets.env", filepath.Join(dir, ".gitleaksignore")); err != nil {
		t.Fatal(err)
	}
	c := &capture{}
	out := scanWith(t, dir, c)
	if c.runs != 0 || out.Check.State != findings.Skipped || out.Check.Reason != "repository_ignore_file" {
		t.Fatalf("runs=%d check=%+v", c.runs, out.Check)
	}
}

func TestScanIsSkippedWithoutAProvenSandbox(t *testing.T) {
	out := scanWith(t, t.TempDir(), &capture{err: sandbox.ErrCanary})
	if out.Check.State != findings.Skipped || out.Check.Reason != "sandbox_canary_failed" {
		t.Fatalf("check = %+v", out.Check)
	}
}

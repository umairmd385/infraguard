//go:build linux

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/protection"
)

func TestLivePlanRefusesUnauthorizedSourceBeforeExport(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "vault")
	if err := os.Mkdir(vault, 0700); err != nil {
		t.Fatal(err)
	}
	if err := protection.InitializeVault(vault); err != nil {
		t.Fatal(err)
	}
	plan := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(plan, []byte(`{"version":1,"sources":[{"id":"example","config":"denied.yaml"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	env := Env{System: platform.System{GOOS: "linux", GOARCH: "amd64"},
		Open: func(context.Context, string, authz.Clock) (*authz.Run, error) {
			calls++
			return nil, errors.New("authorization denied")
		}}
	destination := filepath.Join(dir, "result.enc")
	sink := output.New(io.Discard)
	code := runUnifiedLive(offlineFlags{livePlan: plan, sealVault: vault, out: destination, allowLive: true}, env, sink, sink)
	if code != ExitUnauthorized || calls != 1 {
		t.Fatalf("code %d, authorization calls %d", code, calls)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("unauthorized plan created an export")
	}
}

func TestLiveScopeRejectsExpiredAndChangedGrants(t *testing.T) {
	for _, expired := range []bool{true, false} {
		t.Run(map[bool]string{true: "expired", false: "changed"}[expired], func(t *testing.T) {
			expires := time.Now().Add(time.Hour)
			if expired {
				expires = time.Now().Add(-time.Minute)
			}
			config := granted(t, expires, "")
			dir := filepath.Dir(config)
			vault := filepath.Join(dir, "vault")
			if err := os.Mkdir(vault, 0700); err != nil {
				t.Fatal(err)
			}
			if err := protection.InitializeVault(vault); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(config)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, []byte("reporting: {confidential: true, output_directory: reports, key_vault: vault}\n")...)
			if err = os.WriteFile(config, raw, 0600); err != nil {
				t.Fatal(err)
			}
			run, err := authz.Open(t.Context(), config, authz.SystemClock())
			if expired {
				if err == nil {
					run.Cancel()
					t.Fatal("expired grant accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer run.Cancel()
			if _, ok := liveScope("domain", run); !ok {
				t.Fatal("valid scoped grant refused")
			}
			if err = os.WriteFile(filepath.Join(dir, "g.yaml"), []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, ok := liveScope("domain", run); ok {
				t.Fatal("changed grant accepted")
			}
		})
	}
}

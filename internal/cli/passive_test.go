//go:build linux && !infraguard_testchecks

package cli

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/inventory"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/sandbox"
	"github.com/umairmd385/infraguard/internal/store"
)

type stubProviderClient struct {
	fn func(ctx context.Context, h netguard.Handle, provider, path string, query url.Values, headers map[string]string) (netguard.ProviderResponse, error)
}

func (s stubProviderClient) ProviderGet(ctx context.Context, h netguard.Handle, provider, path string, query url.Values, headers map[string]string) (netguard.ProviderResponse, error) {
	return s.fn(ctx, h, provider, path, query, headers)
}

type stubSandboxRunner struct{}

func (stubSandboxRunner) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	return sandbox.Result{}, nil
}

func writePassiveTestConfig(t *testing.T, body string) (string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "passive.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, filepath.Join(dir, "reports")
}

func TestPassiveValidateAndPlan(t *testing.T) {
	p, _ := writePassiveTestConfig(t, `version: 1
project: {name: passive-cli, environment: test}
scope: {domains: [example.com]}
assessment: {activity: passive, network: provider, modules: [discovery]}
passive: {providers: [shodan, subfinder]}
reporting: {output_directory: ./reports}
secrets: {shodan_api_key_env: INFRAGUARD_TEST_SHODAN_KEY}
`)

	e := env(nil)
	code, out, diag := run(e, "validate", "--config", p)
	if code != ExitOK {
		t.Fatalf("validate exit=%d out=%s diag=%s", code, out, diag)
	}
	if !strings.Contains(out, "activity=passive network=provider") ||
		!strings.Contains(out, "passive discovery modules") {
		t.Fatalf("unexpected validate output:\n%s", out)
	}

	code, out, diag = run(e, "plan", "--config", p)
	if code != ExitOK {
		t.Fatalf("plan exit=%d out=%s diag=%s", code, out, diag)
	}
	for _, want := range []string{
		"check discovery.shodan example.com optional",
		"check discovery.subfinder example.com optional",
		"secret variable name configured for shodan: INFRAGUARD_TEST_SHODAN_KEY",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("plan output missing %q:\n%s", want, out)
		}
	}
}

func TestPassiveAuditEndToEndWithInventoryAndPublish(t *testing.T) {
	cfgBody := `version: 1
project: {name: passive-e2e, environment: test}
scope:
  domains: [example.com]
  exclude_domains: [secret.example.com]
assessment: {activity: passive, network: provider, modules: [discovery]}
passive: {providers: [shodan, censys, subfinder]}
dns: {resolver: "192.0.2.1:53"}
reporting: {output_directory: ./reports}
secrets: {shodan_api_key_env: INFRAGUARD_TEST_SHODAN_KEY}
`
	p, root := writePassiveTestConfig(t, cfgBody)

	// 1. Real CLI audit entrypoint with unconfigured keys/binaries: skips cleanly with zero network delay and publishes verified report.
	code, out, diag := run(env(nil), "audit", "--config", p)
	if code != engine.ExitIncomplete {
		t.Fatalf("cli audit exit=%d, want %d; out=%s diag=%s", code, engine.ExitIncomplete, out, diag)
	}
	runs, err := os.ReadDir(root)
	if err != nil || len(runs) != 1 {
		t.Fatalf("expected 1 run dir under %s: err=%v len=%d", root, err, len(runs))
	}

	// 2. End-to-end passive pipeline with real authz, netguard, inventory.Append, store.Publish, and S14 proof.
	e := env(map[string]string{
		"INFRAGUARD_TEST_SHODAN_KEY": "SHODAN_SECRET_VALUE_987",
		"INFRAGUARD_CENSYS_TOKEN":    "CENSYS_SECRET_VALUE_654",
	})
	runObj, err := authz.Open(t.Context(), p, authz.SystemClock())
	if err != nil {
		t.Fatalf("authz.Open: %v", err)
	}
	defer runObj.Cancel()

	// Point report root to a fresh directory on the qualified ext4 filesystem.
	root2 := filepath.Join(filepath.Dir(p), "reports-e2e")
	assessment := netguard.Begin(runObj, 30*time.Second)
	defer assessment.Cancel()
	guard, err := netguard.OpenIn(assessment, root2)
	if err != nil {
		t.Fatalf("netguard.OpenIn: %v", err)
	}
	defer guard.Close()

	settings := runObj.Settings()
	plan := planner.Build(runObj).Checks
	client := stubProviderClient{fn: func(_ context.Context, _ netguard.Handle, prov, path string, q url.Values, headers map[string]string) (netguard.ProviderResponse, error) {
		switch prov {
		case "shodan":
			if q.Get("key") != "SHODAN_SECRET_VALUE_987" || path != "/dns/domain/example.com" {
				t.Fatalf("unexpected shodan request: path=%q key=%q", path, q.Get("key"))
			}
			// Page 1 returns more=true; Page 2 finishes cleanly and mixes out-of-scope, excluded, and special-use entries.
			if q.Get("page") == "1" {
				return netguard.ProviderResponse{Status: 200, Body: []byte(`{"domain":"example.com","subdomains":["api","secret"],"more":true}`)}, nil
			}
			return netguard.ProviderResponse{Status: 200, Body: []byte(`{"domain":"example.com","subdomains":["cdn.example.com","db.local","evil.org"],"more":false}`)}, nil
		case "censys":
			if headers["Authorization"] != "Bearer CENSYS_SECRET_VALUE_654" {
				t.Fatalf("missing censys auth header")
			}
			// Simulate rate limit (429): must yield WARNING partial, never PASS or silent drop.
			return netguard.ProviderResponse{Status: 429}, nil
		default:
			t.Fatalf("unexpected provider %s", prov)
			return netguard.ProviderResponse{}, nil
		}
	}}

	t0 := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	got, discovered, _ := runPassiveChecksWith(assessment.Context(), runObj, guard, client, stubSandboxRunner{}, plan, e, settings, runObj.Exceptions(), t0)
	if len(got.Checks) != 3 ||
		got.Checks[0].State != findings.Pass ||
		got.Checks[1].State != findings.Warning || got.Checks[1].Reason != "provider_rate_limited" ||
		got.Checks[2].State != findings.Skipped || got.Checks[2].Reason != "binary_unavailable" {
		t.Fatalf("unexpected check outcomes: %+v", got.Checks)
	}
	if len(discovered) < 2 {
		t.Fatalf("expected >= 2 discovered assets, got %+v", discovered)
	}
	var names []string
	for _, d := range discovered {
		names = append(names, d.Name)
	}
	if !slices.Contains(names, "api.example.com") || !slices.Contains(names, "cdn.example.com") || slices.Contains(names, "secret.example.com") {
		t.Fatalf("unexpected discovered names: %v", names)
	}

	invDoc, trunc, err := inventory.Append(root2, discovered)
	if err != nil || trunc || len(invDoc.Assets) != len(discovered) {
		t.Fatalf("inventory.Append failed: len=%d trunc=%v err=%v", len(invDoc.Assets), trunc, err)
	}
	// Re-append at later timestamp t0+2h -> earliest FirstSeen must remain t0 (immutable).
	later := slices.Clone(discovered)
	for i := range later {
		later[i].FirstSeen = t0.Add(2 * time.Hour)
	}
	invDoc2, _, err := inventory.Append(root2, later)
	if err != nil || len(invDoc2.Assets) != len(discovered) || !invDoc2.Assets[0].FirstSeen.Equal(t0) {
		t.Fatalf("inventory re-append overwrote FirstSeen or duplicated: %+v err=%v", invDoc2.Assets, err)
	}

	merged, _, err := inventory.Merge(nil, discovered)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := engine.Assemble(runObj, got, "test", "linux/arm64", t0, t0.Add(time.Second))
	rep.Discovered = merged
	if _, err := guard.Publish(rep); err != nil {
		t.Fatalf("guard.Publish: %v", err)
	}
	res, err := store.Inspect(root2, runObj.RunID())
	if err != nil || !res.Published || res.Report == nil || len(res.Report.Discovered) != len(merged) {
		t.Fatalf("store.Inspect failed: res=%+v err=%v", res, err)
	}

	// Verify S14: writing inventory.json does not expand authz scope of runObj or a fresh Run.
	if runObj.AllowsName("api.example.com") || runObj.AllowsName("cdn.example.com") {
		t.Fatal("S14 violation: discovered names promoted into run scope")
	}
	rawInv, err := safefile.Read(filepath.Join(root2, "inventory.json"), 1<<20)
	if err != nil || !strings.Contains(string(rawInv), `"api.example.com"`) {
		t.Fatalf("inventory.json missing api.example.com: err=%v", err)
	}
	rawRep, err := safefile.Read(filepath.Join(root2, runObj.RunID(), "report.json"), 1<<20)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	if strings.Contains(string(rawRep), "SHODAN_SECRET_VALUE_987") || strings.Contains(string(rawRep), "CENSYS_SECRET_VALUE_654") {
		t.Fatal("report.json leaked provider secrets")
	}
}

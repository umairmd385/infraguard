package passive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

type fakeProviderClient struct {
	fn func(ctx context.Context, h netguard.Handle, provider, path string, query url.Values, headers map[string]string) (netguard.ProviderResponse, error)
}

func (f fakeProviderClient) ProviderGet(ctx context.Context, h netguard.Handle, provider, path string, query url.Values, headers map[string]string) (netguard.ProviderResponse, error) {
	return f.fn(ctx, h, provider, path, query, headers)
}

type fakeSandboxRunner struct {
	fn func(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error)
}

func (f fakeSandboxRunner) Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	return f.fn(ctx, spec)
}

// Note: real netguard.Handle cannot be constructed cleanly from outside netguard with Finished=false
// without a Guard; handle.Unfinished() is true on zero handle for native calls, so native tests
// either verify error behavior on zero handle or exercise Run/Parse/Attribute directly, while
// netguard+passive end-to-end integration runs in internal/cli or internal/netguard.
func TestAttributeFiltersOutOfScopeSpecialUseAndExclusions(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	raw := []string{
		"API.Example.com.",
		"api.example.com",
		"dev.example.com",
		"evil.org",
		"db.internal",
		"printer.local",
		"router.home.arpa",
		"not a host!",
		"excluded.example.com",
	}
	assets, dropped, capped := Attribute("example.com", []string{"excluded.example.com"}, raw, "provider:shodan", now)
	if capped {
		t.Fatal("unexpected capped=true")
	}
	if len(assets) != 2 {
		t.Fatalf("got %d assets (%+v), want 2", len(assets), assets)
	}
	if dropped != 6 {
		t.Fatalf("got dropped=%d, want 6", dropped)
	}
	for _, a := range assets {
		if a.Status != "discovered" || a.ParentDomain != "example.com" || !a.FirstSeen.Equal(now) {
			t.Fatalf("unexpected asset: %+v", a)
		}
	}
}

func TestShodanAndCensysParseAndBounds(t *testing.T) {
	// Malformed JSON -> error
	if _, err := (ShodanAdapter{}).Parse("example.com", http.StatusOK, []byte("{bad"), false, 100); err == nil {
		t.Fatal("expected error on malformed JSON")
	}
	// Trailing JSON -> error
	if _, err := (ShodanAdapter{}).Parse("example.com", http.StatusOK, []byte(`{"subdomains":[]}{}`), false, 100); err == nil {
		t.Fatal("expected error on trailing JSON")
	}
	// Non-200 error -> error
	if _, err := (ShodanAdapter{}).Parse("example.com", http.StatusUnauthorized, []byte(`{}`), false, 100); err == nil {
		t.Fatal("expected error on 401")
	}
	// Rate limit 429 -> partial, never failure
	p429, err := (ShodanAdapter{}).Parse("example.com", http.StatusTooManyRequests, nil, false, 100)
	if err != nil || !p429.Partial || p429.Reason != "provider_rate_limited" {
		t.Fatalf("429 got %+v, err=%v", p429, err)
	}
	// Truncated 8 MiB response -> partial
	pTrunc, err := (CensysAdapter{}).Parse("example.com", http.StatusOK, []byte(`{}`), true, 100)
	if err != nil || !pTrunc.Partial || pTrunc.Reason != "provider_limit_reached" {
		t.Fatalf("truncated got %+v, err=%v", pTrunc, err)
	}
	// Valid Censys page with cursor & remaining cap
	cBody := []byte(`{"result":{"hits":[{"names":["a.example.com","b.example.com"]}],"links":{"next":"cur-2"}}}`)
	cp, err := (CensysAdapter{}).Parse("example.com", http.StatusOK, cBody, false, 1)
	if err != nil || !cp.Partial || cp.HasMore || len(cp.Names) != 1 || cp.Names[0] != "a.example.com" {
		t.Fatalf("censys bounded parse got %+v, err=%v", cp, err)
	}
}

func TestPreflightAndPlanSafety(t *testing.T) {
	shodan := ShodanAdapter{}
	if ok, reason, err := shodan.Preflight(Request{Target: "example.com"}); err != nil || ok || reason != "provider_key_missing" {
		t.Fatalf("missing key preflight got ok=%v reason=%q err=%v", ok, reason, err)
	}
	step, err := shodan.Plan(Request{Target: "example.com", APIKey: "secret-k"}, 3, "")
	if err != nil || step.Path != "/dns/domain/example.com" || step.Query.Get("page") != "3" || step.Query.Get("key") != "secret-k" {
		t.Fatalf("shodan plan unexpected: %+v err=%v", step, err)
	}
	// Binary adapter skips when binary not verified in manifest
	sub := BinAdapter{tool: "subfinder"}
	if ok, reason, err := sub.Preflight(Request{Target: "example.com", BinSearchDirs: []string{t.TempDir()}}); err != nil || ok || reason != "binary_unavailable" {
		t.Fatalf("subfinder missing binary preflight got ok=%v reason=%q err=%v", ok, reason, err)
	}
}

func TestBinAdapterParseBounded(t *testing.T) {
	p, err := (BinAdapter{tool: "subfinder"}).Parse("example.com", 0, []byte("www.example.com\napi.example.com\nextra.example.com\n"), false, 2)
	if err != nil || !p.Partial || len(p.Names) != 2 {
		t.Fatalf("bounded binary parse got %+v, err=%v", p, err)
	}
	if _, err := (BinAdapter{tool: "amass"}).Parse("example.com", 2, nil, false, 10); err == nil {
		t.Fatal("expected non-zero exit without overflow to error")
	}
	// Overflow output treated as partial instead of silent PASS
	pOver, err := (BinAdapter{tool: "subfinder"}).Parse("example.com", -1, []byte("a.example.com\n"), true, 10)
	if err != nil || !pOver.Partial || pOver.Reason != "provider_limit_reached" {
		t.Fatalf("overflow parse got %+v, err=%v", pOver, err)
	}

	// Verify Execute passes ValidateDataArg and bounded Result cleanly
	dir := t.TempDir()
	bin := filepath.Join(dir, "subfinder")
	_ = os.WriteFile(bin, []byte("fake"), 0o700)
	sum := sha256.Sum256([]byte("fake"))
	out := Run(context.Background(), BinAdapter{tool: "subfinder"}, Request{
		Target:        "example.com",
		BinSearchDirs: []string{dir},
		Runner: fakeSandboxRunner{fn: func(_ context.Context, _ sandbox.Spec) (sandbox.Result, error) {
			return sandbox.Result{}, sandbox.ErrOutputLimit
		}},
	})
	// Expected SKIPPED because binary is not in embedded manifest.json
	if out.Check.State != findings.Skipped || out.Check.Reason != "binary_unavailable" {
		t.Fatalf("expected skipped binary_unavailable, got %+v (hash %s)", out.Check, hex.EncodeToString(sum[:]))
	}
	// Direct Execute test with stubbed Spec
	_, _, trunc, err := (BinAdapter{tool: "subfinder"}).Execute(context.Background(), Request{
		Runner: fakeSandboxRunner{fn: func(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
			if len(spec.DataArgs) != 1 || strings.HasPrefix(spec.DataArgs[0], "-") {
				return sandbox.Result{}, errors.New("bad arg")
			}
			return sandbox.Result{ExitCode: -1, Stdout: []byte("sub.example.com\n"), Overflowed: true}, sandbox.ErrOutputLimit
		}},
	}, PlanStep{DataArgs: []string{"example.com"}})
	if err != nil || !trunc {
		t.Fatalf("Execute overflow expected nil error + trunc=true, got err=%v trunc=%v", err, trunc)
	}
}

func TestPassiveBinaryEgressCapabilityAndRelayWiring(t *testing.T) {
	cap := EgressCapabilityForPassive()
	if _, bridge, err := cap.Validate(true); err != nil || !bridge || cap.Transport != "provider-https-relay" {
		t.Fatalf("unexpected passive capability: cap=%+v bridge=%v err=%v", cap, bridge, err)
	}
	var gotSpec sandbox.Spec
	_, _, _, err := (BinAdapter{tool: "subfinder"}).Execute(context.Background(), Request{
		EgressSocket: "/tmp/provider-egress.sock",
		Runner: fakeSandboxRunner{fn: func(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
			gotSpec = spec
			return sandbox.Result{ExitCode: 0}, nil
		}},
	}, PlanStep{DataArgs: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if gotSpec.EgressSocket != "/tmp/provider-egress.sock" || gotSpec.EgressCapability.ProxyMechanism != "loopback-bridge" {
		t.Fatalf("passive Execute did not attach provider egress contract: %+v", gotSpec)
	}

	// Run must canonicalize target and reject invalid targets cleanly.
	invalid := Run(context.Background(), ShodanAdapter{}, Request{Target: "not a domain"})
	if invalid.Check.State != findings.Error || invalid.Check.Reason != "invalid_target" {
		t.Fatalf("invalid target got %+v, want Error invalid_target", invalid.Check)
	}
	canonOut := Run(context.Background(), BinAdapter{tool: "subfinder"}, Request{
		Target:        "EXAMPLE.COM.",
		BinSearchDirs: []string{t.TempDir()},
		Runner:        sandbox.Runner{},
	})
	if canonOut.Check.Target != "example.com" || canonOut.Check.State != findings.Skipped {
		t.Fatalf("expected canonical target example.com + Skipped, got %+v", canonOut.Check)
	}
}

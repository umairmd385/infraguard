package active

import (
	"context"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func TestGrantActivityEnforcementAndBinarySkip(t *testing.T) {
	// M4 Grant activity tests: grant permits ONLY port-scan-tcp-connect, NOT vuln-check-reviewed.
	if !GrantPermits("active.port-scan", []string{"port-scan-tcp-connect"}) {
		t.Fatal("expected active.port-scan permitted")
	}
	if GrantPermits("active.vuln-check", []string{"port-scan-tcp-connect"}) {
		t.Fatal("active.vuln-check must be denied without vuln-check-reviewed")
	}

	denied := Run(context.Background(), Request{
		CheckID:           "active.service-detection",
		Target:            "api.example.com",
		AssetKind:         "domain",
		GrantedActivities: []string{"port-scan-tcp-connect"},
		GrantPorts:        []uint16{443},
	})
	if denied.Check.State != findings.Error || denied.Check.Reason != "grant_activity_denied" {
		t.Fatalf("expected grant_activity_denied Error, got %+v", denied.Check)
	}

	// Argument injection refused cleanly.
	inj := Run(context.Background(), Request{
		CheckID:           "active.port-scan",
		Target:            "-oN=/tmp/pwn",
		AssetKind:         "domain",
		GrantedActivities: []string{"port-scan-tcp-connect"},
		GrantPorts:        []uint16{443},
	})
	if inj.Check.State != findings.Error || inj.Check.Reason != "invalid_target" {
		t.Fatalf("injected target expected invalid_target, got %+v", inj.Check)
	}

	// Granted activity with unbundled binary returns SKIPPED binary_unavailable.
	unavail := Run(context.Background(), Request{
		CheckID:           "active.port-scan",
		Target:            "api.example.com",
		AssetKind:         "domain",
		GrantedActivities: []string{"port-scan-tcp-connect"},
		GrantPorts:        []uint16{443},
		BinSearchDirs:     []string{t.TempDir()},
		Runner:            sandbox.Runner{},
	})
	if unavail.Check.State != findings.Skipped || unavail.Check.Reason != "binary_unavailable" {
		t.Fatalf("expected SKIPPED binary_unavailable, got %+v", unavail.Check)
	}
}

func TestParseActiveOutputAndFlags(t *testing.T) {
	flags := buildFlags("active.port-scan", []uint16{443, 8443})
	if len(flags) == 0 || flags[6] != "443,8443" {
		t.Fatalf("unexpected port-scan flags: %v", flags)
	}
	out := ParseOutput("active.port-scan", "nmap", "api.example.com", "domain",
		[]byte(`[{"key":"tcp:443","severity":"info","title":"Open port 443/tcp"}]`), time.Now())
	if out.Check.State != findings.Warning || len(out.Findings) != 1 {
		t.Fatalf("expected Warning finding, got %+v", out)
	}
	if bad := ParseOutput("active.port-scan", "nmap", "api.example.com", "domain", []byte("{bad"), time.Now()); bad.Check.State != findings.Error {
		t.Fatalf("malformed json expected Error, got %+v", bad.Check)
	}
	injScan := Run(context.Background(), Request{
		CheckID:           "active.port-scan",
		Target:            "api.example.com",
		ScanTarget:        "--script=evil",
		AssetKind:         "domain",
		GrantedActivities: []string{"port-scan-tcp-connect"},
		GrantPorts:        []uint16{443},
	})
	if injScan.Check.State != findings.Error || injScan.Check.Reason != "invalid_target" {
		t.Fatalf("injected ScanTarget expected invalid_target, got %+v", injScan.Check)
	}
	pinned := parseOutput("active.port-scan", "nmap", "api.example.com", "domain", []string{"93.184.216.34"},
		[]byte(`[{"key":"tcp:443","severity":"info","title":"Open port 443/tcp"}]`), time.Now())
	if len(pinned.Findings) != 1 || len(pinned.Findings[0].Asset.ResolvedIPs) != 1 || pinned.Findings[0].Asset.ResolvedIPs[0] != "93.184.216.34" {
		t.Fatalf("expected ResolvedIPs on pinned finding, got %+v", pinned.Findings)
	}
}

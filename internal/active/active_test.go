package active

import (
	"context"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func TestGrantActivityEnforcementAndBinarySkip(t *testing.T) {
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

func TestEgressCapabilitiesPerActiveCheck(t *testing.T) {
	nmapCap := EgressCapabilityFor("active.port-scan")
	if _, bridge, err := nmapCap.Validate(true); err != nil || bridge {
		t.Fatalf("nmap EgressCapability invalid: bridge=%v err=%v", bridge, err)
	}
	nucleiCap := EgressCapabilityFor("active.vuln-check")
	if _, bridge, err := nucleiCap.Validate(true); err != nil || !bridge {
		t.Fatalf("nuclei EgressCapability expected loopback bridge=true, got bridge=%v err=%v", bridge, err)
	}
	zapCap := EgressCapabilityFor("active.web-passive")
	if _, bridge, err := zapCap.Validate(true); err != nil || !bridge {
		t.Fatalf("zap EgressCapability expected loopback bridge=true, got bridge=%v err=%v", bridge, err)
	}
}

func TestParseNativeScannerOutputs(t *testing.T) {
	flags := buildFlags("active.port-scan", []uint16{443, 8443})
	if len(flags) == 0 || flags[6] != "443,8443" {
		t.Fatalf("unexpected port-scan flags: %v", flags)
	}

	// Nmap -oX - XML fixture.
	nmapXML := []byte(`<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
    </ports>
  </host>
</nmaprun>`)
	portOut := parseOutput("active.port-scan", "nmap", "api.example.com", "domain", nil, nmapXML, []uint16{443})
	if portOut.Check.State != findings.Warning || len(portOut.Findings) != 1 || portOut.Findings[0].Key != "tcp:443" {
		t.Fatalf("unexpected nmap port output: %+v %+v", portOut.Check, portOut.Findings)
	}
	svcOut := parseOutput("active.service-detection", "nmap", "api.example.com", "domain", nil, nmapXML, []uint16{443})
	if svcOut.Check.State != findings.Warning || len(svcOut.Findings) != 1 || svcOut.Findings[0].Key != "service:443:https" {
		t.Fatalf("unexpected nmap service output: %+v %+v", svcOut.Check, svcOut.Findings)
	}

	// XXE / DTD must be rejected.
	xxe := []byte(`<!DOCTYPE foo [<!ENTITY xxe "bad">]><nmaprun/>`)
	if bad := parseOutput("active.port-scan", "nmap", "api.example.com", "domain", nil, xxe, []uint16{443}); bad.Check.State != findings.Error {
		t.Fatalf("expected Error for DTD XML, got %+v", bad.Check)
	}
	// Ungranted port must fail closed.
	ungrantedXML := []byte(`<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`)
	if bad := parseOutput("active.port-scan", "nmap", "api.example.com", "domain", nil, ungrantedXML, []uint16{443}); bad.Check.State != findings.Error {
		t.Fatalf("expected Error for ungranted port 22, got %+v", bad.Check)
	}

	// Nuclei -jsonl fixture.
	nucleiJSONL := []byte("{\"template-id\":\"exposed-ollama\",\"info\":{\"name\":\"Exposed Ollama API\",\"severity\":\"high\"}}\n")
	nucOut := ParseOutput("active.vuln-check", "nuclei", "api.example.com", "domain", nucleiJSONL, time.Now())
	if nucOut.Check.State != findings.Warning || len(nucOut.Findings) != 1 || nucOut.Findings[0].Key != "nuclei:exposed-ollama" || nucOut.Findings[0].Severity != "high" {
		t.Fatalf("unexpected nuclei output: %+v %+v", nucOut.Check, nucOut.Findings)
	}

	// ZAP JSON fixture.
	zapJSON := []byte(`{"site":[{"alerts":[{"pluginid":"10038","alert":"Content Security Policy Header Not Set","riskdesc":"Medium (High)"}]}]}`)
	zapOut := ParseOutput("active.web-passive", "zap", "api.example.com", "domain", zapJSON, time.Now())
	if zapOut.Check.State != findings.Warning || len(zapOut.Findings) != 1 || zapOut.Findings[0].Key != "zap:10038" || zapOut.Findings[0].Severity != "medium" {
		t.Fatalf("unexpected zap output: %+v %+v", zapOut.Check, zapOut.Findings)
	}

	if bad := ParseOutput("active.port-scan", "nmap", "api.example.com", "domain", []byte("not-xml"), time.Now()); bad.Check.State != findings.Error {
		t.Fatalf("malformed XML expected Error, got %+v", bad.Check)
	}
	if empty := ParseOutput("active.port-scan", "nmap", "api.example.com", "domain", []byte("   "), time.Now()); empty.Check.State != findings.Pass {
		t.Fatalf("empty output expected Pass, got %+v", empty.Check)
	}

	// Empty riskdesc must not panic; CIDR partialOut must preserve cidr asset kind.
	zapEmptyRisk := []byte(`{"site":[{"alerts":[{"pluginid":"10099","alert":"Empty RiskDesc","riskdesc":""}]}]}`)
	zapEmptyOut := ParseOutput("active.web-passive", "zap", "api.example.com", "domain", zapEmptyRisk, time.Now())
	if zapEmptyOut.Check.State != findings.Warning || len(zapEmptyOut.Findings) != 1 || zapEmptyOut.Findings[0].Severity != "info" {
		t.Fatalf("unexpected empty-riskdesc zap output: %+v %+v", zapEmptyOut.Check, zapEmptyOut.Findings)
	}
	cidrPartial := partialOut("active.port-scan", "198.51.100.0/24", "cidr", "nmap", "scanner_limit_reached")
	if len(cidrPartial.Findings) != 1 || cidrPartial.Findings[0].Asset.Kind != "cidr" || cidrPartial.Findings[0].Asset.Name != "198.51.100.0/24" {
		t.Fatalf("unexpected CIDR partialOut findings: %+v", cidrPartial.Findings)
	}
}

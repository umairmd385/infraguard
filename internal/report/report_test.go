package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func baseReport(t *testing.T) findings.Report {
	t.Helper()
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return findings.Report{
		SchemaVersion:    findings.SchemaVersion,
		ToolVersion:      "dev",
		RunID:            strings.Repeat("ab", 16),
		Activity:         "baseline",
		Network:          "public",
		TrustStore:       "debian-ca-certificates",
		TrustStoreSHA256: strings.Repeat("1", 64),
		Modules:          []string{"dns", "email", "tls", "http"},
		Digests:          map[string]string{"config": strings.Repeat("0", 64)},
		Policy:           findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:            at,
		End:              at.Add(2 * time.Second),
		Execution:        "complete",
		Outcome:          "findings",
		Coverage:         findings.Coverage{Status: "sufficient", Conclusive: 5, Applicable: 5, Ratio: 1},
		Checks: []findings.Check{
			{ID: "dns.resolution", Version: "1", Target: "app.example.com", State: findings.Pass, Mandatory: true,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
			{ID: "email.spf", Version: "1", Target: "app.example.com", State: findings.Fail,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
			{ID: "email.dmarc", Version: "1", Target: "app.example.com", State: findings.Fail,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
			{ID: "tls.certificate", Version: "1", Target: "app.example.com", State: findings.Fail, Mandatory: true,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
			{ID: "http.response", Version: "1", Target: "app.example.com", State: findings.Fail, Mandatory: true,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
		},
	}
}

func makeFinding(t *testing.T, checkID, key, sev, title, impact, gen string, refs []string, ev []findings.Evidence, ips []string) findings.Finding {
	t.Helper()
	f, err := findings.New(findings.Input{
		CheckID:      checkID,
		CheckVersion: "1",
		Key:          key,
		Asset:        findings.Asset{Kind: "domain", Name: "app.example.com", ResolvedIPs: ips},
		State:        findings.Fail,
		Severity:     sev,
		Confidence:   "high",
		Title:        title,
		Impact:       impact,
		Evidence:     ev,
		Remediation:  findings.Remediation{General: gen, PlatformSpecific: []string{"nginx: add_header Strict-Transport-Security \"max-age=31536000\";"}},
		Verification: "Re-run infraguard audit.",
		References:   refs,
	})
	if err != nil {
		t.Fatalf("makeFinding(%s/%s): %v", checkID, key, err)
	}
	return f
}

func TestCorrelateDependencyOrderingAndVerification(t *testing.T) {
	rep := baseReport(t)
	// Intentionally put HSTS (critical) before TLS (medium) and DMARC (high) before SPF (low)
	// so Correlate must reorder by dependency prerequisites rather than severity alone.
	rep.Findings = []findings.Finding{
		makeFinding(t, "http.response", "hsts-missing", "critical", "HSTS missing", "Downgrade risk.", "Enable HSTS.", nil, nil, nil),
		makeFinding(t, "email.dmarc", "dmarc-none", "high", "DMARC p=none", "Spoofing.", "Tighten DMARC.", nil, nil, nil),
		makeFinding(t, "tls.certificate", "cert-differs-by-address", "medium", "Cert differs across IPs", "Mismatch.", "Sync origins.", nil, nil, []string{"192.0.2.2", "192.0.2.1"}),
		makeFinding(t, "email.spf", "spf-missing", "low", "SPF missing", "No sender policy.", "Publish SPF.", nil, nil, nil),
	}
	rep.Discovered = []findings.DiscoveredAsset{{
		Name: "dev.app.example.com", ParentDomain: "app.example.com",
		Source: "provider:shodan", Status: "discovered", FirstSeen: rep.Start,
	}}
	if err := rep.Validate(); err != nil {
		t.Fatalf("invalid report: %v", err)
	}

	groups, _ := Correlate(rep)
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(groups))
	}
	g := groups[0]
	if len(g.Notes) != 3 {
		t.Fatalf("expected all 3 dependency/origin notes, got %v", g.Notes)
	}
	// Phase 1 prerequisites (tls.certificate and email.spf) precede Phase 3 dependents (http.response, email.dmarc).
	var ids []string
	for _, st := range g.Steps {
		ids = append(ids, st.Finding.CheckID+":"+st.Finding.Key)
	}
	if ids[0] != "tls.certificate:cert-differs-by-address" || ids[1] != "email.spf:spf-missing" {
		t.Fatalf("prerequisites not ordered before dependents: %v", ids)
	}
	if ids[2] != "http.response:hsts-missing" || ids[3] != "email.dmarc:dmarc-none" {
		t.Fatalf("dependents misordered: %v", ids)
	}
	if len(g.ResolvedIPs) != 2 || g.ResolvedIPs[0] != "192.0.2.1" || len(g.VerifyCmds) != 2 || len(g.Discovered) != 1 {
		t.Fatalf("unexpected metadata: ips=%v cmds=%v disc=%v", g.ResolvedIPs, g.VerifyCmds, g.Discovered)
	}

	// Empty-findings passive report yields 0 ActionGroups cleanly.
	passiveOnly := baseReport(t)
	passiveOnly.Outcome = "no_findings"
	passiveOnly.Checks = passiveOnly.Checks[:1]
	passiveOnly.Coverage = findings.Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1}
	passiveOnly.Discovered = rep.Discovered
	if gs, _ := Correlate(passiveOnly); len(gs) != 0 {
		t.Fatalf("expected 0 action groups without findings, got %d", len(gs))
	}

	// Multi-asset ordering (critical before medium; repository/cidr skip domain VerifyCmds) and Discovered matched by Name.
	multi := baseReport(t)
	fRepo, err := findings.New(findings.Input{
		CheckID: "repo.secrets", CheckVersion: "1", Key: "gh:main.go:1",
		Asset: findings.Asset{Kind: "repository", Name: "/repo"}, State: findings.Fail,
		Severity: "critical", Confidence: "high", Title: "Secret", Impact: "Leak",
		Verification: "Rotate.", Remediation: findings.Remediation{General: "Remove."},
	})
	if err != nil {
		t.Fatal(err)
	}
	fCIDR, err := findings.New(findings.Input{
		CheckID: "active.port-scan", CheckVersion: "1", Key: "tcp:22",
		Asset: findings.Asset{Kind: "cidr", Name: "192.0.2.0/28"}, State: findings.Warning,
		Severity: "low", Confidence: "medium", Title: "Port 22", Impact: "Exposed SSH",
		Verification: "Restrict.", Remediation: findings.Remediation{General: "Firewall."},
	})
	if err != nil {
		t.Fatal(err)
	}
	fDom := makeFinding(t, "dns.caa", "caa-missing", "medium", "CAA missing", "No CAA", "Add CAA", nil, nil, nil)
	multi.Findings = []findings.Finding{fCIDR, fDom, fRepo}
	multi.Discovered = []findings.DiscoveredAsset{{
		Name: "app.example.com", ParentDomain: "example.com",
		Source: "provider:shodan", Status: "discovered", FirstSeen: multi.Start,
	}}
	mg, _ := Correlate(multi)
	if len(mg) != 3 || mg[0].AssetKind != "repository" || mg[1].AssetKind != "domain" || mg[2].AssetKind != "cidr" {
		t.Fatalf("unexpected multi-asset order: %+v", mg)
	}
	if len(mg[0].VerifyCmds) != 0 || len(mg[2].VerifyCmds) != 0 {
		t.Fatalf("non-domain asset unexpectedly got verify commands: repo=%v cidr=%v", mg[0].VerifyCmds, mg[2].VerifyCmds)
	}
	if len(mg[1].Discovered) != 1 || mg[1].Discovered[0].Name != "app.example.com" {
		t.Fatalf("expected Discovered matched by asset Name, got %+v", mg[1].Discovered)
	}
}

func TestRenderHTMLInjectionContainmentAndCSP(t *testing.T) {
	rep := baseReport(t)
	rep.Execution = "incomplete"
	rep.Coverage = findings.Coverage{Status: "insufficient", Conclusive: 1, Applicable: 2, Ratio: 0.5}
	rep.Modules = []string{"dns", "http"}
	rep.NotAssessed = []string{"email", "tls"}
	rep.Omitted.Evidence = 1
	rep.Discovered = []findings.DiscoveredAsset{{
		Name: "sub.app.example.com", ParentDomain: "app.example.com",
		Source: "provider:shodan", Status: "discovered", FirstSeen: rep.Start,
	}}

	ev, err := findings.NewEvidence("http_header", map[string]string{
		"name":  `<img src=x onerror=alert(1)>`,
		"value": `"><svg/onload=alert('xss')>`,
	}, rep.Start)
	if err != nil {
		t.Fatal(err)
	}
	// Also put injection payloads into Title, Impact, Remediation, and unsafe URLs in References.
	rep.Checks = []findings.Check{
		{ID: "http.response", Version: "1", Target: "app.example.com", State: findings.Fail, Mandatory: true,
			Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}},
		{ID: "dns.resolution", Version: "1", Target: "app.example.com", State: findings.Skipped, Reason: "timeout", Mandatory: true},
	}
	rep.Findings = []findings.Finding{
		makeFinding(t,
			"http.response",
			"header-injection",
			"high",
			`</title><script>alert(1)</script>`,
			`<iframe src="javascript:alert(2)">`,
			`<svg onload=alert(3)> fix`,
			[]string{`javascript:alert(4)`, `data:text/html,<script>alert(5)</script>`, `file:///etc/passwd`, `https://`, `https://example.com /bad`, `https://datatracker.ietf.org/doc/html/rfc6797`},
			[]findings.Evidence{ev},
			nil,
		),
	}

	var buf bytes.Buffer
	if err := RenderHTML(&buf, rep); err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	html := buf.String()

	// An impact of several lines, such as a path's steps, keeps them.
	if !strings.Contains(html, ".impact { white-space: pre-line; }") || !strings.Contains(html, `<span class="impact">`) {
		t.Fatal("impact lines run together")
	}
	if !strings.Contains(html, `http-equiv="Content-Security-Policy"`) || !strings.Contains(html, `default-src 'none'`) {
		t.Fatalf("missing strict CSP meta header")
	}
	if !strings.Contains(html, "Coverage Notice:") || !strings.Contains(html, "not_assessed=email,tls") || !strings.Contains(html, "omitted_items_present") {
		t.Fatalf("expected incomplete coverage + not_assessed + omitted banner")
	}
	if !strings.Contains(html, "Passive Inventory (Advisory Only)") || !strings.Contains(html, "sub.app.example.com") {
		t.Fatalf("expected Passive Inventory section in HTML")
	}
	for _, forbidden := range []string{
		"<script>alert",
		"<img src=x",
		"<svg/onload",
		"<svg onload",
		"<iframe ",
		`href="javascript:`,
		`href="data:`,
		`href="file:`,
		`href="https://"`,
	} {
		if strings.Contains(strings.ToLower(html), strings.ToLower(forbidden)) {
			t.Fatalf("unescaped injection payload %q found in HTML:\n%s", forbidden, html)
		}
	}
	if !strings.Contains(html, `&lt;script&gt;alert(1)&lt;/script&gt;`) {
		t.Fatalf("expected escaped script text preserved in HTML")
	}
	if !strings.Contains(html, `<a href="https://datatracker.ietf.org/doc/html/rfc6797"`) {
		t.Fatalf("expected safe https link preserved")
	}

	// Schema 1.0 reports remain readable and render cleanly without a trust snapshot.
	v10 := baseReport(t)
	v10.SchemaVersion, v10.TrustStore, v10.TrustStoreSHA256 = "1.0", "", ""
	for i := range v10.Checks {
		v10.Checks[i].Completeness, v10.Checks[i].Observations, v10.Checks[i].EndpointCoverage = "", nil, ""
		v10.Checks[i].State = findings.Pass
	}
	v10.Outcome = "no_findings"
	buf.Reset()
	if err := RenderHTML(&buf, v10); err != nil {
		t.Fatalf("RenderHTML schema 1.0 failed: %v", err)
	}

	// Schema 1.1 reports remain readable and render cleanly.
	v11 := baseReport(t)
	v11.SchemaVersion = "1.1"
	for i := range v11.Checks {
		v11.Checks[i].Completeness, v11.Checks[i].Observations, v11.Checks[i].EndpointCoverage = "", nil, ""
		v11.Checks[i].State = findings.Pass
	}
	v11.Outcome = "no_findings"
	buf.Reset()
	if err := RenderHTML(&buf, v11); err != nil {
		t.Fatalf("RenderHTML schema 1.1 failed: %v", err)
	}

	// Corrupt report refused.
	rep.RunID = "not-hex"
	if err := RenderHTML(&buf, rep); !errors.Is(err, findings.ErrReport) {
		t.Fatalf("corrupt report got %v, want ErrReport", err)
	}
}

func TestHTMLListsAcceptedSeparately(t *testing.T) {
	rep := baseReport(t)
	rep.Digests["exceptions"] = strings.Repeat("2", 64)
	live := makeFinding(t, "email.spf", "spf-missing", "low", "SPF missing", "No sender policy.", "Publish SPF.", nil, nil, nil)
	accepted := makeFinding(t, "email.dmarc", "dmarc-none", "high", "DMARC p=none", "Spoofing.", "Tighten DMARC.", nil, nil, nil)
	ev, err := findings.NewEvidence("dns_record", map[string]string{"name": "example.com", "value": "<i>record</i>"}, rep.Start)
	if err != nil {
		t.Fatal(err)
	}
	accepted.Evidence = []findings.Evidence{ev}
	accepted.Acceptance = &findings.Acceptance{ExceptionID: "EX-7", NotAfter: "2027-01-01T00:00:00Z", ApprovedBy: "<b>lead</b>", Reference: "T-1"}
	rep.Checks = rep.Checks[:3]
	rep.Coverage = findings.Coverage{Status: "sufficient", Conclusive: 3, Applicable: 3, Ratio: 1}
	rep.Findings = []findings.Finding{accepted, live}

	groups, set := Correlate(rep)
	if len(groups) != 1 || len(groups[0].Steps) != 1 || groups[0].Steps[0].Finding.ID != live.ID ||
		groups[0].HighestSev != "low" || len(groups[0].Notes) != 1 ||
		!strings.Contains(groups[0].Notes[0], "Email auth staging") {
		t.Fatalf("accepted finding must stay out of the action groups: %+v", groups)
	}
	if len(set) != 1 || set[0].ID != accepted.ID {
		t.Fatalf("accepted = %+v", set)
	}

	render := func() (playbooks, section string) {
		var buf bytes.Buffer
		if err := RenderHTML(&buf, rep); err != nil {
			t.Fatal(err)
		}
		playbooks, section, _ = strings.Cut(buf.String(), "<h2>Accepted")
		return playbooks, section
	}
	playbooks, section := render()
	for _, want := range []string{"DMARC p=none", "EX-7", "&lt;b&gt;lead&lt;/b&gt;", "2027-01-01T00:00:00Z", "T-1",
		accepted.ID, "dmarc-none", "confidence high", "Spoofing.", "Tighten DMARC.", "nginx: add_header",
		"&lt;i&gt;record&lt;/i&gt;", "Re-run infraguard audit."} {
		if !strings.Contains(section, want) {
			t.Errorf("Accepted section missing %q", want)
		}
	}
	if strings.Contains(playbooks, "DMARC p=none") || !strings.Contains(playbooks, "SPF missing") {
		t.Errorf("remediation order wrong:\n%s", playbooks)
	}

	// Only accepted findings: the page must not claim there are none.
	rep.Checks = rep.Checks[2:3]
	rep.Checks = append(rep.Checks, baseReport(t).Checks[0])
	rep.Coverage = findings.Coverage{Status: "sufficient", Conclusive: 2, Applicable: 2, Ratio: 1}
	rep.Findings = []findings.Finding{accepted}
	playbooks, _ = render()
	if strings.Contains(playbooks, "No findings recorded") {
		t.Error("page claims no findings while one is accepted")
	}
}

// Accepting a risk does not satisfy a remediation prerequisite.
func TestAcceptedPrerequisiteStillWarns(t *testing.T) {
	mk := func(checkID, key string) findings.Finding {
		return makeFinding(t, checkID, key, "medium", key, "I.", "Fix.", nil, nil, nil)
	}
	accept := func(f findings.Finding) findings.Finding {
		f.Acceptance = &findings.Acceptance{ExceptionID: "EX-1"}
		return f
	}
	cases := []struct {
		name, note, stepNote string
		prereq, live         findings.Finding
	}{
		{"tls", "TLS -> HSTS", "Apply after TLS prerequisite", mk("tls.certificate", "cert-expired"), mk("http.response", "hsts-missing")},
		{"spf", "Email auth staging", "Enforce after SPF and DKIM align", mk("email.spf", "spf-missing"), mk("email.dmarc", "dmarc-none")},
		{"dkim", "Email auth staging", "Enforce after SPF and DKIM align", mk("email.dkim", "dkim-missing"), mk("email.dmarc", "dmarc-none")},
		{"cert", "Origin consistency", "", mk("tls.certificate", "cert-differs-by-address"), mk("http.response", "server-banner")},
	}
	const open = "accepted but still open"
	for _, tc := range cases {
		for _, accepted := range []bool{false, true} {
			prereq := tc.prereq
			if accepted {
				prereq = accept(prereq)
			}
			groups, _ := Correlate(findings.Report{Findings: []findings.Finding{prereq, tc.live}})
			if len(groups) != 1 {
				t.Fatalf("%s: %+v", tc.name, groups)
			}
			notes := strings.Join(groups[0].Notes, "\n")
			if !strings.Contains(notes, tc.note) || strings.Contains(notes, open) != accepted {
				t.Errorf("%s accepted=%t: notes %q", tc.name, accepted, notes)
			}
			if tc.stepNote == "" {
				continue
			}
			last := groups[0].Steps[len(groups[0].Steps)-1]
			if last.Finding.ID != tc.live.ID || !strings.Contains(last.Note, tc.stepNote) || strings.Contains(last.Note, open) != accepted {
				t.Errorf("%s accepted=%t: step %q", tc.name, accepted, last.Note)
			}
		}
	}
}

package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

type sarifDoc = struct {
	Schema  string `json:"$schema"`
	Version string
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string
				Rules []struct {
					ID               string
					ShortDescription struct{ Text string }
					FullDescription  struct{ Text string }
					Help             struct{ Text string }
					Properties       map[string]any
				}
			}
		}
		Invocations []struct {
			ExecutionSuccessful        bool
			ToolExecutionNotifications []struct {
				Level   string
				Message struct{ Text string }
			}
		}
		Results []struct {
			RuleID    string
			RuleIndex int
			Level     string
			Message   struct{ Text string }
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
					Region           struct{ StartLine, StartColumn, EndLine, EndColumn int }
				}
				LogicalLocations []struct{ Name, Kind, FullyQualifiedName string }
			}
			PartialFingerprints map[string]string
			Suppressions        *[]struct{ Kind, Status, Justification string }
			Properties          map[string]any
		}
	}
}

func renderSARIF(t *testing.T, rep findings.Report) sarifDoc {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderSARIF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	var d sarifDoc
	if err := json.Unmarshal(buf.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != "2.1.0" || d.Schema == "" || len(d.Runs) != 1 || len(d.Runs[0].Invocations) != 1 {
		t.Fatalf("envelope: %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"results": [`) || !strings.Contains(buf.String(), `"rules": [`) {
		t.Fatalf("results and rules must be arrays: %s", buf.String())
	}
	return d
}

func TestSARIFResults(t *testing.T) {
	rep := baseReport(t)
	mk := func(check, key, sev string) findings.Finding {
		return makeFinding(t, check, key, sev, "Title "+key, "Impact.", "Fix it.", []string{"https://example.org/ref"}, nil, nil)
	}
	accepted := mk("email.spf", "spf-missing", "low")
	accepted.Acceptance = &findings.Acceptance{ExceptionID: "ex-1", ApprovedBy: "A. Lead", Reference: "CHG-9", NotAfter: "2027-01-31T00:00:00Z"}
	rep.Digests["exceptions"] = strings.Repeat("2", 64)
	rep.Findings = []findings.Finding{
		mk("http.response", "cookie-flags:a", "medium"),
		mk("http.response", "cookie-flags:b", "critical"),
		mk("email.dmarc", "dmarc-none", "high"),
		accepted,
		mk("tls.certificate", "cert-info", "info"),
	}
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	run := renderSARIF(t, rep).Runs[0]
	if !run.Invocations[0].ExecutionSuccessful || len(run.Invocations[0].ToolExecutionNotifications) != 0 {
		t.Errorf("complete run: %+v", run.Invocations[0])
	}
	rules := run.Tool.Driver.Rules
	if len(rules) != 4 || len(run.Results) != 5 {
		t.Fatalf("rules=%d results=%d", len(rules), len(run.Results))
	}
	levels := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
	for i, r := range run.Results {
		f := rep.Findings[i]
		rule := rules[r.RuleIndex]
		prefix, _, _ := strings.Cut(f.Key, ":")
		if r.RuleID != f.CheckID+"/"+prefix || rule.ID != r.RuleID || r.Level != levels[f.Severity] {
			t.Errorf("result %d: rule %s/%s level %s", i, r.RuleID, rule.ID, r.Level)
		}
		if rule.ShortDescription.Text == "" || rule.FullDescription.Text == "" || rule.Help.Text == "" || r.Message.Text == "" {
			t.Errorf("result %d: empty text", i)
		}
		if r.PartialFingerprints["primaryLocationLineHash"] != f.Fingerprint || r.PartialFingerprints["infraguardFingerprint/v1"] != f.Fingerprint {
			t.Errorf("result %d: fingerprints %v", i, r.PartialFingerprints)
		}
		loc := r.Locations[0]
		if loc.PhysicalLocation.ArtifactLocation.URI != "infraguard/domain/app.example.com" || loc.PhysicalLocation.Region.StartLine != 1 ||
			loc.PhysicalLocation.Region.EndColumn != 1 || loc.LogicalLocations[0].Name != "app.example.com" {
			t.Errorf("result %d: location %+v", i, loc)
		}
		if r.Suppressions == nil || (len(*r.Suppressions) == 1) != (f.Acceptance != nil) {
			t.Errorf("result %d: suppressions %v", i, r.Suppressions)
		}
	}
	s := (*run.Results[3].Suppressions)[0]
	for _, want := range []string{"ex-1", "A. Lead", "CHG-9", "2027-01-31"} {
		if s.Kind != "external" || s.Status != "accepted" || !strings.Contains(s.Justification, want) {
			t.Errorf("suppression %+v lacks %s", s, want)
		}
	}
	// A rule carries the highest severity among its results; info has no score.
	if got := rules[run.Results[0].RuleIndex].Properties["security-severity"]; got != "9.5" {
		t.Errorf("rule security-severity %v", got)
	}
	if got := run.Results[0].Properties["security-severity"]; got != "5.5" {
		t.Errorf("result security-severity %v", got)
	}
	if got, ok := rules[run.Results[4].RuleIndex].Properties["security-severity"]; ok {
		t.Errorf("info has a score %v", got)
	}
}

func TestSARIFIncompleteRunIsNotClean(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*findings.Report)
		want   []string
	}{
		"aborted": {func(r *findings.Report) {
			r.Execution, r.Outcome = "aborted", "undetermined"
			r.Checks[0].State, r.Checks[0].Reason = findings.Unknown, "cancelled"
			r.Checks[0].Completeness = findings.Partial
		}, []string{"execution=aborted", "dns.resolution", "app.example.com", "cancelled"}},
		"omitted": {func(r *findings.Report) {
			r.Omitted = findings.Omitted{Findings: 3, ByCheck: []findings.OmittedCount{{CheckID: "email.spf", Severity: "high", Count: 3}}}
		}, []string{"3 findings omitted", "email.spf high=3"}},
		"coverage": {func(r *findings.Report) { r.Coverage.Status = "insufficient" }, []string{"coverage=insufficient"}},
	} {
		rep := baseReport(t)
		c.change(&rep)
		var buf bytes.Buffer
		// The renderer refuses inconsistent reports, so build the view directly.
		if err := writeSARIF(&buf, rep); err != nil {
			t.Fatal(err)
		}
		var d sarifDoc
		if err := json.Unmarshal(buf.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		inv := d.Runs[0].Invocations[0]
		var all strings.Builder
		for _, n := range inv.ToolExecutionNotifications {
			all.WriteString(n.Message.Text + "\n")
		}
		if inv.ExecutionSuccessful {
			t.Errorf("%s: looks successful", name)
		}
		for _, w := range c.want {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: notifications lack %q:\n%s", name, w, all.String())
			}
		}
	}
}

func TestSARIFAssetURIAndRefusal(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/24": "infraguard/cidr/10.0.0.0%2F24",
		"/srv/a b?#%": "infraguard/cidr/%2Fsrv%2Fa%20b%3F%23%25",
		"..":          "infraguard/cidr/%2E%2E",
	} {
		if got := assetURI("cidr", in); got != want {
			t.Errorf("assetURI(%q) = %q", in, got)
		}
	}
	rep := baseReport(t)
	rep.RunID = "x"
	var buf bytes.Buffer
	if err := RenderSARIF(&buf, rep); err == nil || buf.Len() != 0 {
		t.Fatal("invalid report rendered")
	}
}

func TestSARIFRulesSeparateScannerProblems(t *testing.T) {
	rep := baseReport(t)
	mk := func(check, key, sev, title string) findings.Finding {
		return makeFinding(t, check, key, sev, title, "Impact "+key, "Fix "+key, nil, nil, nil)
	}
	rep.Findings = []findings.Finding{
		mk("active.nuclei", "nuclei:CVE-1", "critical", "Bad RCE"),
		mk("active.nuclei", "nuclei:tech-detect:nginx", "info", "Tech"),
		mk("active.zap", "zap:10001", "low", "Alert A"),
		mk("active.zap", "zap:10002", "high", "Alert B"),
		mk("host.sysctl", "host-insecure-sysctl:kptr_restrict", "low", "kptr"),
		mk("host.sysctl", "host-insecure-sysctl:suid_dumpable", "medium", "suid"),
		mk("repo.secrets", "aws-key:a.env:3", "high", "Potential secret in a.env:3"),
		mk("repo.secrets", "aws-key:b.env:9", "high", "Potential secret in b.env:9"),
	}
	var buf bytes.Buffer
	if err := writeSARIF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	var d sarifDoc
	if err := json.Unmarshal(buf.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	run := d.Runs[0]
	rules := run.Tool.Driver.Rules
	var ids []string
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	want := []string{"active.nuclei/nuclei:CVE-1", "active.nuclei/nuclei:tech-detect", "active.zap/zap:10001", "active.zap/zap:10002",
		"host.sysctl/host-insecure-sysctl:kptr_restrict", "host.sysctl/host-insecure-sysctl:suid_dumpable", "repo.secrets/aws-key"}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids %v", ids)
	}
	if rules[0].ShortDescription.Text != "Bad RCE" || rules[1].Properties["security-severity"] != nil || rules[2].Properties["security-severity"] != "2.0" {
		t.Errorf("rules %+v", rules[:3])
	}
	secrets := rules[6]
	for _, text := range []string{secrets.ShortDescription.Text, secrets.FullDescription.Text, secrets.Help.Text} {
		if text == "" || strings.Contains(text, "a.env") || strings.Contains(text, "b.env") {
			t.Errorf("rule text is not generic: %q", text)
		}
	}
	if !strings.Contains(run.Results[7].Message.Text, "b.env:9") {
		t.Errorf("message %q", run.Results[7].Message.Text)
	}
}

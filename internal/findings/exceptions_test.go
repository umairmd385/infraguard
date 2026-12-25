package findings

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var exceptionAt = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func accepted(t *testing.T, key, severity string) Finding {
	t.Helper()
	f, err := New(Input{
		CheckID: "k8s.workloads", CheckVersion: "1", Key: key,
		Asset: Asset{Kind: "k8s_cluster", Name: "stage-cluster"},
		State: Fail, Severity: severity, Confidence: "high",
		Title:       "Privileged pod",
		Remediation: Remediation{General: "Drop privileged mode"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func entry(f Finding) Exception {
	return Exception{
		ID: "EX-1", Activity: "kubernetes", Fingerprint: f.Fingerprint,
		CheckID: f.CheckID, AssetKind: f.Asset.Kind, Asset: f.Asset.Name, StableKey: f.Key,
		MaxSeverity: "critical", ApprovedBy: "A. Person, lead", Reference: "TICKET-1",
		DocumentSHA256: "abc",
		NotBefore:      exceptionAt.Add(-time.Hour), NotAfter: exceptionAt.Add(30 * 24 * time.Hour),
	}
}

func exceptionSet(t *testing.T, activity string, list ...Exception) ExceptionSet {
	t.Helper()
	s, err := NewExceptionSet(list, activity, exceptionAt)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExceptionAppliesOnlyWhenEverythingMatches(t *testing.T) {
	f := accepted(t, "k8s-privileged-pod:kube-system/daemonset/aws-node", "critical")
	other := accepted(t, "k8s-privileged-pod:kube-system/daemonset/kube-proxy", "critical")
	for _, c := range []struct {
		name     string
		edit     func(*Exception)
		activity string
		finding  Finding
		want     bool
	}{
		{"matches", func(*Exception) {}, "kubernetes", f, true},
		{"severity above max", func(e *Exception) { e.MaxSeverity = "high" }, "kubernetes", f, false},
		{"not yet valid", func(e *Exception) { e.NotBefore = exceptionAt.Add(time.Hour) }, "kubernetes", f, false},
		{"expired", func(e *Exception) { e.NotAfter = exceptionAt }, "kubernetes", f, false},
		{"revoked", func(e *Exception) { e.Revoked = true }, "kubernetes", f, false},
		{"other activity", func(*Exception) {}, "cloud", f, false},
		{"other finding", func(*Exception) {}, "kubernetes", other, false},
	} {
		e := entry(f)
		c.edit(&e)
		got := exceptionSet(t, c.activity, e).Accept(c.finding)
		if (got.Acceptance != nil) != c.want {
			t.Errorf("%s: acceptance %+v, want accepted=%v", c.name, got.Acceptance, c.want)
		}
	}

	// A different asset gives a different fingerprint.
	e := entry(f)
	e.Asset = "prod-cluster"
	e.Fingerprint = Fingerprint(e.CheckID, e.AssetKind, e.Asset, e.StableKey)
	if got := exceptionSet(t, "kubernetes", e).Accept(f); got.Acceptance != nil {
		t.Errorf("different asset: accepted")
	}
}

func TestAcceptanceRecordsTheApproval(t *testing.T) {
	f := accepted(t, "k", "critical")
	e := entry(f)
	e.ApprovedBy = "A. Person\x1b[31m"
	got := exceptionSet(t, "kubernetes", e).Accept(f).Acceptance
	want := Acceptance{ExceptionID: "EX-1", NotAfter: "2027-01-21T12:00:00Z",
		ApprovedBy: clean(e.ApprovedBy), Reference: "TICKET-1"}
	if got == nil || *got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestExceptionSetRefusesBadEntries(t *testing.T) {
	f := accepted(t, "k", "critical")
	refingerprint := func(e *Exception) {
		e.Fingerprint = Fingerprint(e.CheckID, e.AssetKind, e.Asset, e.StableKey)
	}
	one := func(edit func(*Exception)) []Exception {
		e := entry(f)
		edit(&e)
		return []Exception{e}
	}
	numbered := func(n int) []Exception {
		var list []Exception
		for i := range n {
			e := entry(f)
			e.ID = fmt.Sprintf("EX-%d", i)
			e.StableKey = fmt.Sprintf("k%d", i)
			refingerprint(&e)
			list = append(list, e)
		}
		return list
	}
	second := entry(accepted(t, "k2", "critical"))
	sameFingerprint := entry(f)
	sameFingerprint.ID = "EX-2"
	for name, list := range map[string][]Exception{
		"edited stable_key": one(func(e *Exception) { e.StableKey = "other" }),
		"active check":      one(func(e *Exception) { e.CheckID = "active.vuln-check"; refingerprint(e) }),
		"repository check":  one(func(e *Exception) { e.CheckID = "repo.secrets"; refingerprint(e) }),
		"passive check":     one(func(e *Exception) { e.CheckID = "passive.shodan"; refingerprint(e) }),
		"over 90 days": one(func(e *Exception) {
			e.NotAfter = e.NotBefore.Add(MaxExceptionLifetime + time.Second)
		}),
		"empty window":          one(func(e *Exception) { e.NotAfter = e.NotBefore }),
		"empty id":              one(func(e *Exception) { e.ID = "" }),
		"unknown severity":      one(func(e *Exception) { e.MaxSeverity = "urgent" }),
		"duplicate id":          {entry(f), second},
		"duplicate fingerprint": {entry(f), sameFingerprint},
		"201 entries":           numbered(MaxExceptions + 1),
	} {
		if _, err := NewExceptionSet(list, "kubernetes", exceptionAt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The bounds themselves are allowed.
	exceptionSet(t, "kubernetes", numbered(MaxExceptions)...)
	exceptionSet(t, "kubernetes", one(func(e *Exception) { e.NotAfter = e.NotBefore.Add(MaxExceptionLifetime) })...)
}

func TestAcceptClearsAnAcceptanceTheCheckSetItself(t *testing.T) {
	f := accepted(t, "k", "critical")
	f.Acceptance = &Acceptance{ExceptionID: "x"}
	if got := (ExceptionSet{}).Accept(f); got.Acceptance != nil {
		t.Fatalf("kept %+v", got.Acceptance)
	}
}

func TestAppliedAndUnused(t *testing.T) {
	a, b, c := accepted(t, "a", "critical"), accepted(t, "b", "critical"), accepted(t, "c", "critical")
	ea, eb, ec := entry(a), entry(b), entry(c)
	ea.ID, eb.ID, ec.ID = "EX-3", "EX-2", "EX-1"
	s := exceptionSet(t, "kubernetes", ea, eb, ec)
	found := []Finding{s.Accept(a), s.Accept(b)}

	var ids []string
	for _, e := range s.Applied(found) {
		ids = append(ids, e.ID)
	}
	if !slices.Equal(ids, []string{"EX-2", "EX-3"}) {
		t.Errorf("applied %v", ids)
	}
	if got := s.Unused(found); !slices.Equal(got, []string{"EX-1"}) {
		t.Errorf("unused %v", got)
	}
	// Matching a fingerprint without being accepted is not use.
	if got := s.Applied([]Finding{c}); len(got) != 0 {
		t.Errorf("applied to an unaccepted finding: %v", got)
	}
}

func TestWarningsCoverExpiredRevokedAndExpiringWithin14Days(t *testing.T) {
	day := 24 * time.Hour
	var list []Exception
	for _, c := range []struct {
		id      string
		after   time.Duration
		revoked bool
	}{
		{"EX-1", 0, false},
		{"EX-2", 13 * day, false},
		{"EX-3", 15 * day, false},
		{"EX-4", 30 * day, true},
	} {
		e := entry(accepted(t, c.id, "critical"))
		e.ID, e.Revoked = c.id, c.revoked
		e.NotBefore, e.NotAfter = exceptionAt.Add(-day), exceptionAt.Add(c.after)
		list = append(list, e)
	}
	got := exceptionSet(t, "kubernetes", list...).Warnings()
	want := []string{
		"exception EX-1 expired 2026-12-22T12:00:00Z",
		"exception EX-2 expires 2027-01-04T12:00:00Z",
		"exception EX-4 is revoked",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExceptionSetRefusesBundledKeys(t *testing.T) {
	for checkID, keys := range map[string][]string{
		"http.response": {"cookie-no-secure", "cookie-no-httponly", "cookie-no-samesite", "csp-unsafe",
			"disclosure-server-version", "disclosure-debug", "cookie-no-secure#0123456789abcdef", "csp-unsafe:x"},
		"email.spf": {"spf-broad-range"},
		"email.mx":  {"mx-target-is-ip"},
		"dns.caa":   {"caa-unknown-critical"},
		"dns.zone":  {"soa-timers"},
	} {
		for _, key := range keys {
			e := entry(accepted(t, "k", "critical"))
			e.CheckID, e.AssetKind, e.Asset, e.StableKey = checkID, "domain", "example.com", key
			e.Fingerprint = Fingerprint(e.CheckID, e.AssetKind, e.Asset, e.StableKey)
			if _, err := NewExceptionSet([]Exception{e}, "baseline", exceptionAt); err == nil {
				t.Errorf("%s %s: accepted", checkID, key)
			}
		}
	}
}

func TestExceptionSetChecksIDAndActivity(t *testing.T) {
	f := accepted(t, "k", "critical")
	for _, id := range []string{"-EX", ".EX", "EX 1", "EX/1", "EX-1\n", "é", strings.Repeat("a", 65)} {
		e := entry(f)
		e.ID = id
		if _, err := NewExceptionSet([]Exception{e}, "kubernetes", exceptionAt); err == nil {
			t.Errorf("id %q: accepted", id)
		}
	}
	for _, id := range []string{"a", "9._-Z", strings.Repeat("a", 64)} {
		e := entry(f)
		e.ID = id
		exceptionSet(t, "kubernetes", e)
	}
	e := entry(f)
	e.Activity = ""
	if _, err := NewExceptionSet([]Exception{e}, "kubernetes", exceptionAt); err == nil {
		t.Error("empty activity: accepted")
	}
}

func TestExceptionBoundsThatStillAccept(t *testing.T) {
	medium := accepted(t, "k", "medium")
	e := entry(medium)
	e.MaxSeverity = "high"
	if exceptionSet(t, "kubernetes", e).Accept(medium).Acceptance == nil {
		t.Error("max high did not accept a medium finding")
	}
	e = entry(medium)
	e.NotBefore = exceptionAt
	if exceptionSet(t, "kubernetes", e).Accept(medium).Acceptance == nil {
		t.Error("run time equal to not_before: not accepted")
	}
}

func TestExpiryWarningBoundaryIsExactly14Days(t *testing.T) {
	for after, want := range map[time.Duration]int{ExceptionWarnWindow: 1, ExceptionWarnWindow + time.Second: 0} {
		e := entry(accepted(t, "k", "critical"))
		e.NotAfter = exceptionAt.Add(after)
		if got := exceptionSet(t, "kubernetes", e).Warnings(); len(got) != want {
			t.Errorf("expiry in %v: warnings %q, want %d", after, got, want)
		}
	}
}

func TestEveryEligiblePrefixCanBeAccepted(t *testing.T) {
	for checkID, asset := range map[string]Asset{
		"aws.iam":         {Kind: "aws_account", Name: "123456789012"},
		"k8s.rbac":        {Kind: "k8s_cluster", Name: "stage-cluster"},
		"host.ssh":        {Kind: "host", Name: "web-1"},
		"dns.zone":        {Kind: "domain", Name: "example.com"},
		"email.spf":       {Kind: "domain", Name: "example.com"},
		"tls.certificate": {Kind: "domain", Name: "example.com"},
		"http.response":   {Kind: "domain", Name: "example.com"},
	} {
		f, err := New(Input{
			CheckID: checkID, CheckVersion: "1", Key: "k", Asset: asset,
			State: Fail, Severity: "low", Confidence: "high",
			Title: "t", Remediation: Remediation{General: "r"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if exceptionSet(t, "kubernetes", entry(f)).Accept(f).Acceptance == nil {
			t.Errorf("%s: not accepted", checkID)
		}
	}
}

// numberedFindings returns n critical findings of one check and a set that
// accepts the first excepted of them.
func numberedFindings(t *testing.T, n, excepted int) ([]Finding, ExceptionSet) {
	t.Helper()
	var found []Finding
	var list []Exception
	for i := range n {
		f := accepted(t, fmt.Sprintf("k%d", i), "critical")
		found = append(found, f)
		if i < excepted {
			e := entry(f)
			e.ID = fmt.Sprintf("EX-%d", i)
			list = append(list, e)
		}
	}
	return found, exceptionSet(t, "kubernetes", list...)
}

func TestAcceptedFindingsNeverCrowdOutLiveOnes(t *testing.T) {
	found, set := numberedFindings(t, MaxExceptions+MaxFindingsPerCheck+1, MaxExceptions)
	c := Collector{Exceptions: set}
	live := found[:len(found)-1]
	for i, f := range live {
		if err := c.Add(f); err != nil {
			t.Fatalf("finding %d: %v", i, err)
		}
	}
	if got := len(c.Findings()); got != len(live) || c.Omitted().Findings != 0 {
		t.Fatalf("%d kept, %+v", got, c.Omitted())
	}
	if err := c.Add(found[len(found)-1]); !errors.Is(err, ErrOmitted) {
		t.Fatalf("live finding over the check limit: %v", err)
	}
}

func TestAcceptedFindingsDoNotUseTheRunLimit(t *testing.T) {
	f := accepted(t, "k", "critical")
	c := Collector{Exceptions: exceptionSet(t, "kubernetes", entry(f))}
	if err := c.Add(f); err != nil {
		t.Fatal(err)
	}
	for i := range MaxFindings {
		if err := c.Add(finding(t, fmt.Sprintf("check%d", i/MaxFindingsPerCheck), fmt.Sprintf("k%d", i))); err != nil {
			t.Fatalf("finding %d: %v", i, err)
		}
	}
	if err := c.Add(finding(t, "last", "z")); !errors.Is(err, ErrOmitted) {
		t.Fatalf("run limit: %v", err)
	}
}

func TestAcceptedFindingsKeepNoEvidence(t *testing.T) {
	evidence, err := NewEvidence("dns_record", map[string]string{"name": "aws-node"}, at)
	if err != nil {
		t.Fatal(err)
	}
	found, set := numberedFindings(t, 2, 1)
	c := Collector{Exceptions: set}
	for _, f := range found {
		f.Evidence = []Evidence{evidence}
		if err := c.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	got := c.Findings()
	if got[0].Acceptance == nil || got[0].Evidence != nil {
		t.Errorf("accepted: %+v with evidence %v", got[0].Acceptance, got[0].Evidence)
	}
	if got[1].Acceptance != nil || len(got[1].Evidence) != 1 {
		t.Errorf("live: %+v with evidence %v", got[1].Acceptance, got[1].Evidence)
	}
	// Evidence that is not kept cannot put a finding over the total.
	full := Collector{Exceptions: set, evidence: MaxEvidenceTotal}
	f := found[0]
	f.Evidence = []Evidence{evidence}
	if err := full.Add(f); err != nil {
		t.Errorf("accepted finding at the evidence total: %v", err)
	}
}

// k8sReport is a valid kubernetes report with the given findings of one check.
func k8sReport(t *testing.T, found []Finding) Report {
	t.Helper()
	r := valid(t)
	r.Activity, r.Network = "kubernetes", "offline"
	r.Modules, r.NotAssessed = k8sModules, nil
	r.Checks[0].ID, r.Checks[0].Target, r.Checks[0].State = "k8s.workloads", "stage-cluster", Fail
	r.Digests["exceptions"] = strings.Repeat("4", 64)
	r.Findings = found
	return r
}

func TestReportValidatesAcceptance(t *testing.T) {
	collect := func(n, excepted int) []Finding {
		found, set := numberedFindings(t, n, excepted)
		for i := range found {
			found[i] = set.Accept(found[i])
		}
		return found
	}
	if err := k8sReport(t, collect(2, 1)).Validate(); err != nil {
		t.Fatalf("acceptance: %v", err)
	}
	// Accepted findings alone still confirm the check's state.
	if err := k8sReport(t, collect(1, 1)).Validate(); err != nil {
		t.Fatalf("only accepted findings: %v", err)
	}
	full := collect(MaxExceptions+MaxFindingsPerCheck, MaxExceptions)
	if err := k8sReport(t, full).Validate(); err != nil {
		t.Fatalf("both limits full: %v", err)
	}

	edit := func(change func(*Report)) Report {
		r := k8sReport(t, collect(2, 1))
		change(&r)
		return r
	}
	over := collect(MaxExceptions+1, MaxExceptions)
	over[MaxExceptions].Acceptance = over[0].Acceptance
	for name, r := range map[string]Report{
		"missing digest":           edit(func(r *Report) { delete(r.Digests, "exceptions") }),
		"empty exception_id":       edit(func(r *Report) { r.Findings[0].Acceptance.ExceptionID = "" }),
		"unparseable not_after":    edit(func(r *Report) { r.Findings[0].Acceptance.NotAfter = "tomorrow" }),
		"201 accepted":             k8sReport(t, over),
		"over the per-check limit": k8sReport(t, collect(MaxFindingsPerCheck+1, 0)),
	} {
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWarningsNameAnExceptionThatIsNotYetValid(t *testing.T) {
	e := entry(accepted(t, "k", "critical"))
	e.NotBefore, e.NotAfter = exceptionAt.Add(time.Hour), exceptionAt.Add(2*time.Hour)
	got := exceptionSet(t, "kubernetes", e).Warnings()
	want := []string{"exception EX-1 is not valid until 2026-12-22T13:00:00Z"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExceptionSetRefusesAnActivityNoRunHas(t *testing.T) {
	e := entry(accepted(t, "k", "critical"))
	for _, activity := range []string{"baseline", "passive", "active", "repository", "cloud", "kubernetes", "host"} {
		e.Activity = activity
		exceptionSet(t, "kubernetes", e)
	}
	for _, activity := range []string{"hsot", "Host", "host "} {
		e.Activity = activity
		if _, err := NewExceptionSet([]Exception{e}, "host", exceptionAt); err == nil {
			t.Errorf("activity %q: accepted", activity)
		}
	}
}

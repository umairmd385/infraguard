package findings

import (
	"fmt"
	"slices"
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

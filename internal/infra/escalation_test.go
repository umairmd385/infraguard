package infra_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// The decoder is strict, so what the collector writes must be declared.
func TestParseK8sSnapshotReadsPowers(t *testing.T) {
	const raw = `{"metadata":{"powers_recorded":true},"rbac_bindings":[{"name":"crb/x","subject":"User:a",
		"system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,
		"powers":[{"power":"exec","limited":true}]}]}`
	s, err := infra.ParseK8sSnapshot([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Metadata.PowersRecorded {
		t.Error("powers_recorded not read")
	}
	if p := s.RBACBindings[0].Powers; len(p) != 1 || p[0].Power != "exec" || !p[0].Limited {
		t.Errorf("powers = %+v", p)
	}
	old, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{},"rbac_bindings":[]}`))
	if err != nil || old.Metadata.PowersRecorded {
		t.Errorf("old snapshot: recorded=%v err=%v", old.Metadata.PowersRecorded, err)
	}
	_, err = infra.ParseK8sSnapshot([]byte(`{"rbac_bindings":[{"powers":[{"power":"exec","verb":"x"}]}]}`))
	if !errors.Is(err, infra.ErrSnapshot) {
		t.Errorf("unknown field in a power: err = %v", err)
	}
}

// powersSnapshot is a snapshot whose bindings are name, subject and powers; a
// power ending in "?" is limited.
func powersSnapshot(t *testing.T, bindings ...[]string) infra.K8sSnapshot {
	t.Helper()
	var list []string
	for _, b := range bindings {
		var powers []string
		for _, p := range b[2:] {
			name, limited := strings.CutSuffix(p, "?")
			powers = append(powers, fmt.Sprintf(`{"power":%q,"limited":%t}`, name, limited))
		}
		list = append(list, fmt.Sprintf(`{"name":%q,"subject":%q,"system_subject":%t,"cluster_admin":false,`+
			`"wildcard_rules":false,"grants_secrets":false,"powers":[%s]}`,
			b[0], b[1], strings.Contains(b[1], ":system:"), strings.Join(powers, ",")))
	}
	s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"rbac_bindings":[` + strings.Join(list, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// escalation is the k8s.escalation check and its findings as "severity key".
func escalation(t *testing.T, s infra.K8sSnapshot) (findings.Check, []string, []findings.Finding) {
	t.Helper()
	checks, finds := infra.EvaluateK8s("c1", []string{"k8s-rbac"}, s)
	var check findings.Check
	for _, c := range checks {
		if c.ID == "k8s.escalation" {
			check = c
		}
	}
	var got []string
	var own []findings.Finding
	for _, f := range finds {
		if f.CheckID == "k8s.escalation" {
			got, own = append(got, f.Severity+" "+f.Key), append(own, f)
		}
	}
	slices.Sort(got)
	return check, got, own
}

func wantFindings(t *testing.T, s infra.K8sSnapshot, want ...string) {
	t.Helper()
	_, got, _ := escalation(t, s)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

func TestEscalationReportsEachPower(t *testing.T) {
	for _, tc := range []struct{ power, wide, phrase string }{
		{"exec", "high", "exec into pods"},
		{"run-workloads", "high", "workload creation"},
		{"mint-tokens", "high", "token minting"},
		{"impersonate", "critical", "impersonation"},
		{"grant", "critical", "role granting"},
		{"kubelet", "critical", "kubelet access"},
		{"approve-certs", "high", "certificate approval"},
		{"admission", "high", "admission control changes"},
	} {
		atoms := []string{tc.power}
		switch tc.power {
		case "grant":
			atoms = []string{"bind", "write-bindings"}
		case "approve-certs":
			atoms = []string{"approve", "sign"}
		}
		s := powersSnapshot(t, append([]string{"crb/x", "User:a"}, atoms...))
		check, got, own := escalation(t, s)
		want := []string{tc.wide + " k8s-power-" + tc.power + ":crb/x:User:a"}
		if !slices.Equal(got, want) || check.State != findings.Fail || check.Completeness != findings.Complete {
			t.Errorf("%s: %s %q", tc.power, check.State, got)
			continue
		}
		if title := "RBAC binding crb/x grants " + tc.phrase + " to User:a"; own[0].Title != title {
			t.Errorf("title = %q, want %q", own[0].Title, title)
		}
	}
}

func TestEscalationSeverity(t *testing.T) {
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/a", "User:a", "exec?", "impersonate?"},
		[]string{"rb/shop/b", "User:b", "exec", "impersonate"},
		[]string{"rb/shop/c", "User:c", "run-workloads?"}),
		"medium k8s-power-exec:crb/a:User:a", "high k8s-power-impersonate:crb/a:User:a",
		"medium k8s-power-exec:rb/shop/b:User:b", "medium k8s-power-impersonate:rb/shop/b:User:b",
		"low k8s-power-run-workloads:rb/shop/c:User:c")
}

func TestEscalationSaysWhatLimitedAndExecMean(t *testing.T) {
	_, _, own := escalation(t, powersSnapshot(t, []string{"crb/x", "User:a", "exec?"}))
	if len(own) != 1 {
		t.Fatal(own)
	}
	f := own[0]
	if !strings.Contains(f.Impact, "run commands or code in pods") || !strings.Contains(f.Impact, "resourceNames") {
		t.Errorf("impact = %q", f.Impact)
	}
	if !strings.Contains(f.Verification, "1.35") {
		t.Errorf("verification = %q", f.Verification)
	}
}

// One half of a pair is not a finding.
func TestEscalationHalvesAreNothing(t *testing.T) {
	for _, atom := range []string{"bind", "escalate", "write-bindings", "write-roles", "approve", "sign"} {
		check, got, _ := escalation(t, powersSnapshot(t, []string{"crb/x", "User:a", atom}))
		if len(got) != 0 || check.State != findings.Pass {
			t.Errorf("%s: %s %q", atom, check.State, got)
		}
	}
	// Nor are the halves of the two different pairs, or of two subjects.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/a", "User:a", "bind", "write-roles"},
		[]string{"crb/b", "User:b", "escalate"}, []string{"crb/c", "User:c", "write-roles"},
		[]string{"rb/x/d", "User:d", "bind"}, []string{"rb/y/d", "User:d", "write-bindings"}))
}

func TestEscalationCombinesWithinAScope(t *testing.T) {
	// Split over two bindings: each holds part of it, so each is named.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind"}, []string{"crb/w", "User:a", "write-bindings"}),
		"critical k8s-power-grant:crb/b:User:a", "critical k8s-power-grant:crb/w:User:a")
	// A cluster-wide half counts in every namespace.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind?"},
		[]string{"rb/x/w", "User:a", "write-bindings"}, []string{"rb/y/w", "User:a", "write-bindings"},
		[]string{"crb/r", "User:b", "write-roles"}, []string{"rb/z/e", "User:b", "escalate"}),
		"low k8s-power-grant:rb/x/w:User:a", "low k8s-power-grant:rb/y/w:User:a",
		"medium k8s-power-grant:rb/z/e:User:b")
	// Every binding that holds a pair by itself has its own finding.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/all", "User:a", "escalate", "write-roles"}, []string{"rb/x/w", "User:a", "bind", "write-bindings"},
		[]string{"crb/b", "User:b", "bind?", "write-bindings"}, []string{"crb/c", "User:b", "escalate", "write-roles"}),
		"critical k8s-power-grant:crb/all:User:a", "medium k8s-power-grant:rb/x/w:User:a",
		"high k8s-power-grant:crb/b:User:b", "critical k8s-power-grant:crb/c:User:b")
	// Across bindings only when that is less limited than any one of them.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind?", "write-bindings"}, []string{"crb/r", "User:a", "bind"}),
		"critical k8s-power-grant:crb/b:User:a", "critical k8s-power-grant:crb/r:User:a")
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind?", "write-bindings?"},
		[]string{"crb/r", "User:a", "bind"}, []string{"crb/w", "User:a", "write-bindings"}),
		"high k8s-power-grant:crb/b:User:a", "critical k8s-power-grant:crb/r:User:a",
		"critical k8s-power-grant:crb/w:User:a")
}

func keys(t *testing.T, s infra.K8sSnapshot) []string {
	t.Helper()
	_, got, _ := escalation(t, s)
	return got
}

// diff would call a finding fixed if its key went away.
func TestEscalationKeysStayWhenAHalfIsAdded(t *testing.T) {
	for name, tc := range map[string]struct {
		before [][]string
		added  []string
	}{
		"to one binding's pair": {[][]string{{"crb/w", "User:a", "bind", "write-bindings"}}, []string{"crb/a", "User:a", "bind"}},
		"a second writer":       {[][]string{{"crb/b", "User:a", "bind"}, {"crb/w", "User:a", "write-bindings"}}, []string{"crb/a", "User:a", "write-bindings"}},
		"a second binder":       {[][]string{{"crb/b", "User:a", "bind"}, {"crb/w", "User:a", "write-bindings"}}, []string{"crb/a", "User:a", "bind"}},
		"cluster-wide":          {[][]string{{"rb/x/b", "User:a", "bind"}, {"rb/x/w", "User:a", "write-bindings"}}, []string{"crb/a", "User:a", "bind"}},
	} {
		before := keys(t, powersSnapshot(t, tc.before...))
		after := keys(t, powersSnapshot(t, append(slices.Clone(tc.before), tc.added)...))
		for _, k := range before {
			if !slices.Contains(after, k) {
				t.Errorf("%s: %q went away: %q", name, k, after)
			}
		}
		if len(before) == 0 {
			t.Errorf("%s: nothing found", name)
		}
	}
}

func TestEscalationManyNamespacesIsQuick(t *testing.T) {
	bindings := [][]string{{"crb/b", "Group:g", "bind"}}
	for i := range 2000 {
		bindings = append(bindings, []string{fmt.Sprintf("rb/n%04d/w", i), "Group:g", "write-bindings"})
	}
	s := powersSnapshot(t, bindings...)
	start := time.Now()
	infra.EvaluateK8s("c1", []string{"k8s-rbac"}, s)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// covering is powersSnapshot with cluster_admin or wildcard_rules set on the
// binding of the first name.
func covering(t *testing.T, field string, bindings ...[]string) infra.K8sSnapshot {
	t.Helper()
	s := powersSnapshot(t, bindings...)
	if field == "cluster_admin" {
		s.RBACBindings[0].ClusterAdmin = true
	} else {
		s.RBACBindings[0].WildcardRules = true
	}
	return s
}

func TestEscalationDropsWhatIsAlreadyCovered(t *testing.T) {
	all := []string{"exec", "impersonate", "bind", "write-bindings", "approve", "sign"}
	// cluster-admin covers every power, everywhere.
	wantFindings(t, covering(t, "cluster_admin",
		append([]string{"crb/admin", "User:a"}, all...), []string{"rb/x/r", "User:a", "exec", "mint-tokens"},
		[]string{"crb/other", "User:b", "exec"}),
		"high k8s-power-exec:crb/other:User:b")
	// Wildcard rules in x cover what that binding records, in x.
	wantFindings(t, covering(t, "wildcard_rules",
		[]string{"rb/x/all", "User:a", "exec", "bind", "write-bindings"}, []string{"rb/x/r", "User:a", "exec"},
		[]string{"rb/y/r", "User:a", "exec"}, []string{"crb/r", "User:a", "exec"}),
		"medium k8s-power-exec:rb/y/r:User:a", "high k8s-power-exec:crb/r:User:a")
	// Wildcard rules on something else cover nothing.
	wantFindings(t, covering(t, "wildcard_rules",
		[]string{"crb/configmaps", "User:a"}, []string{"crb/i", "User:a", "impersonate"}),
		"critical k8s-power-impersonate:crb/i:User:a")
	// Nor what it only has limited, or has half of.
	wantFindings(t, covering(t, "wildcard_rules",
		[]string{"crb/some", "User:a", "exec?", "bind", "sign"},
		[]string{"crb/w", "User:a", "write-bindings", "approve"}),
		"medium k8s-power-exec:crb/some:User:a",
		"critical k8s-power-grant:crb/some:User:a", "critical k8s-power-grant:crb/w:User:a",
		"high k8s-power-approve-certs:crb/some:User:a", "high k8s-power-approve-certs:crb/w:User:a")
}

func TestEscalationKeysDoNotCollide(t *testing.T) {
	for _, pair := range [][2][]string{
		{{"crb/a", "User:b:User:c"}, {"crb/a:User:b", "User:c"}},
		{{"crb/a", "Group:Group:c"}, {"crb/a:Group", "Group:c"}},
		{{"crb/a", "User:b:ServiceAccount:n/c"}, {"crb/a:User:b", "ServiceAccount:n/c"}},
	} {
		s := powersSnapshot(t, append(pair[0], "exec"), append(pair[1], "exec"))
		if got := keys(t, s); len(got) != 2 {
			t.Errorf("%q: %q", pair, got)
		}
	}
	_, got, own := escalation(t, powersSnapshot(t, []string{"crb/a:User:b", "User:c", "exec"}))
	if !slices.Equal(got, []string{"high k8s-power-exec:crb/a%3AUser%3Ab:User:c"}) {
		t.Fatalf("%q", got)
	}
	if want := "RBAC binding crb/a:User:b grants exec into pods to User:c"; own[0].Title != want {
		t.Errorf("title = %q", own[0].Title)
	}
}

func TestEscalationIsUnknownWithAPowerItDoesNotKnow(t *testing.T) {
	for _, power := range []string{"teleport", "grant", "approve-certs"} {
		check, got, _ := escalation(t, powersSnapshot(t, []string{"crb/x", "User:a", power}))
		if check.State != findings.Unknown || check.Reason != "snapshot_incomplete" || len(got) != 0 {
			t.Errorf("%s: %s %q %q", power, check.State, check.Reason, got)
		}
	}
}

func TestEscalationSkipsSystemSubjects(t *testing.T) {
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/a", "User:system:kube-scheduler", "exec"},
		[]string{"crb/b", "Group:system:authenticated", "exec"}),
		"high k8s-power-exec:crb/b:Group:system:authenticated")
}

func TestEscalationIsUnknownWithoutRecordedPowers(t *testing.T) {
	for name, raw := range map[string]string{
		"old snapshot":           `{"rbac_bindings":[]}`,
		"no rbac_bindings":       `{"metadata":{"powers_recorded":true}}`,
		"marked incomplete":      `{"metadata":{"powers_recorded":true,"incomplete":["rbac_bindings"]},"rbac_bindings":[]}`,
		"a binding without them": `{"metadata":{"powers_recorded":true},"rbac_bindings":[{"name":"crb/x","subject":"User:a","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false}]}`,
		"a binding with a null":  `{"metadata":{"powers_recorded":true},"rbac_bindings":[{"name":"crb/x","subject":"User:a","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":null}]}`,
	} {
		s, err := infra.ParseK8sSnapshot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		checks, _ := infra.EvaluateK8s("c1", []string{"k8s-rbac"}, s)
		byID := map[string]findings.Check{}
		for _, c := range checks {
			byID[c.ID] = c
		}
		if c := byID["k8s.escalation"]; c.State != findings.Unknown || c.Reason != "snapshot_incomplete" {
			t.Errorf("%s: %s %q", name, c.State, c.Reason)
		}
		if name != "no rbac_bindings" && name != "marked incomplete" && byID["k8s.rbac"].State != findings.Pass {
			t.Errorf("%s: k8s.rbac = %s", name, byID["k8s.rbac"].State)
		}
	}
}

// A writer in a namespace must not take away what a binder there gives.
func TestEscalationWriterDoesNotHideTheBinder(t *testing.T) {
	// The writer is cluster-wide, then one is added beside the binder.
	before := [][]string{{"crb/w", "User:a", "write-bindings"}, {"rb/x/b", "User:a", "bind"}}
	wantFindings(t, powersSnapshot(t, before...), "medium k8s-power-grant:rb/x/b:User:a")
	wantFindings(t, powersSnapshot(t, append(before, []string{"rb/x/w", "User:a", "write-bindings"})...),
		"medium k8s-power-grant:rb/x/b:User:a", "medium k8s-power-grant:rb/x/w:User:a")
	// A limited route must not replace an unlimited one.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/w", "User:a", "write-roles"}, []string{"rb/x/e", "User:a", "escalate"},
		[]string{"crb/b", "User:a", "bind?"}, []string{"rb/x/w", "User:a", "write-bindings"}),
		"medium k8s-power-grant:rb/x/e:User:a", "low k8s-power-grant:rb/x/w:User:a")
}

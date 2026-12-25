package infra_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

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
	// Split over two bindings: the one that can write is named.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind"}, []string{"crb/w", "User:a", "write-bindings"}),
		"critical k8s-power-grant:crb/w:User:a")
	// A cluster-wide half counts in every namespace.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/b", "User:a", "bind?"},
		[]string{"rb/x/w", "User:a", "write-bindings"}, []string{"rb/y/w", "User:a", "write-bindings"},
		[]string{"crb/r", "User:b", "write-roles"}, []string{"rb/z/e", "User:b", "escalate"}),
		"low k8s-power-grant:rb/x/w:User:a", "low k8s-power-grant:rb/y/w:User:a",
		"medium k8s-power-grant:rb/z/e:User:b")
	// Cluster-wide already, a namespace adds nothing.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/all", "User:a", "escalate", "write-roles"}, []string{"rb/x/w", "User:a", "bind", "write-bindings"}),
		"critical k8s-power-grant:crb/all:User:a")
	// An unlimited pair is preferred to a limited one.
	wantFindings(t, powersSnapshot(t,
		[]string{"crb/a", "User:a", "bind?", "write-bindings"}, []string{"crb/b", "User:a", "escalate", "write-roles"}),
		"critical k8s-power-grant:crb/b:User:a")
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

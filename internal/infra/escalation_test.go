package infra_test

import (
	"errors"
	"fmt"
	"maps"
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
	s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"workloads":[],"rbac_bindings":[` +
		strings.Join(list, ",") + `]}`))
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

// running gives the snapshot one running workload, with its token mounted, for
// each "namespace/account"; "-" makes it a template with no pods, "~" one whose
// token is not mounted.
func running(t *testing.T, s infra.K8sSnapshot, accounts ...string) infra.K8sSnapshot {
	t.Helper()
	var list []string
	for i, a := range accounts {
		a, noPods := strings.CutPrefix(a, "-")
		a, noToken := strings.CutPrefix(a, "~")
		namespace, name, _ := strings.Cut(a, "/")
		replicas := 1
		if noPods {
			replicas = 0
		}
		list = append(list, fmt.Sprintf(`{"namespace":%q,"name":"deployment/w%d","replicas":%d,"privileged":false,`+
			`"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,"automount_sa_token":%t,`+
			`"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":[%q]}`,
			namespace, i, replicas, !noToken, name))
	}
	w, err := infra.ParseK8sSnapshot([]byte(`{"workloads":[` + strings.Join(list, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	s.Workloads = w.Workloads
	return s
}

// routes are the path findings' steps by the subject they start from.
func routes(t *testing.T, s infra.K8sSnapshot) map[string]string {
	t.Helper()
	_, _, own := escalation(t, s)
	out := map[string]string{}
	for _, f := range own {
		if subject, ok := strings.CutPrefix(f.Key, "k8s-escalation-path:"); ok {
			out[subject] = f.Impact
		}
	}
	return out
}

func wantPaths(t *testing.T, s infra.K8sSnapshot, want map[string]string) {
	t.Helper()
	if got := routes(t, s); !maps.Equal(got, want) {
		t.Errorf("paths = %q, want %q", got, want)
	}
}

// last is the step that ends a path.
func last(power, account, why string) string { return step(power, account) + ", which " + why }

func step(power, account string) string {
	namespace, _, _ := strings.Cut(strings.TrimPrefix(account, "ServiceAccount:"), "/")
	return "can " + power + " in " + namespace + ", so as " + account
}

const (
	saRunner  = "ServiceAccount:ci/runner"
	saBuilder = "ServiceAccount:argocd/builder"
	saAdmin   = "ServiceAccount:ops/admin"
)

// chain is User:dev → ci/runner → argocd/builder → ops/admin.
func chain() [][]string {
	return [][]string{
		{"rb/ci/e", "User:dev", "exec"},
		{"rb/argocd/r", saRunner, "run-workloads"},
		{"rb/ops/m", saBuilder, "mint-tokens"},
		{"crb/i", saAdmin, "impersonate"},
	}
}

func TestPathNamesEveryStep(t *testing.T) {
	s := running(t, powersSnapshot(t, chain()...), "ci/runner")
	three := strings.Join([]string{step("exec into pods", saRunner), step("run workloads", saBuilder),
		last("mint tokens", saAdmin, "can impersonate")}, "\n")
	wantPaths(t, s, map[string]string{
		"User:dev": three,
		saRunner:   step("run workloads", saBuilder) + "\n" + last("mint tokens", saAdmin, "can impersonate"),
		saBuilder:  last("mint tokens", saAdmin, "can impersonate"),
	})
	check, _, own := escalation(t, s)
	if check.State != findings.Fail || check.Completeness != findings.Complete {
		t.Errorf("check = %s %s", check.State, check.Completeness)
	}
	i := slices.IndexFunc(own, func(f findings.Finding) bool { return f.Key == "k8s-escalation-path:User:dev" })
	if i < 0 {
		t.Fatal("no path")
	}
	if f := own[i]; f.Title != "User:dev can reach control of the cluster" || f.Severity != "critical" ||
		!strings.Contains(f.Verification, "resourceNames") {
		t.Errorf("finding = %q %s %q", f.Title, f.Severity, f.Verification)
	}
	// Without any one link there is no path from the start.
	for i := range chain() {
		links := slices.Delete(chain(), i, i+1)
		if got := routes(t, running(t, powersSnapshot(t, links...), "ci/runner"))["User:dev"]; got != "" {
			t.Errorf("without link %d: %q", i, got)
		}
	}
}

func TestPathStopsAtFourSteps(t *testing.T) {
	bindings := [][]string{{"crb/i", "ServiceAccount:n5/a", "impersonate"}}
	for i := range 5 {
		bindings = append(bindings, []string{fmt.Sprintf("rb/n%d/m", i+1), fmt.Sprintf("ServiceAccount:n%d/a", i), "mint-tokens"})
	}
	got := routes(t, powersSnapshot(t, bindings...))
	if got["ServiceAccount:n0/a"] != "" || strings.Count(got["ServiceAccount:n1/a"], "\n") != 3 {
		t.Errorf("paths = %q", got)
	}
}

func TestPathEndsOnACycle(t *testing.T) {
	cycle := [][]string{
		{"rb/b/m", "ServiceAccount:a/a", "mint-tokens"},
		{"rb/a/m", "ServiceAccount:b/b", "mint-tokens"},
	}
	wantPaths(t, powersSnapshot(t, cycle...), map[string]string{})
	wantPaths(t, powersSnapshot(t, append(cycle, []string{"rb/c/m", "ServiceAccount:b/b", "mint-tokens"},
		[]string{"crb/i", "ServiceAccount:c/c", "impersonate"})...), map[string]string{
		"ServiceAccount:a/a": step("mint tokens", "ServiceAccount:b/b") + "\n" + last("mint tokens", "ServiceAccount:c/c", "can impersonate"),
		"ServiceAccount:b/b": last("mint tokens", "ServiceAccount:c/c", "can impersonate"),
	})
}

func TestPathGoesThroughButNotFromPlatform(t *testing.T) {
	const system = "ServiceAccount:kube-system/x"
	wantPaths(t, powersSnapshot(t,
		[]string{"rb/kube-system/m", "User:dev", "mint-tokens"},
		[]string{"rb/ops/m", system, "mint-tokens"},
		[]string{"crb/i", saAdmin, "impersonate"}),
		map[string]string{"User:dev": step("mint tokens", system) + "\n" + last("mint tokens", saAdmin, "can impersonate")})
}

func TestPathExecNeedsARunningPodWithItsToken(t *testing.T) {
	s := powersSnapshot(t, []string{"rb/ops/e", "User:dev", "exec"}, []string{"crb/i", saAdmin, "impersonate"})
	for _, w := range [][]string{nil, {"other/admin"}, {"-ops/admin"}, {"~ops/admin"}, {"ops/other"}} {
		wantPaths(t, running(t, s, w...), map[string]string{})
	}
	wantPaths(t, running(t, s, "ops/admin"), map[string]string{"User:dev": last("exec into pods", saAdmin, "can impersonate")})
}

func TestPathKubeletReachesRunningPodsAnywhere(t *testing.T) {
	s := powersSnapshot(t, []string{"crb/k", saRunner, "kubelet"}, []string{"crb/i", saAdmin, "impersonate"})
	// kubelet is critical by itself but still needs a pod to reach the goal.
	wantPaths(t, s, map[string]string{})
	wantPaths(t, running(t, s, "ops/admin"), map[string]string{saRunner: "can reach the kubelet, so as " + saAdmin + ", which can impersonate"})
}

func TestPathDoesNotFollowLimitedPowers(t *testing.T) {
	s := running(t, powersSnapshot(t,
		[]string{"rb/ops/all", "User:dev", "exec?", "run-workloads?", "mint-tokens?", "bind?", "write-bindings"},
		[]string{"crb/k", "User:k", "kubelet?"},
		[]string{"crb/i", saAdmin, "impersonate"}), "ops/admin")
	wantPaths(t, s, map[string]string{})
	_, _, own := escalation(t, s)
	for _, f := range own {
		if strings.Contains(f.Impact, "resourceNames") && !strings.Contains(f.Verification, "not followed") {
			t.Errorf("%s: verification = %q", f.Key, f.Verification)
		}
	}
}

func TestPathGoals(t *testing.T) {
	// User:dev can mint tokens in ops; whether ops/admin is worth it varies.
	for name, tc := range map[string]struct {
		field   string
		binding []string
		goal    bool
	}{
		"cluster-admin":               {"cluster_admin", []string{"crb/g", saAdmin}, true},
		"cluster-admin in one":        {"cluster_admin", []string{"rb/ops/g", saAdmin}, false},
		"wildcard on a harmless one":  {"wildcard_rules", []string{"crb/g", saAdmin}, false},
		"wildcard running workloads":  {"wildcard_rules", []string{"crb/g", saAdmin, "run-workloads"}, true},
		"wildcard limited":            {"wildcard_rules", []string{"crb/g", saAdmin, "run-workloads?"}, false},
		"wildcard in one":             {"wildcard_rules", []string{"rb/x/g", saAdmin, "run-workloads"}, false},
		"run workloads alone":         {"", []string{"crb/g", saAdmin, "run-workloads"}, false},
		"grant":                       {"", []string{"crb/g", saAdmin, "escalate", "write-roles"}, true},
		"grant limited":               {"", []string{"crb/g", saAdmin, "bind?", "write-bindings"}, false},
		"grant in one":                {"", []string{"rb/x/g", saAdmin, "bind", "write-bindings"}, false},
		"impersonate":                 {"", []string{"crb/g", saAdmin, "impersonate"}, true},
		"impersonate limited":         {"", []string{"crb/g", saAdmin, "impersonate?"}, false},
		"impersonate in one":          {"", []string{"rb/x/g", saAdmin, "impersonate"}, false},
		"admission and certificates":  {"", []string{"crb/g", saAdmin, "admission", "approve", "sign"}, false},
		"the account's user form":     {"", []string{"crb/g", "User:system:serviceaccount:ops:admin", "impersonate"}, true},
		"every account's group":       {"", []string{"crb/g", "Group:system:serviceaccounts", "impersonate"}, true},
		"its namespace's group":       {"", []string{"crb/g", "Group:system:serviceaccounts:ops", "impersonate"}, true},
		"every authenticated subject": {"", []string{"crb/g", "Group:system:authenticated", "impersonate"}, true},
		"another namespace's group":   {"", []string{"crb/g", "Group:system:serviceaccounts:other", "impersonate"}, false},
	} {
		bindings := [][]string{tc.binding, {"rb/ops/m", "User:dev", "mint-tokens"}, {"rb/ops/r", saAdmin}}
		s := powersSnapshot(t, bindings...)
		switch tc.field {
		case "cluster_admin":
			s.RBACBindings[0].ClusterAdmin = true
		case "wildcard_rules":
			s.RBACBindings[0].WildcardRules = true
		}
		if got := routes(t, s)["User:dev"]; (got != "") != tc.goal {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestPathNotFromWhoIsAlreadyThere(t *testing.T) {
	s := powersSnapshot(t, []string{"crb/g", saRunner, "impersonate", "mint-tokens"}, []string{"crb/i", saAdmin, "impersonate"})
	wantPaths(t, s, map[string]string{})
}

func TestPathGrantInANamespaceReachesItsAccounts(t *testing.T) {
	s := powersSnapshot(t, []string{"rb/ops/g", "User:dev", "bind", "write-bindings"}, []string{"crb/i", saAdmin, "impersonate"},
		[]string{"rb/ci/g", "User:other", "bind", "write-bindings"})
	wantPaths(t, s, map[string]string{"User:dev": last("grant itself roles", saAdmin, "can impersonate")})
}

func TestPathFollowsGroupMembership(t *testing.T) {
	goal := []string{"crb/i", saAdmin, "impersonate"}
	// The group's power is its members' too, and the group's own.
	wantPaths(t, powersSnapshot(t, goal, []string{"rb/ops/m", "Group:system:serviceaccounts:ci", "mint-tokens"},
		[]string{"rb/ci/r", saRunner}, []string{"rb/ci/b", saBuilder}),
		map[string]string{
			"Group:system:serviceaccounts:ci": last("mint tokens", saAdmin, "can impersonate"),
			saRunner:                          last("mint tokens", saAdmin, "can impersonate"),
		})
	// A workload's account that no binding names is still a step.
	s := running(t, powersSnapshot(t, goal, []string{"rb/ops/m", "Group:system:serviceaccounts:ci", "mint-tokens"},
		[]string{"rb/ci/e", "User:dev", "exec"}), "ci/quiet")
	if got := routes(t, s)["User:dev"]; got != step("exec into pods", "ServiceAccount:ci/quiet")+"\n"+last("mint tokens", saAdmin, "can impersonate") {
		t.Errorf("User:dev: %q", got)
	}
	// Two halves held as two identities make one power.
	wantPaths(t, powersSnapshot(t, []string{"crb/b", "Group:system:serviceaccounts", "bind"},
		[]string{"crb/w", saAdmin, "write-bindings"}, []string{"rb/ops/m", "User:dev", "mint-tokens"}),
		map[string]string{"User:dev": last("mint tokens", saAdmin, "can grant itself roles")})
	// In one namespace they reach that namespace.
	wantPaths(t, powersSnapshot(t, []string{"rb/ops/b", "Group:system:serviceaccounts:ci", "bind"},
		[]string{"rb/ops/w", saRunner, "write-bindings"}, goal),
		map[string]string{saRunner: last("grant itself roles", saAdmin, "can impersonate")})
}

func TestPathIsTheShortestAndTheSameEveryTime(t *testing.T) {
	const a, b = "ServiceAccount:ops/a", "ServiceAccount:ops/b"
	s := running(t, powersSnapshot(t,
		[]string{"rb/ops/m", "User:dev", "mint-tokens", "exec"}, []string{"rb/ci/m", "User:dev", "mint-tokens"},
		[]string{"crb/b", b, "impersonate"}, []string{"crb/a", a, "impersonate"},
		[]string{"rb/ops/n", saRunner, "mint-tokens"}), "ops/a", "ops/b")
	for range 20 {
		if got := routes(t, s)["User:dev"]; got != last("exec into pods", a, "can impersonate") {
			t.Fatalf("path = %q", got)
		}
	}
}

func TestPathNeedsRecordedPowersAndWorkloads(t *testing.T) {
	s := powersSnapshot(t, chain()...)
	s.Metadata.PowersRecorded = false
	check, got, _ := escalation(t, s)
	if check.State != findings.Unknown || len(got) != 0 {
		t.Errorf("old: %s %q", check.State, got)
	}
	for name, change := range map[string]func(*infra.K8sSnapshot){
		"absent":     func(s *infra.K8sSnapshot) { s.Workloads = nil },
		"incomplete": func(s *infra.K8sSnapshot) { s.Metadata.Incomplete = []string{"workloads"} },
	} {
		s := powersSnapshot(t, []string{"crb/x", "User:a"})
		change(&s)
		if check, _, _ := escalation(t, s); check.State != findings.Unknown || check.Completeness != findings.Partial {
			t.Errorf("%s: %s %s", name, check.State, check.Completeness)
		}
	}
}

func TestPathTextIsRedactedAndCutByLine(t *testing.T) {
	long := "ServiceAccount:ops/" + strings.Repeat("a", 5000)
	got := routes(t, powersSnapshot(t, []string{"rb/ops/m", "User:dev", "mint-tokens"}, []string{"crb/i", long, "impersonate"}))
	if n := len(got["User:dev"]); n != 4<<10 {
		t.Errorf("impact is %d bytes", n)
	}
	const secret = "ServiceAccount:ops/x-token=abc"
	got = routes(t, powersSnapshot(t, []string{"rb/ops/m", "User:dev", "mint-tokens"},
		[]string{"rb/next/m", secret, "mint-tokens"}, []string{"crb/i", "ServiceAccount:next/z", "impersonate"}))
	lines := strings.Split(got["User:dev"], "\n")
	if len(lines) != 2 || strings.Contains(lines[0], "abc") || lines[1] != last("mint tokens", "ServiceAccount:next/z", "can impersonate") {
		t.Errorf("lines = %q", lines)
	}
}

func TestPathManyBindingsAreAllFound(t *testing.T) {
	bindings := [][]string{{"crb/i", "ServiceAccount:n0/a", "impersonate"}}
	for i := range 250 {
		bindings = append(bindings,
			[]string{fmt.Sprintf("crb/%03d", i), fmt.Sprintf("ServiceAccount:n%d/a", i+1), "run-workloads"},
			[]string{fmt.Sprintf("crb/g%03d", i), "Group:system:serviceaccounts", "mint-tokens"})
	}
	s := powersSnapshot(t, bindings...)
	if n := len(routes(t, s)); n != 251 { // the 250 accounts and their group
		t.Errorf("%d paths", n)
	}
}

// Every namespace has a ServiceAccount named default, bound or not.
func TestPathReachesTheDefaultAccountOfEveryNamespace(t *testing.T) {
	const fallback = "ServiceAccount:empty/default"
	s := powersSnapshot(t, []string{"crb/g", "Group:system:serviceaccounts"}, []string{"rb/empty/r", "User:dev", "run-workloads"})
	s.RBACBindings[0].ClusterAdmin = true
	wantPaths(t, s, map[string]string{"User:dev": last("run workloads", fallback, "has cluster-admin")})

	// A listed namespace has one too; exec still needs a pod.
	s = powersSnapshot(t, []string{"crb/g", "Group:system:serviceaccounts"},
		[]string{"crb/r", "User:dev", "mint-tokens"}, []string{"crb/e", "User:exec", "exec"})
	s.RBACBindings[0].ClusterAdmin = true
	listed, err := infra.ParseK8sSnapshot([]byte(`{"namespaces":[{"name":"empty","pod_security_enforce":""}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s.Namespaces = listed.Namespaces
	wantPaths(t, s, map[string]string{"User:dev": last("mint tokens", fallback, "has cluster-admin")})
}

func TestPathFollowsImpersonationInANamespace(t *testing.T) {
	goal := []string{"crb/i", saAdmin, "impersonate"}
	wantPaths(t, powersSnapshot(t, []string{"rb/ops/i", "User:dev", "impersonate"}, goal),
		map[string]string{"User:dev": last("impersonate ServiceAccounts", saAdmin, "can impersonate")})
	wantPaths(t, powersSnapshot(t, []string{"rb/ci/i", "User:dev", "impersonate"}, goal), map[string]string{})
	wantPaths(t, powersSnapshot(t, []string{"rb/ops/i", "User:dev", "impersonate?"}, goal), map[string]string{})
}

func TestPathTellsAccountsWithSlashesApart(t *testing.T) {
	s := powersSnapshot(t, []string{"rb/ci/m", "User:dev", "mint-tokens"}, []string{"rb/ci/x", "ServiceAccount:ci/a/b"},
		[]string{"crb/i", "User:system:serviceaccount:ci:b", "impersonate"})
	// The user form is of ci/b, not of ci/a/b.
	wantPaths(t, s, map[string]string{"User:dev": last("mint tokens", "ServiceAccount:ci/b", "can impersonate")})
	if got := routes(t, s)["ServiceAccount:ci/a/b"]; got != "" {
		t.Errorf("ci/a/b: %q", got)
	}
}

func TestPathVerificationSaysWhatIsNotJudged(t *testing.T) {
	s := running(t, powersSnapshot(t, []string{"crb/k", saRunner, "kubelet"}, []string{"crb/i", saAdmin, "impersonate"}), "ops/admin")
	_, _, own := escalation(t, s)
	for _, f := range own {
		if !strings.HasPrefix(f.Key, "k8s-escalation-path:") {
			continue
		}
		if f.Impact != "can reach the kubelet, so as "+saAdmin+", which can impersonate" {
			t.Errorf("impact = %q", f.Impact)
		}
		for _, want := range []string{"still running", "cloud roles"} {
			if !strings.Contains(f.Verification, want) {
				t.Errorf("no %q in %q", want, f.Verification)
			}
		}
		return
	}
	t.Error("no path")
}

// Without replicas nothing says whether a pod runs.
func TestEscalationIsIncompleteWithoutReplicas(t *testing.T) {
	s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"rbac_bindings":[],"workloads":[
		{"namespace":"a","name":"w","privileged":false,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,
		"automount_sa_token":true,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["s"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := infra.EvaluateK8s("c1", []string{"k8s-workloads", "k8s-rbac"}, s)
	for _, c := range checks {
		switch c.ID {
		case "k8s.escalation":
			if c.State != findings.Unknown || c.Completeness != findings.Partial {
				t.Errorf("escalation = %s %s", c.State, c.Completeness)
			}
		case "k8s.workloads", "k8s.rbac":
			if c.Completeness != findings.Complete {
				t.Errorf("%s = %s %s", c.ID, c.State, c.Completeness)
			}
		}
	}
}

// Every account is in the group of all accounts, however many bindings it has.
func TestPathLargeSharedGroupIsQuick(t *testing.T) {
	const n = 10000
	bindings := [][]string{
		{"crb/i", "ServiceAccount:n7/admin", "impersonate"},
		{"crb/w", "ServiceAccount:other/writer", "write-bindings"},
	}
	accounts := []string{"n7/admin"}
	for i := range n {
		bindings = append(bindings, []string{fmt.Sprintf("rb/n%d/b", i), "Group:system:serviceaccounts", "bind"},
			[]string{fmt.Sprintf("rb/big/b%d", i), "Group:system:serviceaccounts:big", "bind"})
		accounts = append(accounts, fmt.Sprintf("big/a%d", i))
	}
	s := running(t, powersSnapshot(t, bindings...), accounts...)
	start := time.Now()
	got := routes(t, s)["ServiceAccount:other/writer"]
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	// Its cluster-wide half completes the group's in every namespace.
	if got != last("grant itself roles", "ServiceAccount:n7/admin", "can impersonate") {
		t.Errorf("writer: %q", got)
	}
}

// A subject is always also the groups Kubernetes puts it in, so a half of its own
// and one of theirs are a whole.
func TestEscalationJoinsHalvesWithTheGroupsOfASubject(t *testing.T) {
	const x, twin = "ServiceAccount:ci/x", "User:system:serviceaccount:ci:x"
	const all, ci, authn = "Group:system:serviceaccounts", "Group:system:serviceaccounts:ci", "Group:system:authenticated"
	pair := func(mine, theirs string) infra.K8sSnapshot {
		return powersSnapshot(t, []string{"crb/a", mine, "bind"}, []string{"crb/b", theirs, "write-bindings"})
	}
	for _, c := range [][2]string{{x, all}, {x, ci}, {x, twin}, {"User:bob", authn},
		{"User:system:anonymous", "Group:system:unauthenticated"}} {
		wantFindings(t, pair(c[0], c[1]), "critical k8s-power-grant:crb/a:"+c[0])
	}
	// Of two groups, the narrower one holds both.
	wantFindings(t, pair(authn, all), "critical k8s-power-grant:crb/b:"+all)
	// Both in one namespace.
	wantFindings(t, powersSnapshot(t, []string{"rb/ci/a", x, "bind"}, []string{"rb/ci/b", all, "write-bindings"}),
		"medium k8s-power-grant:rb/ci/a:"+x)
	// The group's half cluster-wide, its own in one namespace.
	wantFindings(t, powersSnapshot(t, []string{"rb/ci/a", x, "bind"}, []string{"crb/b", all, "write-bindings"}),
		"medium k8s-power-grant:rb/ci/a:"+x)
	// Its own cluster-wide, the group's in two namespaces: each is named where it holds.
	wantFindings(t, powersSnapshot(t, []string{"crb/a", x, "bind"},
		[]string{"rb/one/b", all, "write-bindings"}, []string{"rb/two/b", all, "write-bindings"}),
		"medium k8s-power-grant:rb/one/b:"+x, "medium k8s-power-grant:rb/two/b:"+x)
	wantFindings(t, powersSnapshot(t, []string{"crb/a", x, "approve"}, []string{"crb/s", all, "sign"}),
		"high k8s-power-approve-certs:crb/a:"+x)
	// Another namespace's group, and names the subject does not have.
	wantFindings(t, pair(x, "Group:system:serviceaccounts:other"))
	wantFindings(t, pair("User:system:anonymous", authn))
	wantFindings(t, pair("User:bob", all))
	wantFindings(t, powersSnapshot(t, []string{"rb/one/a", x, "bind"}, []string{"rb/two/b", all, "write-bindings"}))
	// What the group can do alone is not said again of its members.
	wantFindings(t, powersSnapshot(t, []string{"crb/a", x, "bind"}, []string{"crb/g", all, "bind", "write-bindings"}),
		"critical k8s-power-grant:crb/g:"+all)

	_, _, own := escalation(t, pair(x, all))
	if len(own) != 1 || !strings.Contains(own[0].Verification, "crb/a and crb/b") {
		t.Errorf("%+v", own)
	}
}

func TestPathSaysWhyItsLastAccountMatters(t *testing.T) {
	start := []string{"rb/ops/m", "User:dev", "mint-tokens"}
	const to = "can mint tokens in ops, so as " + saAdmin + ", which "
	for want, goal := range map[string][]string{
		"can impersonate":        {"crb/g", saAdmin, "impersonate"},
		"can grant itself roles": {"crb/g", saAdmin, "bind", "write-bindings"},
	} {
		wantPaths(t, powersSnapshot(t, start, goal), map[string]string{"User:dev": to + want})
	}
	s := powersSnapshot(t, start, []string{"crb/g", saAdmin, "impersonate"})
	s.RBACBindings[1].WildcardRules = true
	wantPaths(t, s, map[string]string{"User:dev": to + "has wildcard rules"})
	s.RBACBindings[1].ClusterAdmin = true
	wantPaths(t, s, map[string]string{"User:dev": to + "has cluster-admin"})
}

func TestPathWithExecSaysWhenItWorks(t *testing.T) {
	for power, want := range map[string]bool{"exec": true, "mint-tokens": false} {
		s := running(t, powersSnapshot(t, []string{"rb/ops/e", "User:dev", power}, []string{"crb/i", saAdmin, "impersonate"}), "ops/admin")
		_, _, own := escalation(t, s)
		for _, f := range own {
			if strings.HasPrefix(f.Key, "k8s-escalation-path:") && strings.Contains(f.Verification, "1.35") != want {
				t.Errorf("%s: %q", power, f.Verification)
			}
		}
		if len(routes(t, s)) != 1 {
			t.Errorf("%s: no path", power)
		}
	}
}

func TestEscalationSaysNamespacedImpersonationIsOfServiceAccounts(t *testing.T) {
	_, _, own := escalation(t, powersSnapshot(t, []string{"rb/ops/i", "User:dev", "impersonate"}))
	if len(own) != 1 || !strings.Contains(own[0].Impact, "act as ServiceAccounts in ops") || strings.Contains(own[0].Impact, "users") {
		t.Errorf("%+v", own)
	}
}

// A projected token is mounted by the pod's own volume, not automatically.
func TestMountedTokenIsNotSaidToBeAutomatic(t *testing.T) {
	s := running(t, powersSnapshot(t), "ci/w")
	_, finds := infra.EvaluateK8s("c1", []string{"k8s-workloads"}, s)
	for _, f := range finds {
		if strings.HasPrefix(f.Key, "k8s-sa-token-mounted:") {
			if strings.Contains(f.Title, "automatically") || !strings.Contains(f.Title, "mounts a ServiceAccount token") ||
				!strings.Contains(f.Verification, "projected") {
				t.Errorf("%q / %q", f.Title, f.Verification)
			}
			return
		}
	}
	t.Error("no finding")
}

// A group bound in very many namespaces must not give each member as many
// findings: the first hundred are named.
func TestEscalationNamesAHundredNamespacesOfAGroup(t *testing.T) {
	bindings := [][]string{{"crb/a", "ServiceAccount:ci/x", "bind"}}
	for i := range 150 {
		bindings = append(bindings, []string{fmt.Sprintf("rb/n%03d/b", i), "Group:system:serviceaccounts", "write-bindings"})
	}
	if got := keys(t, powersSnapshot(t, bindings...)); len(got) != 100 {
		t.Errorf("%d findings", len(got))
	}
}

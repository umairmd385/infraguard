package infra

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// A time that RFC 3339 can hold but, in UTC, JSON cannot is unknown: it must not
// cost the report.
func TestObservedAtAlwaysEncodes(t *testing.T) {
	for exported, want := range map[string]string{
		"9999-12-31T23:59:59-10:00": "0001-01-01T00:00:00Z",
		"0000-01-01T00:00:00+10:00": "0001-01-01T00:00:00Z",
		"9999-12-31T23:59:59Z":      "9999-12-31T23:59:59Z",
		"2026-12-24T09:00:00+10:00": "2026-12-23T23:00:00Z",
	} {
		snap, err := ParseHostSnapshot([]byte(`{"metadata":{"exported_at":"` + exported + `"},"sysctl":{"kptr_restrict":0,"suid_dumpable":0}}`))
		if err != nil {
			t.Fatal(err)
		}
		_, finds := EvaluateHost("n", []string{"host-sysctl"}, snap)
		if len(finds) != 1 || len(finds[0].Evidence) != 1 {
			t.Fatalf("%s: %+v", exported, finds)
		}
		if _, err := json.Marshal(finds); err != nil {
			t.Errorf("%s: %v", exported, err)
		}
		if got := finds[0].Evidence[0].ObservedAt.Format(time.RFC3339); got != want {
			t.Errorf("%s: observed at %s, want %s", exported, got, want)
		}
	}
}

func TestFindingWithoutEvidenceIsSeen(t *testing.T) {
	with := findings.Finding{Evidence: []findings.Evidence{{}}}
	if LacksEvidence(nil) || LacksEvidence([]findings.Finding{with}) {
		t.Error("reported as lacking")
	}
	if !LacksEvidence([]findings.Finding{with, {}}) {
		t.Error("missing evidence not seen")
	}
}

// entries is n entries of a JSON list, made from format with # as their number.
func entries(n int, format string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.ReplaceAll(format, "#", fmt.Sprintf("%05d", i))
	}
	return strings.Join(out, ",")
}

// The whole list was once copied, redacted and hashed for each backend: 40 s or more.
func TestIngressManyBackendsIsQuick(t *testing.T) {
	const n = 20000
	snap, err := ParseK8sSnapshot([]byte(`{"ingresses":[{"namespace":"a","name":"i","backends":[` + entries(n, `"b#-grafana"`) + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, finds := EvaluateK8s("prod", []string{"k8s-network"}, snap)
	if d := time.Since(start); d > 30*time.Second { // about 1 s without -race
		t.Errorf("took %v", d)
	}
	if len(finds) != n+1 || LacksEvidence(finds) { // and one for plain HTTP
		t.Errorf("%d findings, one without evidence: %v", len(finds), LacksEvidence(finds))
	}
}

// Many findings that rest on one item with a long list share one build of it. An
// Ingress has another for its plain HTTP finding, which reads other fields.
func TestSharedEvidenceIsBuiltOnce(t *testing.T) {
	const n = 100
	for name, c := range map[string]struct {
		raw, pointer, prefix string // pointer: the item with the long list
		want                 int
	}{
		"ingress backends": {`{"ingresses":[{"namespace":"a","name":"i","backends":[` + entries(n, `"b#-grafana"`) + `]}]}`,
			"/ingresses/0", "k8s-exposed-admin-ui:ingress:", n},
		"unknown scheme": {`{"ingresses":[{"namespace":"a","name":"i","class":"alb","backends":[` + entries(n, `"b#-grafana"`) + `]}]}`,
			"/ingresses/0", "k8s-admin-ui-unknown-scheme:", n},
		"route backends": {`{"http_routes":[{"namespace":"a","name":"r","parents":[{"name":"g"}],
			"backends":[` + entries(n, `{"namespace":"a","name":"b#-grafana"}`) + `]}]}`,
			"/http_routes/0", "k8s-exposed-admin-ui:httproute:", n},
		"service images": {`{"ingresses":[` + entries(n, `{"namespace":"a","name":"i#","backends":["ui"]}`) + `],
			"services":[{"namespace":"a","name":"ui","images":["grafana/grafana",` + entries(n, `"registry.example/team/image#"`) + `]}]}`,
			"/services/0", "k8s-exposed-admin-ui:ingress:", n},
		"gateway listeners": {`{"gateways":[{"namespace":"a","name":"g","listeners":[` + entries(n, `{"name":"l#","protocol":"HTTP","port":80}`) + `]}],
			"http_routes":[{"namespace":"a","name":"r","parents":[{"name":"g"}]}]}`,
			"/gateways/0", "k8s-plain-http-gateway:", n},
		"route parents": {`{"gateways":[` + entries(n, `{"namespace":"a","name":"g#","listeners":[{"name":"l","protocol":"HTTP","port":80}]}`) + `],
			"http_routes":[{"namespace":"a","name":"r","parents":[` + entries(n, `{"name":"g#"}`) + `]}]}`,
			"/http_routes/0", "k8s-plain-http-gateway:", n},
		"service accounts": {`{"workloads":[{"namespace":"a","name":"w","privileged":false,"host_namespace":false,"run_as_non_root":true,
			"service_account_names":[` + entries(n, `"s#"`) + `]}],
			"service_accounts":[` + entries(n, `{"namespace":"a","name":"s#","role_arn":"arn:aws:iam::123456789012:role/r#"}`) + `]}`,
			"/workloads/0", "k8s-irsa-role:", n},
		// Every path ends at the binding with the long list.
		"path powers": {`{"metadata":{"powers_recorded":true},"rbac_bindings":[` + entries(n, `{"name":"rb/a/b#","subject":"User:u#","system_subject":false,"cluster_admin":false,
				"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"run-workloads","limited":false}]}`) + `,
			{"name":"crb/admin","subject":"ServiceAccount:a/default","system_subject":false,"cluster_admin":true,
				"wildcard_rules":false,"grants_secrets":false,"powers":[` + entries(n, `{"power":"bind","limited":false}`) + `]}]}`,
			"/rbac_bindings/100", "k8s-escalation-path:", n},
	} {
		t.Run(name, func(t *testing.T) {
			snap, err := ParseK8sSnapshot([]byte(c.raw))
			if err != nil {
				t.Fatal(err)
			}
			asset := findings.Asset{Kind: "k8s_cluster", Name: "prod"}
			snap.src = snap.src.remembering()
			finds := slices.Concat(exposureFindings(asset, snap), identityFindings(asset, snap), escalationFindings(asset, snap))
			finds = slices.DeleteFunc(finds, func(f findings.Finding) bool { return !strings.HasPrefix(f.Key, c.prefix) })
			if len(finds) != c.want {
				t.Fatalf("%d findings, want %d", len(finds), c.want)
			}
			if LacksEvidence(finds) {
				t.Error("a finding has no evidence")
			}
			if built := len(snap.src.memo.items[c.pointer]); built < 1 || built > 2 {
				t.Errorf("%s was built %d times", c.pointer, built)
			}
			checkEvidence(t, []byte(c.raw), finds)
		})
	}
}

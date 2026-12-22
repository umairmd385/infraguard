package config

import (
	"strings"
	"testing"
	"time"
)

const exceptionsDoc = `version: 1
exceptions:
  - id: EX-1
    fingerprint: "` + digest + `"
    activity: kubernetes
    check_id: k8s.workloads
    asset_kind: k8s_cluster
    asset: stage-cluster
    stable_key: "k8s-privileged-pod:kube-system/daemonset/aws-node"
    max_severity: critical
    not_before: 2026-12-22T00:00:00Z
    not_after: "2027-03-22T00:00:00Z"
    reason: "CNI requires privileged mode"
    approved_by: "Name, role"
    reference: TICKET-123
    document: ./approvals/TICKET-123.pdf
    document_sha256: ` + digest + `
    revoked: false
`

func TestParseExceptions(t *testing.T) {
	list, err := ParseExceptions([]byte(exceptionsDoc))
	if err != nil {
		t.Fatal(err)
	}
	want := Exception{
		ID: "EX-1", Fingerprint: digest, Activity: "kubernetes", CheckID: "k8s.workloads",
		AssetKind: "k8s_cluster", Asset: "stage-cluster",
		StableKey:   "k8s-privileged-pod:kube-system/daemonset/aws-node",
		MaxSeverity: "critical",
		NotBefore:   time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC),
		NotAfter:    time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC),
		Reason:      "CNI requires privileged mode", ApprovedBy: "Name, role", Reference: "TICKET-123",
		Document: "./approvals/TICKET-123.pdf", DocumentSHA256: digest,
	}
	if len(list) != 1 || list[0] != want {
		t.Fatalf("got %+v", list)
	}
	if list, err := ParseExceptions([]byte("version: 1\nexceptions: []\n")); err != nil || len(list) != 0 {
		t.Fatalf("empty list: %v %v", list, err)
	}
	revoked, err := ParseExceptions([]byte(edit(exceptionsDoc, "revoked: false", "revoked: true")))
	if err != nil || !revoked[0].Revoked {
		t.Fatalf("revoked: %v %v", revoked, err)
	}
}

func TestParseExceptionsIsStrict(t *testing.T) {
	refused := func(name, doc, field string) {
		t.Helper()
		list, err := ParseExceptions([]byte(doc))
		e, ok := err.(*Error)
		if !ok || e.Kind != Invalid || list != nil || !strings.HasPrefix(e.Field, field) {
			t.Errorf("%s: got %v %v, want an invalid %q", name, list, err, field)
		}
	}
	// Each required key removed.
	lines := strings.SplitAfter(exceptionsDoc, "\n")
	for _, key := range []string{"id", "fingerprint", "activity", "check_id", "asset_kind", "asset", "stable_key",
		"max_severity", "not_before", "not_after", "reason", "approved_by", "reference", "document", "document_sha256"} {
		var kept []string
		for _, l := range lines {
			if !strings.HasPrefix(strings.TrimLeft(l, " -"), key+":") {
				kept = append(kept, l)
			}
		}
		if len(kept) != len(lines)-1 {
			t.Fatal("test setup: " + key)
		}
		doc := strings.Join(kept, "")
		if key == "id" { // the entry's "-" went with it
			doc = strings.Replace(doc, "    fingerprint", "  - fingerprint", 1)
		}
		refused("without "+key, doc, "exceptions[0]."+key)
	}
	for name, c := range map[string]struct{ old, new, field string }{
		"unknown key":           {"revoked: false", "extra: 1", "exceptions[0]"},
		"unknown top key":       {"version: 1", "version: 1\nextra: 1", ""},
		"version 2":             {"version: 1", "version: 2", "version"},
		"time without Z":        {"not_before: 2026-12-22T00:00:00Z", "not_before: 2026-12-22T00:00:00", "exceptions[0].not_before"},
		"time with offset":      {`"2027-03-22T00:00:00Z"`, `"2027-03-22T00:00:00+01:00"`, "exceptions[0].not_after"},
		"blank approved_by":     {`"Name, role"`, `" "`, "exceptions[0].approved_by"},
		"empty reference":       {"TICKET-123\n", "\"\"\n", "exceptions[0].reference"},
		"empty reason":          {`"CNI requires privileged mode"`, `""`, "exceptions[0].reason"},
		"long approved_by":      {"Name, role", strings.Repeat("a", 257), "exceptions[0].approved_by"},
		"document outside":      {"./approvals/TICKET-123.pdf", "../TICKET-123.pdf", "exceptions[0].document"},
		"absolute document":     {"./approvals/TICKET-123.pdf", "/etc/passwd", "exceptions[0].document"},
		"short document digest": {"document_sha256: " + digest, "document_sha256: abc", "exceptions[0].document_sha256"},
		"revoked as text":       {"revoked: false", `revoked: "no"`, "exceptions[0].revoked"},
	} {
		refused(name, edit(exceptionsDoc, c.old, c.new), c.field)
	}
	refused("no list", "version: 1\n", "exceptions")
	refused("not a list", "version: 1\nexceptions: {}\n", "exceptions")
	refused("no version", "exceptions: []\n", "version")
	refused("two documents", exceptionsDoc+"---\n"+exceptionsDoc, "")
	second := strings.SplitN(exceptionsDoc, "exceptions:\n", 2)[1]
	refused("second entry", exceptionsDoc+edit(second, "activity: kubernetes", "activity: 7"), "exceptions[1].activity")
}

func TestExceptionsFileSetting(t *testing.T) {
	base := `version: 1
project: {name: p, environment: e}
scope: {hosts: [n1]}
assessment: {activity: host, network: local, modules: [host-sysctl]}
`
	c, err := Parse([]byte(base + "policy: {exceptions_file: sub/exceptions.yaml}\n"))
	if err != nil || c.Policy.ExceptionsFile != "sub/exceptions.yaml" {
		t.Fatalf("%v %v", c, err)
	}
	if c, err := Parse([]byte(base)); err != nil || c.Policy.ExceptionsFile != "" {
		t.Fatalf("%v %v", c, err)
	}
	for _, bad := range []string{`""`, "../e.yaml", "/etc/e.yaml", ".", "7"} {
		_, err := Parse([]byte(base + "policy: {exceptions_file: " + bad + "}\n"))
		e, ok := err.(*Error)
		if !ok || e.Field != "policy.exceptions_file" {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

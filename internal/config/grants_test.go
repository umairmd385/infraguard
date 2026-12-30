package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const privateGrant = `version: 1
grants:
  - id: GR-2026-001
    activity: baseline
    network: private
    assets: [app.corp.example]
    cidrs: [10.1.0.0/24]
    activities: [private-baseline]
    not_before: 2026-12-01T00:00:00Z
    not_after: "2026-12-31T00:00:00Z"
    approved_by: "Name, role"
    reference: TICKET-1
    document: ./approvals/t1.txt
    document_sha256: ` + digest + `
`

const activeGrant = `version: 1
grants:
  - id: GR-A
    activity: active
    network: public
    assets: [api.example.com]
    cidrs: [93.184.216.10/32]
    ports: [443, 8443]
    activities: [port-scan-tcp-connect, service-detection]
    verification_token: abcdefghijklmnop1234
    not_before: 2026-12-01T00:00:00Z
    not_after: 2026-12-08T00:00:00Z
    approved_by: Name
    reference: TICKET-2
    document: approvals/t2.txt
    document_sha256: ` + digest + `
    provider_terms_acknowledged: true
`

func edit(doc, old, new string) string {
	if !strings.Contains(doc, old) {
		panic("test setup: " + old)
	}
	return strings.Replace(doc, old, new, 1)
}

func TestParseGrantsValid(t *testing.T) {
	g, err := ParseGrants([]byte(privateGrant))
	if err != nil {
		t.Fatal(err)
	}
	if len(g) != 1 || g[0].ID != "GR-2026-001" || g[0].Revoked ||
		!g[0].NotBefore.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) ||
		!g[0].NotAfter.Equal(time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)) ||
		g[0].CIDRs[0].String() != "10.1.0.0/24" || g[0].Assets[0] != "app.corp.example" {
		t.Fatalf("parsed %+v", g[0])
	}
	if _, err := ParseGrants([]byte(activeGrant)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseGrants([]byte(edit(privateGrant, "assets: [app.corp.example]", "assets: []"))); err != nil {
		t.Fatalf("cidr-only grant: %v", err)
	}
}

func TestParseGrantsRejects(t *testing.T) {
	second := privateGrant[strings.Index(privateGrant, "  - id:"):]
	p := func(old, new string) string { return edit(privateGrant, old, new) }
	a := func(old, new string) string { return edit(activeGrant, old, new) }
	for name, doc := range map[string]string{
		"empty":                   "",
		"no grants":               "version: 1\ngrants: []\n",
		"bad version":             p("version: 1", "version: 2"),
		"duplicate id":            privateGrant + second,
		"unknown key":             p("reference: TICKET-1", "reference: TICKET-1\n    signature: x"),
		"missing id":              p("  - id: GR-2026-001\n    activity", "  - activity"),
		"bad id":                  p("GR-2026-001", `"a b"`),
		"missing document":        p("    document: ./approvals/t1.txt\n", ""),
		"missing approver":        p("    approved_by: \"Name, role\"\n", ""),
		"empty reference":         p("reference: TICKET-1", `reference: ""`),
		"bad activity":            p("activity: baseline", "activity: passive"),
		"baseline public":         p("network: private", "network: public"),
		"no cidrs":                p("cidrs: [10.1.0.0/24]", "cidrs: []"),
		"public cidr private":     p("10.1.0.0/24", "93.184.216.0/24"),
		"too broad private":       p("10.1.0.0/24", "10.0.0.0/7"),
		"loopback private":        p("10.1.0.0/24", "127.0.0.0/8"),
		"host bits":               p("10.1.0.0/24", "10.1.0.1/24"),
		"wildcard asset":          p("app.corp.example", `"*.corp.example"`),
		"duplicate asset":         p("[app.corp.example]", "[app.corp.example, APP.corp.example.]"),
		"ports on baseline":       p("activities: [private-baseline]", "activities: [private-baseline]\n    ports: [443]"),
		"wrong vocabulary":        p("[private-baseline]", "[port-scan-tcp-connect]"),
		"extra vocabulary":        p("[private-baseline]", "[private-baseline, service-detection]"),
		"empty activities":        p("[private-baseline]", "[]"),
		"exploit":                 a("service-detection", "exploit"),
		"private value on active": a("service-detection", "private-baseline"),
		"duplicate value":         a("service-detection", "port-scan-tcp-connect"),
		"active without ports":    a("    ports: [443, 8443]\n", ""),
		"port zero":               a("[443, 8443]", "[0]"),
		"port range text":         a("[443, 8443]", `["1-1000"]`),
		"port too big":            a("[443, 8443]", "[65536]"),
		"duplicate port":          a("[443, 8443]", "[443, 443]"),
		"active public private":   a("93.184.216.10/32", "10.0.0.1/32"),
		"no token":                a("    verification_token: abcdefghijklmnop1234\n", ""),
		"short token":             a("abcdefghijklmnop1234", "short"),
		"token on private":        p("reference: TICKET-1", "reference: TICKET-1\n    verification_token: abcdefghijklmnop1234"),
		"terms not acknowledged":  a("provider_terms_acknowledged: true", "provider_terms_acknowledged: false"),
		"window reversed":         p(`"2026-12-31T00:00:00Z"`, `"2026-11-01T00:00:00Z"`),
		"window empty":            p(`"2026-12-31T00:00:00Z"`, `"2026-12-01T00:00:00Z"`),
		"window too long private": p(`"2026-12-31T00:00:00Z"`, `"2027-03-02T00:00:00Z"`),
		"window too long active":  a("2026-12-08T00:00:00Z", "2026-12-08T00:00:01Z"),
		"offset time":             p("2026-12-01T00:00:00Z", "2026-12-01T00:00:00+05:30"),
		"fractional time":         p("2026-12-01T00:00:00Z", "2026-12-01T00:00:00.5Z"),
		"date only":               p("2026-12-01T00:00:00Z", "2026-12-01"),
		"impossible date":         p("2026-12-01T00:00:00Z", `"2026-02-30T00:00:00Z"`),
		"short digest":            p(digest, "abc"),
		"uppercase digest":        p(digest, strings.ToUpper(digest)),
		"document traversal":      p("./approvals/t1.txt", "approvals/../../x"),
		"document absolute":       p("./approvals/t1.txt", "/etc/hostname"),
		"document dot":            p("./approvals/t1.txt", `"."`),
		"document dot slash":      p("./approvals/t1.txt", `"./"`),
		"document dot slash dot":  p("./approvals/t1.txt", `"./."`),
		"document trailing slash": p("./approvals/t1.txt", "approvals/"),
		"document trailing dot":   p("./approvals/t1.txt", "approvals/."),
		"revoked as text":         p("reference: TICKET-1", "reference: TICKET-1\n    revoked: \"no\""),
		"anchor":                  p("[app.corp.example]", "&a [app.corp.example]"),
	} {
		_, err := ParseGrants([]byte(doc))
		var e *Error
		if !errors.As(err, &e) || e.Kind != Invalid {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestGrantErrorsDoNotEchoValues(t *testing.T) {
	const s = "SEEDSECRET123"
	for _, doc := range []string{
		edit(privateGrant, "TICKET-1", s+"\n    "+s+": 1"),
		edit(privateGrant, "app.corp.example", `"`+s+`@x"`),
		edit(activeGrant, "abcdefghijklmnop1234", s),
		edit(privateGrant, digest, s),
	} {
		_, err := ParseGrants([]byte(doc))
		if err == nil || strings.Contains(err.Error(), s) {
			t.Errorf("err = %v", err)
		}
	}
}

func FuzzParseGrants(f *testing.F) {
	for _, s := range []string{privateGrant, activeGrant, "", "version: 1\ngrants: [{}]\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		grants, err := ParseGrants(data)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) || e.Msg == "internal parser failure" {
				t.Fatalf("bad error: %v", err)
			}
			return
		}
		seen := map[string]bool{}
		for _, g := range grants {
			if seen[g.ID] || len(g.CIDRs) == 0 || len(g.Activities) == 0 ||
				!g.NotAfter.After(g.NotBefore) || g.NotAfter.Sub(g.NotBefore) > 90*24*time.Hour {
				t.Fatalf("accepted grant breaks invariants: %+v", g)
			}
			seen[g.ID] = true
		}
	})
}

// The shipped example parses and every shipped invalid fixture is refused.
func TestGrantExampleAndFixtures(t *testing.T) {
	data, err := os.ReadFile("../../configs/private-baseline/grants.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseGrants(data); err != nil {
		t.Fatalf("example: %v", err)
	}
	files, err := filepath.Glob("testdata/invalid-grants/*.yaml")
	if err != nil || len(files) != 8 {
		t.Fatalf("fixtures: %d, %v", len(files), err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var e *Error
		if _, err := ParseGrants(data); !errors.As(err, &e) || e.Kind != Invalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// P1: a public grant may name only ranges in which every address is one a
// public run may connect to; the whole prefix is judged, not its ends.
func TestPublicGrantRangesAreJudgedWhole(t *testing.T) {
	for _, bad := range []string{"198.18.0.0/24", "192.0.2.0/24", "192.0.0.0/24", "2001:db8::/120", "2002::/120",
		"64:ff9b::/120", "168.63.129.0/24", "2001::/120", "fe80::/120",
		"2606:4700::5efe:a00:0/120", "2606:4700::200:5efe:a00:0/120", "2606:4700::5efe:a00:1/128", "2606:4700::5efe:0:0/96", "2606:4700::/64", "2606:4700::/32"} {
		if _, err := ParseGrants([]byte(edit(activeGrant, "93.184.216.10/32", `"`+bad+`"`))); err == nil {
			t.Errorf("a public grant naming %s was accepted", bad)
		}
	}
	for _, good := range []string{"93.184.216.10/32", "93.184.216.0/24", "2606:4700::/120", "2606:4700::5efd:a00:0/120", "2606:4700::5eff:0:0/96", "2606:4700:0:0:8000::/65"} {
		if _, err := ParseGrants([]byte(edit(activeGrant, "93.184.216.10/32", `"`+good+`"`))); err != nil {
			t.Errorf("a public grant naming %s was refused: %v", good, err)
		}
	}
}

func TestConnectionIsolationRequiresPinnedKubernetesGrant(t *testing.T) {
	k8s := `version: 1
grants:
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod]
    activities: [k8s-readonly-audit]
    not_before: "2026-12-01T00:00:00Z"
    not_after: "2026-12-31T00:00:00Z"
    approved_by: reviewer
    reference: CHG-1
    document: approval.txt
    document_sha256: ` + digest + "\n"
	pinned := k8s + "    connection_sha256: " + digest + "\n"
	// The isolated worker mode is gone (ADR-0020): refused with what to do, never
	// run as something weaker.
	_, err := ParseGrants([]byte(pinned + "    connection_isolation: isolated_worker\n"))
	if err == nil || !strings.Contains(err.Error(), "was removed") || !strings.Contains(err.Error(), "application_only") {
		t.Errorf("isolated_worker: %v", err)
	}
	if _, err := ParseGrants([]byte(pinned + "    connection_isolation: application_only\n")); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"no pin":           k8s + "    connection_isolation: application_only\n",
		"unsupported mode": pinned + "    connection_isolation: enforced\n",
		"wrong activity":   privateGrant + "    connection_sha256: " + digest + "\n",
	} {
		if _, err := ParseGrants([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

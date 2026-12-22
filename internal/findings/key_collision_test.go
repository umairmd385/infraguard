package findings

import (
	"strings"
	"testing"
)

func TestRedactedOrTruncatedKeysStayDistinct(t *testing.T) {
	mk := func(key string) Finding {
		f, err := New(Input{
			CheckID: "k8s.rbac", CheckVersion: "1", Key: key,
			Asset: Asset{Kind: "k8s_cluster", Name: "c1"}, State: Fail, Severity: "high", Confidence: "high",
			Title: "t", Impact: "i", Remediation: Remediation{General: "r"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	long := strings.Repeat("x", 300)
	for _, pair := range [][2]string{
		{"k8s-rbac-wildcard:rb/ci/token:ServiceAccount:ci/a", "k8s-rbac-wildcard:rb/ci/token:ServiceAccount:ci/b"},
		{long + "a", long + "b"},
	} {
		a, b := mk(pair[0]), mk(pair[1])
		if a.Fingerprint == b.Fingerprint {
			t.Fatalf("keys %q and %q share a fingerprint", pair[0], pair[1])
		}
		if len(a.Key) > maxShort || a.Key != clean(a.Key) && len(a.Key) == 0 {
			t.Fatalf("bad key %q", a.Key)
		}
		if mk(pair[0]).Fingerprint != a.Fingerprint {
			t.Fatal("fingerprint is not stable")
		}
	}
	if f := mk("generic-api-key:config/a.env:3"); strings.Contains(f.Key, "a.env:3") {
		t.Fatalf("redaction was lost: %q", f.Key)
	}
	if f := mk("root-access-keys-present"); f.Key != "root-access-keys-present" {
		t.Fatalf("an unredacted key must not change: %q", f.Key)
	}
}

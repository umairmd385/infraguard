package scan

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestName(t *testing.T) {
	for in, want := range map[string]string{
		"arn:aws:eks:ap-southeast-2:123456789012:cluster/Prod": "prod",
		"kubernetes-admin@kubernetes":                          "kubernetes-admin-kubernetes",
		"--":                                                   "unnamed", "": "unnamed",
		"_.web 01": "web-01", strings.Repeat("a", 200): strings.Repeat("a", 128),
	} {
		if got := Name(in); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJudgeKeepsFindingsForAnyClusterName(t *testing.T) {
	raw := []byte(`{"metadata":{"target":"arn:aws:eks:x:1:cluster/Prod"},"network_policies":[{"namespace":"a","policy_count":0}]}`)
	r, err := Judge(K8s, raw)
	if err != nil || r.Target != "prod" || len(r.Findings) == 0 || r.Internal {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestJudgeAWSNeedsAnAccount(t *testing.T) {
	if _, err := Judge(AWS, []byte(`{"root_mfa_enabled":false}`)); !errors.Is(err, ErrNoAccount) {
		t.Fatal(err)
	}
}

// An empty snapshot proves nothing, so no check of any kind may pass.
func TestJudgeGapIsNeverAPass(t *testing.T) {
	for k, raw := range map[Kind]string{
		K8s:  `{}`,
		AWS:  `{"metadata":{"target":"123456789012","exported_at":"2020-01-01T00:00:00Z"}}`,
		Host: `{}`,
	} {
		r, err := Judge(k, []byte(raw))
		if err != nil || len(r.Checks) < 3 || r.SnapshotSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) {
			t.Fatalf("%s: %+v %v", k, r, err)
		}
		for _, c := range r.Checks {
			if c.State != findings.Unknown || c.Target != r.Target {
				t.Errorf("%s: %+v", k, c)
			}
		}
	}
}

func TestJudgeRefusesBadInput(t *testing.T) {
	if _, err := Judge(Host, []byte(`{"surprise":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := Judge(Kind("gcp"), []byte(`{}`)); err == nil {
		t.Error("unknown kind accepted")
	}
}

// The finding is kept, and the scan has an internal error, as an audit has.
func TestFindingWithoutEvidenceIsInternal(t *testing.T) {
	r, err := Judge(Host, []byte(`{"sysctl":{"kptr_restrict":0,"suid_dumpable":0}}`))
	if err != nil || r.Internal || len(r.Findings) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, internal := collect(r.Findings); internal {
		t.Error("evidence was there")
	}
	bare := r.Findings[0]
	bare.Evidence = nil
	c, internal := collect([]findings.Finding{bare})
	if !internal || len(c.Findings()) != 1 {
		t.Errorf("internal %v, %d findings", internal, len(c.Findings()))
	}
}

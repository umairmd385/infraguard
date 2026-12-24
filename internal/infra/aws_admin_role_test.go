package infra

import (
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestAdminRolesAreInformational(t *testing.T) {
	const base = `"root_mfa_enabled":true,"root_access_keys_active":false,"iam_users":[],"iam_escalation_paths":[]`
	eval := func(raw string) (findings.Check, []findings.Finding) {
		s, err := ParseAWSSnapshot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		c, f := EvaluateAWS("123456789012", []string{"aws-iam"}, s)
		return c[0], f
	}
	// Without the field nothing is known about administrator roles.
	if c, f := eval(`{` + base + `}`); c.State != findings.Unknown || len(f) != 0 {
		t.Fatalf("old snapshot: %s %v", c.State, findingKeys(f))
	}
	c, f := eval(`{` + base + `,"iam_admin_roles":["deploy"]}`)
	if !slices.Equal(findingKeys(f), []string{"iam-admin-role:deploy"}) || f[0].Severity != "info" || c.State != findings.Warning {
		t.Fatalf("%s %+v", c.State, f)
	}
}

func TestSSOReservedAdminRolesRaiseNoFinding(t *testing.T) {
	s, err := ParseAWSSnapshot([]byte(`{"root_mfa_enabled":true,"root_access_keys_active":false,"iam_users":[],"iam_escalation_paths":[],
		"iam_admin_roles":["AWSReservedSSO_AdministratorAccess_0123456789abcdef"]}`))
	if err != nil {
		t.Fatal(err)
	}
	c, f := EvaluateAWS("123456789012", []string{"aws-iam"}, s)
	want := "iam-admin-role:AWSReservedSSO_AdministratorAccess_0123456789abcdef"
	if len(f) != 0 || c[0].State != findings.Pass || !c[0].ValidObservations() ||
		!slices.ContainsFunc(c[0].Observations, func(o findings.Observation) bool { return o.ID == want }) {
		t.Fatalf("%+v %v", c[0], findingKeys(f))
	}
}

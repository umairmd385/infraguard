package infra

import (
	"strings"
	"testing"
)

// A group attached to nothing is rated low. Unknown attachment changes nothing,
// and no finding is ever dropped.
func TestAttachmentChangesOnlyTheRating(t *testing.T) {
	for _, c := range []struct{ fields, severity, title string }{
		{``, "high", ""},
		{`,"interfaces":0,"public_interfaces":0`, "low", "(attached to no network interface)"},
		{`,"interfaces":3,"public_interfaces":1`, "high", "(attached to 3 network interfaces, 1 with a public IP)"},
		{`,"interfaces":2,"public_interfaces":0`, "high", "(attached to 2 network interfaces, 0 with a public IP)"},
	} {
		s, err := ParseAWSSnapshot([]byte(`{"metadata":{"world_ports_complete":true},"security_groups":[{"id":"sg-1","default_vpc":false,"ingress_world":true,"all_ports":false,"ports":[6379],"port_ranges":[]` + c.fields + `}],"ec2_instances":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, found := EvaluateAWS("123456789012", []string{"aws-vpc"}, s)
		if len(found) != 1 || found[0].Severity != c.severity || !strings.HasSuffix(found[0].Title, c.title) {
			t.Errorf("%q: %+v", c.fields, found)
		}
	}
}

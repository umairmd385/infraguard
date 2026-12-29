package cli

import "testing"

func TestAnchorFlagsRequireUnambiguousModes(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"--dir", "reports", "--run", "id"}, true},
		{[]string{"--dir=reports", "--run=id", "--sign-key", "key"}, true},
		{[]string{"--dir=reports", "--run=id", "--verify=r.json", "--trusted-key=pub"}, true},
		{[]string{"--dir=reports", "--run=id", "--trusted-key=pub"}, false},
		{[]string{"--dir=reports", "--run=id", "--verify=r", "--sign-key=key"}, false},
		{[]string{"--dir=reports", "--run=id", "--verify=r", "--verify=other"}, false},
		{[]string{"--dir", "--run", "id"}, false},
		{[]string{"--dir=reports", "--run=id", "--sign-key="}, false},
	} {
		if _, ok := parseAnchorFlags(tc.args); ok != tc.ok {
			t.Errorf("parseAnchorFlags(%q) = %v, want %v", tc.args, ok, tc.ok)
		}
	}
}

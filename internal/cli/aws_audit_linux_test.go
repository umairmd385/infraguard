//go:build linux

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
)

// A pinned AWS connection is collected natively. Here nothing answers the
// resolver, so no request is made and every check says collection failed.
func TestAuditWithAnAWSConnectionReportsAFailedCollection(t *testing.T) {
	config := file(t, `version: 1
project: {name: p, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-vpc], operation_timeout: 2s}
infra: {aws_connection_file: binding.json}
authorization: {grants_file: grants.yaml, grant_id: G1}
dns: {resolver: "127.0.0.1:1"}
`)
	dir := filepath.Dir(config)
	write := func(name, body string) string {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		return hex.EncodeToString(sum[:])
	}
	binding := fmt.Sprintf(`{"version":1,"account":"123456789012","caller_arn":"arn:aws:iam::123456789012:user/audit",`+
		`"regions":["ap-south-1"],"access_key_id":"AKIAEXAMPLEEXAMPLE00","secret_file":"secret","secret_sha256":%q}`, write("secret", "very-secret-key"))
	stamp := "2006-01-02T15:04:05Z"
	write("grants.yaml", fmt.Sprintf(`version: 1
grants:
  - id: G1
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "%s"
    not_after: "%s"
    approved_by: sec
    reference: CHG-1
    document: approval.txt
    document_sha256: %s
    connection_sha256: %s
    connection_isolation: application_only
`, time.Now().UTC().Add(-time.Minute).Format(stamp), time.Now().UTC().Add(time.Hour).Format(stamp),
		write("approval.txt", "approved"), write("binding.json", binding)))
	code, out, errs := run(env(nil), "audit", "--config", config)
	got := stored(t, config, errs)
	if code != engine.ExitIncomplete || len(got.Checks) == 0 {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	for _, c := range got.Checks {
		if c.Reason != "collection_failed" {
			t.Errorf("%s: %s %s", c.ID, c.State, c.Reason)
		}
	}
}

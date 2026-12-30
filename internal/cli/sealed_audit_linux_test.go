//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An audit with an encryption key leaves no plaintext inventory behind, its
// report still verifies, and protect recovers the exact input.
func TestAuditKeepsItsInputEncrypted(t *testing.T) {
	config := file(t, `version: 1
project: {name: p, environment: production}
scope: {hosts: [web01]}
assessment: {activity: host, network: local, modules: [docker-daemon]}
infra: {snapshot_file: host.json}
reporting: {output_directory: reports, encryption_key_file: keys/reports.hex}
`)
	dir := filepath.Dir(config)
	input := []byte(`{"metadata":{"target":"web01","exported_at":"` + time.Now().UTC().Format(time.RFC3339) + `"},` +
		`"containers":[{"name":"s3cr3t-container","privileged":true,"docker_socket_mounted":false}]}`)
	for name, body := range map[string][]byte{"host.json": input, "keys/reports.hex": []byte(strings.Repeat("ab", 32))} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errs := run(env(nil), "audit", "--config", config)
	got := stored(t, config, errs)
	sum := sha256.Sum256(input)
	if got.Digests["snapshot"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	runDir := filepath.Join(dir, "reports", got.RunID)
	if _, err := os.Lstat(filepath.Join(runDir, "input-snapshot.json")); err == nil {
		t.Fatal("plaintext input kept")
	}
	recovered := filepath.Join(dir, "recovered")
	if err := os.Mkdir(recovered, 0o700); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(recovered, "input.json")
	code, _, errs = run(env(nil), "protect", "open", "--kind", "stored", "--in", filepath.Join(runDir, "input-snapshot.json.enc"),
		"--out", outFile, "--key", filepath.Join(dir, "keys", "reports.hex"))
	if body, err := os.ReadFile(outFile); code != ExitOK || err != nil || !bytes.Equal(body, input) {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestAuditWithAnUnusableKeyIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		path, body string
		mode       os.FileMode
	}{
		"missing":            {"keys/k", "", 0},
		"short":              {"keys/k", "abcd", 0o600},
		"readable by others": {"keys/k", strings.Repeat("ab", 32), 0o644},
		"among the reports":  {"reports/k", strings.Repeat("ab", 32), 0o600},
	} {
		config := file(t, `version: 1
project: {name: p, environment: production}
scope: {hosts: [web01]}
assessment: {activity: host, network: local, modules: [docker-daemon]}
infra: {snapshot_file: host.json}
reporting: {output_directory: reports, encryption_key_file: `+tc.path+`}
`)
		dir := filepath.Dir(config)
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(tc.path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if tc.mode != 0 {
			p := filepath.Join(dir, tc.path)
			if err := os.WriteFile(p, []byte(tc.body), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, tc.mode); err != nil {
				t.Fatal(err)
			}
		}
		code, out, errs := run(env(nil), "audit", "--config", config)
		if code == ExitOK || strings.Contains(out, "report ") || !strings.Contains(errs, "encryption") {
			t.Errorf("%s: exit %d %q %q", name, code, out, errs)
		}
	}
}

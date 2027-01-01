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

	"github.com/umairmd385/infraguard/internal/engine"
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

func TestConfidentialAuditRequiresKeyForVerifiedReads(t *testing.T) {
	config := file(t, `version: 1
project: {name: p, environment: production}
scope: {hosts: [web01]}
assessment: {activity: host, network: local, modules: [docker-daemon]}
infra: {snapshot_file: host.json}
reporting: {output_directory: reports, encryption_key_file: keys/reports.hex, confidential: true}
`)
	dir := filepath.Dir(config)
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "reports.hex")
	input := []byte(`{"metadata":{"target":"web01","exported_at":"` + time.Now().UTC().Format(time.RFC3339) + `"},"containers":[{"name":"private-container","privileged":true,"docker_socket_mounted":false}]}`)
	for path, body := range map[string][]byte{keyPath: []byte(strings.Repeat("ab", 32)), filepath.Join(dir, "host.json"): input} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, _, errs := run(env(nil), "audit", "--config", config)
	runs, err := os.ReadDir(filepath.Join(dir, "reports"))
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs: %v %s", err, errs)
	}
	runDir := filepath.Join(dir, "reports", runs[0].Name())
	if _, err := os.Stat(filepath.Join(runDir, "report.json")); !os.IsNotExist(err) {
		t.Fatal("plaintext report exists")
	}
	for _, name := range []string{"report.json.enc", "audit.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(runDir, name))
		if err != nil || bytes.Contains(raw, []byte("private-container")) {
			t.Fatalf("%s leaked or unreadable", name)
		}
	}
	reportPath := filepath.Join(runDir, "report.json.enc")
	code, _, _ := run(env(nil), "report", "--input", reportPath, "--format", "sarif")
	if code == ExitOK {
		t.Fatal("read confidential report without key")
	}
	code, out, errs := run(env(nil), "report", "--input", reportPath, "--format", "sarif", "--decrypt-key", keyPath)
	// The snapshot is partial, so the keyed export reports it as incomplete.
	if code != engine.ExitIncomplete || !strings.Contains(out, `"2.1.0"`) {
		t.Fatalf("%d %s %s", code, out, errs)
	}
}

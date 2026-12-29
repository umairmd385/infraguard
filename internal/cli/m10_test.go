//go:build linux && !infraguard_testchecks

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/supplychain"
)

func TestM10SBOMAndAuditAnchorEndToEnd(t *testing.T) {
	code, sbomOut, errs := run(env(nil), "sbom")
	if code != 0 {
		t.Fatalf("sbom exit=%d stderr=%s", code, errs)
	}
	var bom supplychain.SBOM
	if err := json.Unmarshal([]byte(sbomOut), &bom); err != nil {
		t.Fatalf("invalid sbom JSON: %v\n%s", err, sbomOut)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected SBOM header: %+v", bom)
	}

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("host.json", `{
  "containers": [],
  "docker_daemon": {"unencrypted_tcp": false, "icc_enabled": false, "no_new_privileges": true},
  "sysctl": {"kptr_restrict": 2, "suid_dumpable": 0},
  "ssh": {"permit_root_login": false, "password_authentication": false}
}`)
	cfgPath := write("host.yaml", `version: 1
project: {name: m10-anchor-test, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host.json}
reporting: {output_directory: ./reports}
`)

	if code, out, errs := run(env(nil), "audit", "--config", cfgPath); code != 0 {
		t.Fatalf("audit exit=%d out=%s err=%s", code, out, errs)
	} else {
		repPath := extractReportPath(t, out)
		runDir := filepath.Dir(repPath)
		reportsRoot := filepath.Dir(runDir)
		runID := filepath.Base(runDir)

		acode, aout, aerr := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID)
		if acode != 0 {
			t.Fatalf("anchor create exit=%d err=%s", acode, aerr)
		}
		receipt, err := supplychain.ParseAnchor([]byte(aout))
		if err != nil {
			t.Fatalf("parse anchor receipt: %v", err)
		}
		if receipt.RunID != runID || receipt.AuditRecords < 2 || receipt.RootDigest == "" {
			t.Fatalf("unexpected anchor receipt: %+v", receipt)
		}
		receiptFile := write("anchor.json", aout)

		vcode, vout, verr := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--verify", receiptFile)
		if vcode != 0 || !strings.Contains(vout, "anchor verified: run "+runID) {
			t.Fatalf("anchor verify exit=%d out=%q err=%q", vcode, vout, verr)
		}
		pub, priv, err := supplychain.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		keyFile := write("signing.key", priv)
		pubFile := write("trusted.pub", pub)
		code, signed, errs := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--sign-key", keyFile)
		if code != 0 {
			t.Fatalf("sign exit=%d err=%s", code, errs)
		}
		signedFile := write("signed.json", signed)
		if code, _, errs := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--verify", signedFile, "--trusted-key", pubFile); code != 0 {
			t.Fatalf("trusted verification exit=%d err=%s", code, errs)
		}
		wrong, _, err := supplychain.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		wrongFile := write("wrong.pub", wrong)
		for _, receipt := range []string{signedFile, receiptFile} {
			if code, _, _ := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--verify", receipt, "--trusted-key", wrongFile); code == 0 {
				t.Fatal("trusted verification accepted wrong signer or unsigned receipt")
			}
		}
		if err := os.Chmod(keyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--sign-key", keyFile); code == 0 {
			t.Fatal("signing accepted a publicly readable key")
		}

		// Tampering with the external anchor's pinned root digest must fail verification.
		badReceipt := receipt
		badReceipt.RootDigest = strings.Repeat("0", 64)
		badBytes, _ := json.Marshal(badReceipt)
		badFile := write("bad_anchor.json", string(badBytes))
		if fcode, _, _ := run(env(nil), "anchor", "--dir", reportsRoot, "--run", runID, "--verify", badFile); fcode == 0 {
			t.Fatal("anchor verify accepted forged root_digest")
		}
	}
}

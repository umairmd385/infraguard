//go:build linux && !infraguard_testchecks

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
)

// outDir is a directory only this user can write, as reading a saved report needs.
func outDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(d, "reports")
}

// age gives the report just saved an older name, so that a second scan within
// the same second does not collide with it.
func age(t *testing.T, dir, stamp string) string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, "host-node-1-2???????T??????Z.json"))
	if err != nil || len(found) == 0 {
		t.Fatalf("no saved report: %v %v", found, err)
	}
	newest := found[len(found)-1]
	old := filepath.Join(dir, "host-node-1-"+stamp+".json")
	for _, ext := range []string{".html", ".sarif"} {
		_ = os.Remove(strings.TrimSuffix(newest, ".json") + ext)
	}
	if err := os.Rename(newest, old); err != nil {
		t.Fatal(err)
	}
	return old
}

func hostSnapshot(ssh, sysctl string) string {
	return `{"metadata":{"target":"node-1"},"containers":[],` +
		`"docker_daemon":{"unencrypted_tcp":false,"icc_enabled":false,"no_new_privileges":true},` +
		`"ssh":{` + ssh + `},"sysctl":{` + sysctl + `}}`
}

const (
	rootLogin = `"permit_root_login":true,"password_authentication":false`
	passwords = `"permit_root_login":false,"password_authentication":true`
	hardened  = `"kptr_restrict":2,"suid_dumpable":0`
)

func TestScanComparesWithTheLastSavedRun(t *testing.T) {
	dir := outDir(t)
	code, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	if code != engine.ExitFindings || !strings.Contains(out, "No earlier host report for node-1") {
		t.Fatalf("first run: exit %d: %s %s", code, out, errs)
	}
	age(t, dir, "20200101T000000Z")

	_, out, errs = run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(passwords, hardened)), "--out", dir)
	for _, want := range []string{"Compared with the last run (", "1 new · 1 fixed · 0 unchanged", "NEW ", "FIXED "} {
		if !strings.Contains(out, want) {
			t.Errorf("second run lacks %q: %s %s", want, out, errs)
		}
	}
}

// The newest earlier report counts, not any earlier one.
func TestScanComparesWithTheNewestRun(t *testing.T) {
	dir := outDir(t)
	for stamp, ssh := range map[string]string{"20200101T000000Z": rootLogin, "20210101T000000Z": passwords} {
		run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(ssh, hardened)), "--out", dir)
		age(t, dir, stamp)
	}
	_, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(passwords, hardened)), "--out", dir)
	if !strings.Contains(out, "0 new · 0 fixed · 1 unchanged") {
		t.Fatalf("%s %s", out, errs)
	}
}

// What the scan could not check is never reported as fixed.
func TestScanDoesNotCallUncheckedFindingsFixed(t *testing.T) {
	dir := outDir(t)
	run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	age(t, dir, "20200101T000000Z")
	_, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(`"permit_root_login":false`, hardened)), "--out", dir)
	if !strings.Contains(out, "0 fixed") || !strings.Contains(out, "1 could not be checked") || !strings.Contains(out, "UNKNOWN ") {
		t.Fatalf("%s %s", out, errs)
	}
}

// A damaged earlier report is said, and does not change the scan's result.
func TestScanSaysWhenItCannotCompare(t *testing.T) {
	dir := outDir(t)
	run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	old := age(t, dir, "20200101T000000Z")
	if err := os.WriteFile(old, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	if code != engine.ExitFindings || !strings.Contains(out, "NOT COMPARED") || !strings.Contains(out, "saved ") {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
}

// A report that others could have replaced is not compared with, and the
// message says how to put that right.
func TestScanDoesNotCompareInASharedDirectory(t *testing.T) {
	dir := outDir(t)
	run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	age(t, dir, "20200101T000000Z")
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	_, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, hostSnapshot(rootLogin, hardened)), "--out", dir)
	if !strings.Contains(out, "NOT COMPARED") || !strings.Contains(out, "chmod go-w") {
		t.Fatalf("%s %s", out, errs)
	}
}

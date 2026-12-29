//go:build linux && !infraguard_testchecks

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/scan"
)

const quickNotice = "Quick scan: no approval recorded, result not tamper-evident."

func dirFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = string(b)
	}
	return m
}

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func named(t *testing.T, m map[string]string, suffix string) (string, string) {
	t.Helper()
	for name, body := range m {
		if strings.HasSuffix(name, suffix) {
			return name, body
		}
	}
	t.Fatalf("no %s in %d files", suffix, len(m))
	return "", ""
}

func TestScanOutSavesPrivateReports(t *testing.T) {
	base := privateDir(t) // "report" and "diff" refuse a shared directory
	out := filepath.Join(base, "a", "reports")
	p := scanFile(t, scanHost)
	code, stdout, errs := run(env(nil), "scan", "host", "--snapshot", p, "--out", out)
	if code != engine.ExitFindings {
		t.Fatalf("exit %d: %s %s", code, stdout, errs)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", info, err)
	}
	first := dirFiles(t, out)
	if len(first) != 3 {
		t.Fatalf("files: %d", len(first))
	}
	for name, body := range first {
		info, err := os.Stat(filepath.Join(out, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
		if !strings.HasPrefix(name, "host-node-1-") {
			t.Errorf("name %s", name)
		}
		if !strings.Contains(stdout, "saved "+filepath.Join(out, name)+"\n") {
			t.Errorf("not said: %s in %s", name, stdout)
		}
		if !strings.HasSuffix(name, ".json") && !strings.Contains(body, quickNotice) {
			t.Errorf("%s has no notice", name)
		}
	}
	name, body := named(t, first, ".json")
	if _, err := time.Parse("host-node-1-20060102T150405Z.json", name); err != nil {
		t.Errorf("name: %v", err)
	}
	rep, err := findings.Decode([]byte(body))
	if err != nil || !rep.QuickScan || rep.Activity != "host" || rep.Network != "local" || len(rep.RunID) != 32 || len(rep.Findings) == 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	if _, html := named(t, first, ".html"); strings.Contains(html, "Trust Store") {
		t.Error("the page names a trust store")
	}

	// "report" says it too, whoever renders the file.
	saved := filepath.Join(out, name)
	for _, format := range []string{"html", "sarif"} {
		if _, page, errs := run(env(nil), "report", "--input", saved, "--format", format); !strings.Contains(page, quickNotice) {
			t.Errorf("report %s: %s", format, errs)
		}
	}

	// A second run, in the same second or a later one, changes nothing saved.
	run(env(nil), "scan", "host", "--snapshot", p, "--out", out)
	second := dirFiles(t, out)
	for name, body := range first {
		if second[name] != body {
			t.Errorf("%s was changed", name)
		}
	}

	other := privateDir(t)
	run(env(nil), "scan", "host", "--snapshot", p, "--out="+other)
	next, _ := named(t, dirFiles(t, other), ".json")
	code, diff, errs := run(env(nil), "diff", "--previous", saved, "--current", filepath.Join(other, next))
	if code == ExitInvalid || code == ExitInternal || strings.Count(errs, "unverified input") != 2 || diff == "" {
		t.Errorf("diff: exit %d: %s %s", code, diff, errs)
	}
}

func TestScanSaveNeverOverwrites(t *testing.T) {
	r, err := scan.Judge(scan.Host, []byte(scanHost))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rep, _ := quickReport(r, "dev", "linux/amd64", now, now, "high")
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	other, _ := quickReport(r, "dev", "linux/amd64", now, now, "high")
	if rep.RunID == other.RunID {
		t.Error("run IDs repeat")
	}
	dir := t.TempDir()
	paths, err := saveReport(dir, "host-node-1", rep)
	if err != nil || len(paths) != 3 {
		t.Fatalf("%v %v", paths, err)
	}
	before := dirFiles(t, dir)
	if paths, err := saveReport(dir, "host-node-1", other); err == nil || len(paths) != 0 {
		t.Errorf("saved again: %v %v", paths, err)
	}
	after := dirFiles(t, dir)
	for name := range before {
		if after[name] != before[name] {
			t.Errorf("%s was changed", name)
		}
	}
}

func TestScanSaveFailureIsReported(t *testing.T) {
	p := scanFile(t, scanHost)
	code, _, errs := run(env(nil), "scan", "host", "--snapshot", p, "--out", p) // a file, not a directory
	if code != ExitInternal || !strings.Contains(errs, "cannot save the report") {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestScanFormatJSON(t *testing.T) {
	e := liveEnv(t, snapshots(map[scan.Kind]string{scan.K8s: liveK8s, scan.AWS: liveAWS}))
	out := t.TempDir()
	code, stdout, errs := runAuthorizedScan(e, "scan", "k8s", "aws", "host", "--format", "json", "--out", out)
	var reps []json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &reps); err != nil || len(reps) != 2 {
		t.Fatalf("exit %d: %v %s %s", code, err, stdout, errs)
	}
	var activities []string
	for _, raw := range reps {
		rep, err := findings.Decode(raw)
		if err != nil || !rep.QuickScan {
			t.Fatalf("%v %s", err, raw)
		}
		activities = append(activities, rep.Activity+"/"+rep.Network)
	}
	if !slices.Equal(activities, []string{"kubernetes/cluster", "cloud/provider"}) {
		t.Error(activities)
	}
	for _, want := range []string{"Reading: kubernetes context ", "NOT CHECKED  host: not collected: ", "saved ", "Attack paths across k8s, aws: ", quickNotice} {
		if !strings.Contains(errs, want) {
			t.Errorf("missing %q in %s", want, errs)
		}
	}
	if n := len(dirFiles(t, out)); n != 6 {
		t.Errorf("files: %d", n)
	}

	e = liveEnv(t, snapshots(nil))
	if code, stdout, _ := runAuthorizedScan(e, "scan", "host", "--format=json"); code != ExitUnmet || stdout != "[]\n" {
		t.Errorf("nothing read: %d %q", code, stdout)
	}
}

func TestScanExitRanking(t *testing.T) {
	for _, c := range [][3]int{
		{ExitInternal, ExitUnmet, ExitInternal},
		{ExitInternal, engine.ExitFindings, ExitInternal},
		{engine.ExitFindings, ExitUnmet, engine.ExitFindings},
		{ExitUnmet, engine.ExitIncomplete, ExitUnmet},
		{engine.ExitOK, engine.ExitInsufficient, engine.ExitInsufficient},
	} {
		for _, got := range []int{worseExit(c[0], c[1]), worseExit(c[1], c[0])} {
			if got != c[2] {
				t.Errorf("%v: %d", c, got)
			}
		}
	}
}

func TestScanOutUsage(t *testing.T) {
	p := scanFile(t, scanHost)
	for _, args := range [][]string{
		{"scan", "host", "--snapshot", p, "--format", "yaml"},
		{"scan", "host", "--snapshot", p, "--out"},
		{"scan", "host", "--snapshot", p, "--out="},
		{"scan", "host", "--snapshot", p, "--out", "a", "--out", "b"},
		{"scan", "--show-script", "k8s", "--out", "a"},
		{"scan", "--show-script", "k8s", "--format", "json"},
	} {
		if code, stdout, _ := run(env(nil), args...); code != ExitInvalid || stdout != "" {
			t.Errorf("%v: exit %d, out %q", args, code, stdout)
		}
	}
}

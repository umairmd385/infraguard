//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/collect"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
	"github.com/umairmd385/infraguard/internal/scan"
)

const (
	liveK8s = `{"metadata":{"target":"prod"},"workloads":[{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],` +
		`"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/ci"}]}`
	liveAWS = `{"metadata":{"target":"123456789012"},"iam_admin_roles":["ci"]}`
)

// liveEnv answers for the collectors, so that no test reads a real cluster,
// account or host.
func liveEnv(t *testing.T, collected func(context.Context, scan.Kind, collect.Options) ([]byte, error)) Env {
	t.Helper()
	e := env(nil)
	e.Environ = func() []string { return []string{"PATH=/nowhere"} }
	e.Getwd = func() (string, error) { return "/work", nil }
	e.Hostname = func() (string, error) { return "Node-1", nil }
	e.KubeContext = func(context.Context, collect.Options) (string, error) {
		return "arn:aws:eks:r:123456789012:cluster/Prod\x1b[31m", nil
	}
	e.Collect = collected
	return e
}

func snapshots(m map[scan.Kind]string) func(context.Context, scan.Kind, collect.Options) ([]byte, error) {
	return func(_ context.Context, k scan.Kind, _ collect.Options) ([]byte, error) {
		if body, ok := m[k]; ok {
			return []byte(body), nil
		}
		// What was read before the failure must not be judged.
		return []byte(liveK8s), fmt.Errorf("%w: exit status 1", collect.ErrFailed)
	}
}

// runAuthorizedScan makes the operator's acknowledgement and target selection
// explicit in tests that exercise live collection with fake collectors.
func runAuthorizedScan(e Env, args ...string) (int, string, string) {
	args = append(args, "--allow-live-collection", "--unsafe-legacy-collection")
	if slices.Contains(args, "k8s") && !slices.Contains(args, "--context") {
		args = append(args, "--context", "prod")
	}
	if slices.Contains(args, "aws") {
		args = append(args, "--account", "123456789012")
	}
	if slices.Contains(args, "host") {
		args = append(args, "--host", "Node-1")
	}
	code, out, err := run(e, args...)
	err = strings.TrimPrefix(err, "WARNING: legacy collection uses local tools and credentials outside the network guard; no approval is recorded\n")
	return code, out, err
}

func TestScanLiveShowsAndPassesTheContext(t *testing.T) {
	const raw = "prod"
	got := map[scan.Kind]collect.Options{}
	e := liveEnv(t, func(_ context.Context, k scan.Kind, o collect.Options) ([]byte, error) {
		got[k] = o
		return []byte(`{}`), nil
	})
	_, out, errs := runAuthorizedScan(e, "scan", "k8s", "host")
	for _, want := range []string{
		"Reading: kubernetes context prod\n",
		"Reading: host Node-1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q %q", want, out, errs)
		}
	}
	k, h := got[scan.K8s], got[scan.Host]
	if k.KubeContext != raw || k.Target != scan.Name(raw) || k.Dir != "/work" || !slices.Equal(k.Environ, []string{"PATH=/nowhere"}) || k.Stderr == nil {
		t.Errorf("k8s options: %+v", k)
	}
	if h.KubeContext != "" || h.Target != "node-1" {
		t.Errorf("host options: %+v", h)
	}

	e.KubeContext = func(context.Context, collect.Options) (string, error) {
		t.Fatal("asked for the current context although one was named")
		return "", nil
	}
	_, out, _ = runAuthorizedScan(e, "scan", "k8s", "--context", "team/Dev")
	if o := got[scan.K8s]; o.KubeContext != "team/Dev" || o.Target != "dev" || !strings.Contains(out, "Reading: kubernetes context team/Dev\n") {
		t.Errorf("--context: %+v %s", o, out)
	}
	_, out, _ = runAuthorizedScan(e, "scan", "aws")
	if !strings.Contains(out, "Reading: AWS account 123456789012\n") || got[scan.AWS].Account != "123456789012" {
		t.Errorf("aws: %+v %s", got[scan.AWS], out)
	}
}

func TestScanCollectorWarningsAreCleaned(t *testing.T) {
	e := liveEnv(t, func(_ context.Context, _ scan.Kind, o collect.Options) ([]byte, error) {
		io.WriteString(o.Stderr, "WARNING: pods \x1b[2J not read\n")
		return []byte(`{}`), nil
	})
	_, _, errs := runAuthorizedScan(e, "scan", "host")
	if errs != "WARNING: pods  [2J not read\n" {
		t.Fatalf("stderr %q", errs)
	}
}

func TestScanTwoKindsShowsAttackPaths(t *testing.T) {
	e := liveEnv(t, snapshots(map[scan.Kind]string{scan.K8s: liveK8s, scan.AWS: liveAWS}))
	_, out, errs := runAuthorizedScan(e, "scan", "k8s", "aws")
	for _, want := range []string{
		"Attack paths across k8s, aws: ",
		"Kubernetes Workload Runs With an Administrator IAM Role",
		"chokepoint 1 [",
		"a missing chain is not an absent risk",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s %s", want, out, errs)
		}
	}
	if n := strings.Count(out, "Quick scan: no approval recorded"); n != 1 {
		t.Errorf("notice %d times", n)
	}
	if _, out, _ := runAuthorizedScan(e, "scan", "aws"); strings.Contains(out, "Attack paths") {
		t.Errorf("one kind: %s", out)
	}
}

func TestScanAKindThatFailsIsNotChecked(t *testing.T) {
	e := liveEnv(t, snapshots(map[scan.Kind]string{scan.AWS: liveAWS}))
	code, out, errs := runAuthorizedScan(e, "scan", "k8s", "aws")
	if code != ExitUnmet {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	for _, want := range []string{
		"NOT CHECKED  k8s: not collected: collect: collection failed: exit status 1\n",
		"Scanned: aws 123456789012",
		"NOT CHECKED  attack paths: ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "Scanned: k8s") || strings.Contains(out, "deployment/api") {
		t.Errorf("a failed collection was judged: %s", out)
	}

	// Findings still fail the scan.
	e = liveEnv(t, snapshots(map[scan.Kind]string{scan.Host: scanHost}))
	if code, out, errs := runAuthorizedScan(e, "scan", "k8s", "host"); code != engine.ExitFindings {
		t.Errorf("exit %d: %s %s", code, out, errs)
	}
	// So does a context that cannot be read, or a snapshot that is refused.
	e = liveEnv(t, func(_ context.Context, k scan.Kind, _ collect.Options) ([]byte, error) {
		if k == scan.K8s {
			return nil, fmt.Errorf("%w: kubectl is not on PATH", collect.ErrMissingTool)
		}
		return []byte(`{}`), nil
	})
	code, out, errs = runAuthorizedScan(e, "scan", "k8s", "aws")
	for _, want := range []string{"NOT CHECKED  k8s: not collected: collect: required program not found", "NOT CHECKED  aws: not judged: scan: snapshot names no"} {
		if code != ExitUnmet || !strings.Contains(out, want) {
			t.Errorf("exit %d, missing %q: %s %s", code, want, out, errs)
		}
	}
	if strings.Contains(out, "Scanned: k8s") || strings.Contains(out, "Scanned: aws") {
		t.Errorf("nothing was read: %s", out)
	}
}

func TestScanSignalsStopCollectionWithoutExiting(t *testing.T) {
	signals := make(chan os.Signal) // a send returns once it is received
	stopped := false
	var kinds []scan.Kind
	e := liveEnv(t, func(ctx context.Context, k scan.Kind, _ collect.Options) ([]byte, error) {
		kinds = append(kinds, k)
		signals <- os.Interrupt
		signals <- os.Interrupt
		<-ctx.Done()
		return nil, fmt.Errorf("%w: %w", collect.ErrFailed, ctx.Err())
	})
	e.ScanSignals = func() (<-chan os.Signal, func()) { return signals, func() { stopped = true } }
	e.Signals = func() (<-chan os.Signal, func()) { t.Error("audit's signals were used"); return nil, func() {} }
	e.Exit = func(int) { t.Error("exit skips the collector's cleanup") }
	code, out, errs := runAuthorizedScan(e, "scan", "host", "aws")
	if code != ExitUnmet || !stopped || !slices.Equal(kinds, []scan.Kind{scan.Host}) {
		t.Fatalf("exit %d stopped %v kinds %v: %s %s", code, stopped, kinds, out, errs)
	}
	for _, want := range []string{"NOT CHECKED  host: not collected", "NOT CHECKED  aws: not collected: cancelled"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if !strings.Contains(errs, "cancelling") {
		t.Errorf("stderr %q", errs)
	}
}

func TestScanShowScript(t *testing.T) {
	e := liveEnv(t, func(context.Context, scan.Kind, collect.Options) ([]byte, error) {
		t.Fatal("collected")
		return nil, nil
	})
	for kind, path := range map[string]string{"k8s": "collect-k8s.sh", "aws": "collect-aws.sh", "host": "collect-snapshots.sh"} {
		want, err := os.ReadFile("../../scripts/infra/" + path)
		if err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(e, "scan", "--show-script", kind)
		if code != ExitOK || out != string(want) || errs != "" {
			t.Errorf("%s: exit %d, %d bytes of %d, %q", kind, code, len(out), len(want), errs)
		}
	}
}

func TestScanLiveUsage(t *testing.T) {
	e := liveEnv(t, func(context.Context, scan.Kind, collect.Options) ([]byte, error) {
		t.Fatal("collected")
		return nil, nil
	})
	p := scanFile(t, scanHost)
	for _, args := range [][]string{
		{"scan", "aws", "--context", "x"},
		{"scan", "host", "--context=x"},
		{"scan", "k8s", "--context"},
		{"scan", "k8s", "--context", "a", "--context", "b"},
		{"scan", "k8s", "--context", "a", "--snapshot", p},
		{"scan", "k8s", "k8s"},
		{"scan", "--show-script"},
		{"scan", "--show-script", "web"},
		{"scan", "--show-script", "k8s", "aws"},
		{"scan", "--show-script", "k8s", "--all"},
		{"scan", "--show-script", "k8s", "--fail-on", "low"},
		{"scan", "--show-script", "k8s", "--snapshot", p},
	} {
		if code, out, _ := run(e, args...); code != ExitInvalid || out != "" {
			t.Errorf("%v: exit %d, out %q", args, code, out)
		}
	}
}

func TestScanListsLowAndInfoOnlyWithAll(t *testing.T) {
	p := scanFile(t, `{"metadata":{"target":"c"},"workloads":[{"namespace":"a","name":"web","run_as_non_root":true,"writable_rootfs":true}]}`)
	_, out, _ := run(env(nil), "scan", "k8s", "--snapshot", p)
	line := "LOW       Workload has a writable root filesystem                1\n"
	if !strings.Contains(out, "  1 writable root filesystem\n") || strings.Contains(out, "a/web") || !strings.Contains(out, "1 low · ") {
		t.Fatalf("without --all: %s", out)
	}
	if _, out, _ = run(env(nil), "scan", "k8s", "--snapshot", p, "--all"); !strings.Contains(out, line+"          a/web\n          Fix: ") {
		t.Fatalf("with --all: %s", out)
	}
}

func TestScanSaysEvidenceWasLeftOut(t *testing.T) {
	var b bytes.Buffer
	renderScan(output.New(&b), scan.Result{Kind: scan.Host, Target: "n", Omitted: findings.Omitted{Evidence: 3}}, engine.Summary{}, false)
	if !strings.Contains(b.String(), "3 pieces of evidence were left out: there was too much\n") {
		t.Fatal(b.String())
	}
}

func TestScanTrimsChokepoints(t *testing.T) {
	var b bytes.Buffer
	a := htmlreport.AttackPathAnalysis{Chokepoints: make([]htmlreport.Chokepoint, 12)}
	printScanAnalysis(output.New(&b), []scan.Kind{scan.K8s, scan.AWS}, a)
	if !strings.Contains(b.String(), "--format json") || !strings.Contains(b.String(), "2 more chokepoints omitted (") {
		t.Fatal(b.String())
	}
}

// A narrowed AWS scan names the regions it left out and counts those checks.
func TestScanSaysWhatRegionsWereLeftOut(t *testing.T) {
	const narrowed = `{"metadata":{"target":"123456789012","regions_excluded":["eu-west-1"],"world_ports_complete":true},` +
		`"root_mfa_enabled":true,"root_access_keys_active":false,"iam_users":[],"iam_escalation_paths":[],"iam_admin_roles":[],` +
		`"s3_buckets":[],"security_groups":[],"ec2_instances":[],"cloud_trails":[]}`
	const host = `{"metadata":{"target":"node-1"},"docker_daemon":{"unencrypted_tcp":false,"icc_enabled":false,"no_new_privileges":true},` +
		`"containers":[],"sysctl":{"kptr_restrict":2,"suid_dumpable":0},"ssh":{"permit_root_login":false,"password_authentication":false}}`
	want := []string{
		"NOT CHECKED  aws.vpc: regions left out: eu-west-1\n",
		"NOT CHECKED  aws.cloudtrail: regions left out: eu-west-1\n",
		" · 2 areas not checked\n",
	}

	_, out, errs := run(env(nil), "scan", "aws", "--snapshot", scanFile(t, narrowed))
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("one kind, missing %q in %s %s", w, out, errs)
		}
	}

	e := liveEnv(t, snapshots(map[scan.Kind]string{scan.AWS: narrowed, scan.Host: host}))
	_, out, errs = runAuthorizedScan(e, "scan", "host", "aws")
	for _, w := range append(want, "no findings · 0 areas not checked\n", "a missing chain is not an absent risk") {
		if !strings.Contains(out, w) {
			t.Errorf("two kinds, missing %q in %s %s", w, out, errs)
		}
	}
}

func TestScanSaysTheTimeLimitStoppedACollection(t *testing.T) {
	e := liveEnv(t, func(context.Context, scan.Kind, collect.Options) ([]byte, error) {
		return nil, fmt.Errorf("%w: %w", collect.ErrFailed, context.DeadlineExceeded)
	})
	code, out, errs := runAuthorizedScan(e, "scan", "k8s", "aws")
	for _, want := range []string{
		"NOT CHECKED  k8s: not collected: collect: collection failed: stopped after 10 minutes\n",
		"NOT CHECKED  aws: not collected: collect: collection failed: stopped after 10 minutes; INFRAGUARD_AWS_REGIONS narrows the regions read\n",
	} {
		if code != ExitUnmet || !strings.Contains(out, want) {
			t.Errorf("exit %d, missing %q in %s %s", code, want, out, errs)
		}
	}
}

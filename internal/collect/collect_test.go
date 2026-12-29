//go:build unix

package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/scan"
)

// fixture is a PATH holding only fake tools and the two programs the collectors
// need, so no real kubectl, aws, docker or credential can be reached.
type fixture struct {
	t                 *testing.T
	root, bin, tmpdir string
	o                 Options
	stderr            bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, root: root, bin: filepath.Join(root, "bin"), tmpdir: filepath.Join(root, "tmp")}
	work := filepath.Join(root, "work")
	for _, d := range []string{f.bin, f.tmpdir, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"bash", "python3", "sleep"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed", name)
		}
		if err := os.Symlink(p, filepath.Join(f.bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", f.tmpdir)
	f.o = Options{
		KubeContext: "fixture", Target: "fixture-host", Account: "123456789012",
		Environ: []string{"PATH=" + f.bin, "HOME=" + root, "KUBECONFIG=/dev/null",
			"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_EC2_METADATA_DISABLED=true"},
		Dir:    work,
		Stderr: &f.stderr,
	}
	return f
}

func (f *fixture) write(name, text string) string {
	f.t.Helper()
	p := filepath.Join(f.root, name)
	if err := os.WriteFile(p, []byte(text), 0o700); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// kubectl installs a fake that records its arguments and environment and
// answers every list with no items.
func (f *fixture) kubectl() {
	f.write("bin/kubectl", `#!/usr/bin/env python3
import json, os, sys
with open(`+strconv.Quote(filepath.Join(f.root, "calls"))+`, "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
with open(`+strconv.Quote(filepath.Join(f.root, "env"))+`, "w") as log:
    json.dump(dict(os.environ), log)
print('{"items": []}')
`)
}

func (f *fixture) read(name string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *fixture) childEnv() map[string]string {
	f.t.Helper()
	env := map[string]string{}
	if err := json.Unmarshal([]byte(f.read("env")), &env); err != nil {
		f.t.Fatal(err)
	}
	return env
}

func (f *fixture) snapshot(k scan.Kind) []byte {
	f.t.Helper()
	raw, err := Snapshot(context.Background(), k, f.o)
	if err != nil {
		f.t.Fatalf("%v\n%s", err, f.stderr.String())
	}
	return raw
}

func (f *fixture) noTempDir() {
	f.t.Helper()
	left, err := os.ReadDir(f.tmpdir)
	if err != nil || len(left) != 0 {
		f.t.Errorf("temporary files remain: %v %v", left, err)
	}
}

func (f *fixture) noMarker() {
	f.t.Helper()
	if _, err := os.Stat(filepath.Join(f.root, "marker")); !errors.Is(err, os.ErrNotExist) {
		f.t.Errorf("planted code ran: %v", err)
	}
}

func TestSnapshotRunsTheEmbeddedCollector(t *testing.T) {
	f := newFixture(t)
	f.kubectl()
	f.o.Target, f.o.KubeContext = "uat", "arn:aws:eks:x:1:cluster/uat"
	s, err := infra.ParseK8sSnapshot(f.snapshot(scan.K8s))
	if err != nil {
		t.Fatal(err)
	}
	if s.Metadata == nil || s.Metadata.Target != "uat" {
		t.Errorf("metadata %+v", s.Metadata)
	}
	for _, call := range strings.Split(strings.TrimSpace(f.read("calls")), "\n") {
		if !strings.HasPrefix(call, "--context "+f.o.KubeContext+" get ") {
			t.Errorf("kubectl %s", call)
		}
	}
	f.noTempDir()
}

func TestAWSSnapshot(t *testing.T) {
	f := newFixture(t)
	f.write("bin/aws", `#!/bin/sh
case "$1 $2" in
"sts get-caller-identity") echo '{"Account": "123456789012"}' ;;
"ec2 describe-regions") echo '{"Regions": []}' ;;
*) echo '{}' ;;
esac
`)
	f.o.Account = "123456789012"
	f.o.Environ = append(f.o.Environ, "INFRAGUARD_AWS_REGIONS=eu-west-1", "INFRAGUARD_ACCOUNT=000000000000")
	s, err := infra.ParseAWSSnapshot(f.snapshot(scan.AWS))
	if err != nil {
		t.Fatal(err)
	}
	if s.Metadata == nil || s.Metadata.Target != "123456789012" || strings.Join(s.Metadata.Regions, ",") != "eu-west-1" {
		t.Errorf("metadata %+v", s.Metadata)
	}
	f.noTempDir()
}

// The host collector would read this machine, so a fake python3 stands in.
func TestHostCollectorGetsItsName(t *testing.T) {
	f := newFixture(t)
	if err := os.Remove(filepath.Join(f.bin, "python3")); err != nil {
		t.Fatal(err)
	}
	f.write("bin/python3", `#!/bin/sh
	printf '%s' "$INFRAGUARD_HOST" >"$3"
`)
	f.o.Target = "box1"
	f.o.Environ = append(f.o.Environ, "INFRAGUARD_HOST=other")
	if got := string(f.snapshot(scan.Host)); got != "box1" {
		t.Errorf("INFRAGUARD_HOST %q", got)
	}
}

func TestCwdPythonIsNotImported(t *testing.T) {
	f := newFixture(t)
	f.kubectl()
	planted := "open(" + strconv.Quote(filepath.Join(f.root, "marker")) + ", 'w')\n"
	f.write("work/json.py", planted)
	t.Chdir(f.o.Dir)
	f.snapshot(scan.K8s)
	f.noMarker()
}

func TestEnvironmentIsFiltered(t *testing.T) {
	f := newFixture(t)
	f.kubectl()
	marker := filepath.Join(f.root, "marker")
	startup := f.write("startup.sh", ": >"+strconv.Quote(marker)+"\n")
	f.write("work/json.py", "open("+strconv.Quote(marker)+", 'w')\n")
	removed := []string{
		"BASH_ENV=" + startup, "ENV=" + startup, "SHELLOPTS=xtrace", "BASHOPTS=extdebug",
		"BASH_FUNC_python3%%=() { : >" + marker + "; }",
		"__BASH_FUNC<python3>()=() { : >" + marker + "; }",
		"PYTHONPATH=" + f.o.Dir, "PYTHONHOME=/nonexistent", "PYTHONSTARTUP=" + startup,
		"LD_PRELOAD=/nonexistent", "DYLD_INSERT_LIBRARIES=/nonexistent",
		"INFRAGUARD_HOST_ROOT=/nonexistent", "INFRAGUARD_ACCOUNT=1", "INFRAGUARD_API_KEY=k",
	}
	f.o.Environ = append(f.o.Environ, removed...)
	f.o.Environ = append(f.o.Environ, "INFRAGUARD_KUBE_CONTEXT=planted", "INFRAGUARD_CLUSTER=planted")
	f.o.Environ = append(f.o.Environ, "INFRAGUARD_AWS_REGIONS=eu-west-1", "KEPT=yes")
	t.Setenv("INFRAGUARD_TEST_INHERITED", "1")
	f.snapshot(scan.K8s)
	f.noMarker()
	env := f.childEnv()
	if env["INFRAGUARD_KUBE_CONTEXT"] != f.o.KubeContext || env["INFRAGUARD_CLUSTER"] != f.o.Target {
		t.Error("ambient target overrides reached the collector")
	}
	for _, kv := range removed {
		name, value, _ := strings.Cut(kv, "=")
		if got, ok := env[name]; ok && (got == value || name != "SHELLOPTS" && name != "BASHOPTS") {
			t.Errorf("%s reached the child as %q", name, got)
		}
	}
	if _, ok := env["INFRAGUARD_TEST_INHERITED"]; ok {
		t.Error("the process environment was inherited")
	}
	if env["KEPT"] != "yes" || env["INFRAGUARD_AWS_REGIONS"] != "eu-west-1" {
		t.Errorf("KEPT=%q INFRAGUARD_AWS_REGIONS=%q", env["KEPT"], env["INFRAGUARD_AWS_REGIONS"])
	}
}

func TestEmptyEnvironIsNotInherited(t *testing.T) {
	if env := environ(Options{}); env == nil || len(env) != 0 {
		t.Errorf("%#v: a nil Env would inherit everything", env)
	}
}

func TestSnapshotRequiresExplicitTargets(t *testing.T) {
	for _, k := range []scan.Kind{scan.K8s, scan.AWS, scan.Host} {
		if _, err := Snapshot(context.Background(), k, Options{}); !errors.Is(err, ErrFailed) {
			t.Errorf("%s: expected refusal, got %v", k, err)
		}
	}
}

func TestRelativeKubeconfigIsResolved(t *testing.T) {
	f := newFixture(t)
	f.kubectl()
	sep := string(os.PathListSeparator)
	f.o.Environ = append(f.o.Environ, "KUBECONFIG=kube/a"+sep+"/abs/b"+sep+sep+"c",
		"AWS_CONFIG_FILE=aws/config", "AWS_SHARED_CREDENTIALS_FILE=~/.aws/credentials")
	f.snapshot(scan.K8s)
	env := f.childEnv()
	for name, want := range map[string]string{
		"KUBECONFIG":                  filepath.Join(f.o.Dir, "kube/a") + sep + "/abs/b" + sep + sep + filepath.Join(f.o.Dir, "c"),
		"AWS_CONFIG_FILE":             filepath.Join(f.o.Dir, "aws/config"),
		"AWS_SHARED_CREDENTIALS_FILE": "~/.aws/credentials", // the tools expand this themselves
	} {
		if env[name] != want {
			t.Errorf("%s=%q, want %q", name, env[name], want)
		}
	}
}

func TestCancelStopsTheChild(t *testing.T) {
	f := newFixture(t)
	pidfile := filepath.Join(f.root, "pid")
	f.write("bin/kubectl", `#!/bin/sh
sleep 30 &
echo $! >`+strconv.Quote(pidfile)+`
wait
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Snapshot(ctx, scan.K8s, f.o)
		done <- err
	}()
	pid := 0
	for deadline := time.Now().Add(10 * time.Second); pid == 0; time.Sleep(10 * time.Millisecond) {
		data, _ := os.ReadFile(pidfile)
		if strings.HasSuffix(string(data), "\n") {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if time.Now().After(deadline) {
			t.Fatal("the fake kubectl did not start")
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrFailed) {
			t.Errorf("error %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Snapshot did not return within 2 s of cancel")
	}
	f.gone("pid")
	f.noTempDir()
}

// A relative PATH entry would be resolved by the child against its temporary
// directory, where "../bin" is a sibling anyone sharing TMPDIR could create.
func TestRelativePathEntriesDoNotReachTheChild(t *testing.T) {
	f := newFixture(t)
	f.kubectl()
	planted := filepath.Join(f.tmpdir, "bin")
	if err := os.Mkdir(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("tmp/bin/kubectl", "#!/bin/sh\n: >"+strconv.Quote(filepath.Join(f.root, "marker"))+"\necho '{\"items\": []}'\n")
	sep := string(os.PathListSeparator)
	f.o.Environ = append(f.o.Environ, "PATH="+strings.Join([]string{"../bin", "", ".", f.bin, "bin"}, sep))
	f.snapshot(scan.K8s)
	f.noMarker()
	if got := f.childEnv()["PATH"]; got != f.bin {
		t.Errorf("PATH=%q, want %q", got, f.bin)
	}
}

// gone waits for the process named in pidfile to disappear.
func (f *fixture) gone(pidfile string) {
	f.t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(f.read(pidfile)))
	if err != nil {
		f.t.Fatal(err)
	}
	// An orphan stays visible until init reaps it.
	for deadline := time.Now().Add(2 * time.Second); !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			f.t.Fatalf("process %d is still running", pid)
		}
	}
}

func TestNoProcessOutlivesTheScript(t *testing.T) {
	for name, end := range map[string]string{"success": `echo '{"items": []}'`, "failure": "exit 1"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			// The stray holds no pipe, so nothing else makes Snapshot wait for it.
			f.write("bin/kubectl", `#!/bin/sh
sleep 30 >/dev/null 2>&1 &
echo $! >`+strconv.Quote(filepath.Join(f.root, "pid"))+`
`+end+`
`)
			_, err := Snapshot(context.Background(), scan.K8s, f.o)
			if (err != nil) != (name == "failure") {
				t.Fatalf("%v\n%s", err, f.stderr.String())
			}
			f.gone("pid")
		})
	}
}

func TestUnremovableTempDirIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove anything")
	}
	f := newFixture(t)
	f.write("bin/kubectl", `#!/usr/bin/env python3
import os
if not os.path.exists("locked"):
    os.mkdir("locked")
    open("locked/file", "w").close()
    os.chmod("locked", 0o500)
print('{"items": []}')
`)
	t.Cleanup(func() {
		left, _ := filepath.Glob(filepath.Join(f.tmpdir, "*", "locked"))
		for _, d := range left {
			_ = os.Chmod(d, 0o700)
		}
	})
	f.snapshot(scan.K8s)
	left, err := filepath.Glob(filepath.Join(f.tmpdir, "infraguard-scan-*"))
	if err != nil || len(left) != 1 {
		t.Fatalf("setup: %v %v", left, err)
	}
	if got := f.stderr.String(); !strings.Contains(got, "WARNING") || !strings.Contains(got, left[0]) {
		t.Errorf("stderr does not name %s: %q", left[0], got)
	}
}

func TestMissingTools(t *testing.T) {
	for _, tool := range []string{"bash", "python3", "kubectl"} {
		t.Run(tool, func(t *testing.T) {
			f := newFixture(t)
			f.kubectl()
			if err := os.Remove(filepath.Join(f.bin, tool)); err != nil {
				t.Fatal(err)
			}
			// A relative PATH entry is not a place to find programs.
			f.write("work/"+tool, "#!/bin/sh\n")
			t.Chdir(f.o.Dir)
			f.o.Environ = append(f.o.Environ, "PATH=."+string(os.PathListSeparator)+f.bin)
			_, err := Snapshot(context.Background(), scan.K8s, f.o)
			if !errors.Is(err, ErrMissingTool) || !strings.Contains(err.Error(), tool) {
				t.Errorf("error %v", err)
			}
			f.noTempDir()
		})
	}
}

func TestFailureKeepsStderrClean(t *testing.T) {
	f := newFixture(t)
	f.write("bin/kubectl", "#!/bin/sh\nprintf '\\033[31mdenied\\rforged\\nsecond' >&2\nexit 1\n")
	raw, err := Snapshot(context.Background(), scan.K8s, f.o)
	if !errors.Is(err, ErrFailed) || raw != nil {
		t.Fatalf("%q %v", raw, err)
	}
	got := f.stderr.String()
	if strings.ContainsAny(got, "\x1b\r") || !strings.Contains(got, "denied forged\n") || !strings.HasSuffix(got, "\n") {
		t.Errorf("stderr %q", got)
	}
	f.noTempDir()
}

func TestKubeContext(t *testing.T) {
	f := newFixture(t)
	f.write("bin/kubectl", `#!/bin/sh
[ "$*" = "config current-context" ] || exit 1
echo arn:aws:eks:x:1:cluster/uat
`)
	got, err := KubeContext(context.Background(), f.o)
	if err != nil || got != "arn:aws:eks:x:1:cluster/uat" {
		t.Errorf("%q %v %s", got, err, f.stderr.String())
	}
	f.noTempDir()
	f.write("bin/kubectl", "#!/bin/sh\necho 'error: current-context is not set' >&2\nexit 1\n")
	if got, err := KubeContext(context.Background(), f.o); !errors.Is(err, ErrFailed) || got != "" {
		t.Errorf("%q %v", got, err)
	}
}

func TestScript(t *testing.T) {
	for k, want := range map[scan.Kind]string{scan.K8s: "kubectl", scan.AWS: "aws", scan.Host: "docker"} {
		script, err := Script(k)
		if err != nil || !bytes.Contains(script, []byte(want)) {
			t.Errorf("%s: %v", k, err)
		}
	}
	if _, err := Script("web"); err == nil {
		t.Error("an unknown kind has a script")
	}
	if _, err := Snapshot(context.Background(), "web", Options{}); err == nil {
		t.Error("an unknown kind was collected")
	}
}

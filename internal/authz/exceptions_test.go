package authz

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
)

func exceptionRecord(activity, checkID, docDigest string) (string, findings.Finding) {
	fp := findings.Fingerprint(checkID, "asset", "a1", "key:one")
	return `version: 1
exceptions:
  - id: EX-1
    fingerprint: "` + fp + `"
    activity: ` + activity + `
    check_id: ` + checkID + `
    asset_kind: asset
    asset: a1
    stable_key: "key:one"
    max_severity: critical
    not_before: 2026-12-10T00:00:00Z
    not_after: 2026-12-11T00:00:00Z
    reason: required
    approved_by: Name
    reference: T-9
    document: approvals/a.txt
    document_sha256: ` + docDigest + "\n", findings.Finding{Fingerprint: fp, Severity: "high"}
}

// withExceptions is the baseline grant fixture plus an exceptions file.
func withExceptions(t *testing.T) (*fixture, string, findings.Finding) {
	f := newFixture(t)
	body, found := exceptionRecord("baseline", "tls.certificate", sum(f.txt))
	path := filepath.Join(f.dir, "exceptions.yaml")
	f.write(path, body)
	f.change(&f.configBody, "authorization:", "policy: {exceptions_file: exceptions.yaml}\nauthorization:")
	return f, path, found
}

func TestExceptionsFileIsLoadedForEveryActivity(t *testing.T) {
	f := newFixture(t)
	f.write(f.grants, `version: 1
grants:
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: 2026-12-10T12:00:00Z
    not_after: 2026-12-10T13:00:00Z
    approved_by: sec
    reference: CHG-2
    document: approvals/a.txt
    document_sha256: `+sum(f.txt)+"\n")
	for activity, c := range map[string]struct{ check, config string }{
		"host": {"host.sysctl", `scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [host-sysctl]}
`},
		"kubernetes": {"k8s.workloads", `scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
`},
		"repository": {"tls.certificate", `scope: {repositories: [approvals]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
`},
	} {
		body, found := exceptionRecord(activity, c.check, sum(f.txt))
		f.write(filepath.Join(f.dir, "exceptions.yaml"), body)
		f.configBody = "version: 1\nproject: {name: p, environment: e}\n" + c.config +
			"policy: {exceptions_file: exceptions.yaml}\n"
		f.write(f.config, f.configBody)
		r := f.mustOpen(newClock())
		if r.Exceptions().Accept(found).Acceptance == nil {
			t.Errorf("%s: finding not accepted", activity)
		}
		if got := r.Digests()["exceptions"]; got != sum(body) {
			t.Errorf("%s: digest %q", activity, got)
		}
	}
}

func TestNoExceptionsFileAcceptsNothing(t *testing.T) {
	f, _, found := withExceptions(t)
	f.change(&f.configBody, "policy: {exceptions_file: exceptions.yaml}\n", "")
	r := f.mustOpen(newClock())
	if _, ok := r.Digests()["exceptions"]; ok || r.Exceptions().Accept(found).Acceptance != nil {
		t.Fatal("an unconfigured file was applied")
	}
	var zero *Run
	if zero.Exceptions().Accept(found).Acceptance != nil {
		t.Fatal("the zero run accepted a finding")
	}
}

func TestExceptionsFileProblemsRefuseTheRun(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(f *fixture, path, body string)
		want   config.Kind
	}{
		"missing file": {func(f *fixture, path, _ string) { must(f.t.(*testing.T), os.Remove(path)) }, config.Unauthorized},
		"mode 0666":    {func(f *fixture, path, _ string) { must(f.t.(*testing.T), os.Chmod(path, 0o666)) }, config.Unauthorized},
		"not YAML":     {func(f *fixture, path, _ string) { f.write(path, "{") }, config.Invalid},
		"invalid entry": {func(f *fixture, path, body string) {
			f.change(&body, "stable_key: \"key:one\"", "stable_key: \"key:two\"")
			f.write(path, body)
		}, config.Invalid},
		"document digest mismatch": {func(f *fixture, path, body string) {
			f.write(filepath.Join(f.dir, "approvals", "b.txt"), "other\n")
			f.change(&body, "approvals/a.txt", "approvals/b.txt")
			f.write(path, body)
		}, config.Unauthorized},
		"missing document": {func(f *fixture, path, body string) {
			f.change(&body, "approvals/a.txt", "approvals/none.txt")
			f.write(path, body)
		}, config.Unauthorized},
		"unsafe document": {func(f *fixture, path, body string) {
			b := filepath.Join(f.dir, "approvals", "b.txt")
			f.write(b, f.txt)
			must(f.t.(*testing.T), os.Chmod(b, 0o666))
			f.change(&body, "approvals/a.txt", "approvals/b.txt")
			f.write(path, body)
		}, config.Unauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			f, path, _ := withExceptions(t)
			body, err := os.ReadFile(path)
			must(t, err)
			c.mutate(f, path, string(body))
			r, err := f.open(newClock())
			if r != nil || kind(t, err) != c.want {
				t.Fatalf("got %v, %v; want kind %v", r, err, c.want)
			}
		})
	}
}

func TestEditingExceptionsMidRunDoesNotAbort(t *testing.T) {
	f, path, found := withExceptions(t)
	r := f.mustOpen(newClock())
	before := r.Digests()["exceptions"]
	f.write(path, "version: 1\nexceptions: []\n")
	if err := r.Check(); err != nil {
		t.Fatal(err)
	}
	must(t, os.Remove(path))
	if err := r.Check(); err != nil {
		t.Fatal(err)
	}
	if r.Exceptions().Accept(found).Acceptance == nil || r.Digests()["exceptions"] != before {
		t.Fatal("the loaded set changed")
	}
}

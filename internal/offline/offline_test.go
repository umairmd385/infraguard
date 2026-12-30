package offline

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssessLocalFiles(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"pod.yaml":     "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n  - name: app\n    securityContext:\n      privileged: true\n      runAsUser: 0\n      capabilities: {add: [SYS_ADMIN]}\n",
		"Dockerfile":   "FROM ubuntu:latest\nUSER root\n",
		"settings.env": "TOKEN=github_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Assess(dir)
	if err != nil || r.Incomplete || r.Files != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		ids[f.RuleID] = true
	}
	for _, id := range []string{"iac-k8s-host", "iac-k8s-privileged", "iac-k8s-root", "iac-k8s-capabilities", "iac-k8s-limits", "iac-docker-mutable", "iac-docker-root", "secret-github-token"} {
		if !ids[id] {
			t.Errorf("missing %s", id)
		}
	}
	var buf bytes.Buffer
	if err := SARIF(&buf, r); err != nil || !json.Valid(buf.Bytes()) || strings.Contains(buf.String(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234") {
		t.Fatal("unsafe SARIF", err)
	}
	again, err := Assess(dir)
	a, _ := json.Marshal(r)
	b, _ := json.Marshal(again)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("non-deterministic results")
	}
}

func TestHostileInputsAreIncomplete(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("kind: Pod\nspec: &a {x: *a}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "large"), make([]byte, MaxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Assess(dir)
	if err != nil || !r.Incomplete || r.Skipped != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Assess(filepath.Join(dir, "link")); err == nil {
		t.Fatal("followed symlink")
	}
}

func FuzzManifest(f *testing.F) {
	for _, seed := range []string{"kind: Pod\nspec: {}", "a: &a [*a]", "---\n[", ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxFile {
			t.Skip()
		}
		a := assessor{seen: map[string]bool{}}
		a.kube("manifest.yaml", raw)
	})
}

func TestExportOfflineSARIF(t *testing.T) {
	dir := os.Getenv("INFRAGUARD_SARIF_FIXTURES_DIR")
	if dir == "" {
		t.Skip("schema fixture export not requested")
	}
	a := assessor{Result: Result{Version: "1"}, seen: map[string]bool{}}
	a.docker("Dockerfile", []byte("FROM ubuntu:latest\nUSER root\n"))
	var out bytes.Buffer
	if err := SARIF(&out, a.Result); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "offline.sarif"), out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesListAndContainerInheritance(t *testing.T) {
	raw := []byte(`apiVersion: v1
kind: List
items:
  - kind: Pod
    spec:
      securityContext:
        runAsUser: 0
      containers:
        - name: main
          securityContext:
            runAsUser: 1000
      initContainers:
        - name: init
  - kind: List
    items:
      - kind: Pod
        spec:
          containers:
            - name: app
              securityContext:
                privileged: true
`)
	a := assessor{seen: map[string]bool{}}
	a.kube("list.yaml", raw)
	if a.Incomplete || a.Coverage.Workloads != 2 {
		t.Fatalf("coverage %+v", a.Result)
	}
	var rootLine, privileged bool
	for _, f := range a.Findings {
		if f.RuleID == "iac-k8s-root" {
			rootLine = f.Line == 7
		}
		if f.RuleID == "iac-k8s-privileged" {
			privileged = true
		}
	}
	if !rootLine || !privileged {
		t.Fatalf("missing inherited findings %+v", a.Findings)
	}
	a.kube("invalid.yaml", []byte("kind: List\nitems: invalid\n"))
	if !a.Incomplete {
		t.Fatal("malformed list marked complete")
	}
}

func TestTerraformLiteralAndUnknown(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	a.terraform("main.tf", []byte(`
resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls = false
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted = false
}
resource "aws_security_group" "sg" {
  ingress { cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_instance" "vm" {
  metadata_options { http_tokens = "optional" }
}
`))
	if a.Incomplete || len(a.Findings) != 5 {
		t.Fatalf("literal: %+v", a.Result)
	}
	b := assessor{seen: map[string]bool{}}
	b.terraform("main.tf.json", []byte(`{"resource":{"aws_db_instance":{"db":{"publicly_accessible":true}}}}`))
	if b.Incomplete || len(b.Findings) != 1 {
		t.Fatalf("json: %+v", b.Result)
	}
	c := assessor{seen: map[string]bool{}}
	c.terraform("main.tf", []byte(`resource "aws_db_instance" "db" { publicly_accessible = var.public }`))
	if !c.Incomplete || len(c.Findings) != 0 {
		t.Fatalf("unknown: %+v", c.Result)
	}
	for _, raw := range []string{`resource "bad" {`, strings.Repeat("[", 100), `module "external" { source = "example/module" }`} {
		d := assessor{seen: map[string]bool{}}
		d.terraform("main.tf", []byte(raw))
		if !d.Incomplete {
			t.Fatalf("accepted unsupported input")
		}
	}
}

func FuzzTerraform(f *testing.F) {
	f.Add([]byte(`resource "aws_db_instance" "db" { publicly_accessible = true }`))
	f.Add([]byte(`{"resource":{"aws_instance":{"x":{}}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256<<10 {
			t.Skip()
		}
		a := assessor{seen: map[string]bool{}}
		a.terraform("main.tf", raw)
		a.terraform("main.tf.json", raw)
	})
}

func TestTerraformDepthBudget(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	raw := "locals { x = " + strings.Repeat("[", 50) + "1" + strings.Repeat("]", 50) + " }"
	a.terraform("main.tf", []byte(raw))
	if !a.Incomplete {
		t.Fatal("deep input accepted")
	}
}

func TestPhase7TerraformExamples(t *testing.T) {
	for _, tc := range []struct {
		path  string
		count int
	}{{"before", 4}, {"after", 0}} {
		result, err := Assess("../../examples/phase7/" + tc.path)
		if err != nil || result.Incomplete || len(result.Findings) != tc.count {
			t.Fatalf("%s: result %+v, error %v", tc.path, result, err)
		}
	}
}

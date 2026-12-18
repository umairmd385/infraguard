package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The resolver starts no process, so it must find what the go command finds.
func TestModuleDirectoriesAgreeWithTheGoCommand(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := externalDirsOf(root, "github.com/umairmd385/infraguard", data, moduleCache())
	if err != nil || len(got) == 0 {
		t.Fatalf("%v %v", got, err)
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Path}}={{.Dir}}", "all")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("no go command to compare with: %v", err) // the comparison, not the rule, needs it
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if p, d, ok := strings.Cut(line, "="); ok && d != "" && p != "github.com/umairmd385/infraguard" {
			want[p] = d
		}
	}
	for p, d := range got {
		if want[p] != d {
			t.Errorf("%s: resolved %s, the go command says %q", p, d, want[p])
		}
	}
}

func TestGoModParsing(t *testing.T) {
	cache := t.TempDir()
	root := t.TempDir()
	mk := func(rel string) {
		if err := os.MkdirAll(filepath.Join(cache, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"a.example/m@v1.0.0", "b.example/n@v2.0.0", "!c!a!p.example/x@v0.1.0", "r.example/z@v3.0.0"} {
		mk(d)
	}
	if err := os.MkdirAll(filepath.Join(root, "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	const gomod = `module me.example/app

go 1.21

require a.example/m v1.0.0 // comment
require (
	b.example/n v2.0.0 // indirect
	// a note

	CAP.example/x v0.1.0
)

replace old.example/q => ./local
replace (
	moved.example/y v1.0.0 => r.example/z v3.0.0
)
`
	got, err := externalDirsOf(root, "me.example/app", []byte(gomod), cache)
	want := map[string]string{
		"a.example/m": filepath.Join(cache, "a.example/m@v1.0.0"), "b.example/n": filepath.Join(cache, "b.example/n@v2.0.0"),
		"CAP.example/x": filepath.Join(cache, "!c!a!p.example/x@v0.1.0"), "old.example/q": filepath.Join(root, "local"),
		"moved.example/y": filepath.Join(cache, "r.example/z@v3.0.0"),
	}
	if err != nil || len(got) != len(want) {
		t.Fatalf("%v %v", got, err)
	}
	for p, d := range want {
		if got[p] != d {
			t.Errorf("%s: %q, want %q", p, got[p], d)
		}
	}
	for name, bad := range map[string]string{
		"a module that is not in the cache": "module me.example/app\nrequire absent.example/m v1.0.0\n",
		"a require without a version":       "module me.example/app\nrequire a.example/m\n",
		"a replace without an arrow":        "module me.example/app\nreplace a.example/m ./local\n",
		"a replace with nothing after":      "module me.example/app\nreplace a.example/m =>\n",
		"a replacement that is neither":     "module me.example/app\nreplace a.example/m => b.example/n\n",
		"a local replacement that is gone":  "module me.example/app\nreplace a.example/m => ./missing\n",
	} {
		if got, err := externalDirsOf(root, "me.example/app", []byte(bad), cache); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
	if got, err := externalDirsOf(root, "me.example/app", []byte("module me.example/app\nrequire me.example/app v0.0.0\n"), cache); err != nil || len(got) != 0 {
		t.Errorf("the module itself is not external: %v %v", got, err)
	}
}

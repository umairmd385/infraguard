package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// project makes a folder of the given mode and returns an init environment
// whose working directory it is.
func project(t *testing.T, home, parent, name string, mode os.FileMode) (Env, string) {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	e := initEnv(map[string]string{"HOME": home})
	e.Getwd = func() (string, error) { return dir, nil }
	return e, dir
}

func TestInitPutsTheWorkspaceInTheCurrentFolder(t *testing.T) {
	root := workspaceRoot(t)
	home := filepath.Join(root, "home")
	e, dir := project(t, home, root, "Shop API", 0o700)
	code, out, errs := run(e, "init")
	ws := filepath.Join(dir, "infraguard-workspace")
	if code != ExitOK || errs != "" || !strings.Contains(out, "'"+ws+"/run.sh'") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	// Named after the project, not after the folder every workspace shares.
	if cfg := read(t, filepath.Join(ws, "host.yaml")); !strings.Contains(cfg, "shop-api") {
		t.Errorf("project name:\n%s", cfg)
	}
	// Reports and snapshots must not be committed into the project by accident.
	if got := read(t, filepath.Join(ws, ".gitignore")); got != "*\n" {
		t.Errorf(".gitignore = %q", got)
	}
}

func TestInitUsesAFolderPerProjectWhereTheCurrentOneIsNotSafe(t *testing.T) {
	root := workspaceRoot(t)
	home := filepath.Join(root, "home")
	var made []string
	for _, parent := range []string{"a", "b"} { // two projects with one name
		e, dir := project(t, home, filepath.Join(root, parent), "api", 0o777)
		code, out, errs := run(e, "init")
		if code != ExitOK {
			t.Fatalf("exit %d: %s%s", code, out, errs)
		}
		if _, err := os.Lstat(filepath.Join(dir, "infraguard-workspace")); !os.IsNotExist(err) {
			t.Error("wrote into a folder other users can change")
		}
		if !strings.Contains(out, "note: "+dir+" is not safe") {
			t.Errorf("did not say why: %s", out)
		}
		// The same project again refuses, naming the same workspace.
		if code, _, errs := run(e, "init"); code != ExitInvalid || !strings.Contains(errs, "never overwritten") {
			t.Errorf("second run: %d %s", code, errs)
		}
	}
	made, _ = filepath.Glob(filepath.Join(home, "infraguard-workspaces", "api-*", "run.sh"))
	if len(made) != 2 {
		t.Errorf("want two separate workspaces, got %v", made)
	}
}

func TestInitDoesNotMoveElsewhereWhenTheFolderItWouldUseIsWrong(t *testing.T) {
	root := workspaceRoot(t)
	home := filepath.Join(root, "home")
	e, dir := project(t, home, root, "api", 0o700)
	if err := os.Mkdir(filepath.Join(dir, "infraguard-workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "infraguard-workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(e, "init"); code != ExitUnmet || !strings.Contains(errs, "chmod 700") {
		t.Errorf("exit %d %s", code, errs)
	}
	if _, err := os.Lstat(filepath.Join(home, "infraguard-workspaces")); !os.IsNotExist(err) {
		t.Error("created a second workspace behind the user's back")
	}
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// IG-M2-P7-H01: every way of writing to another package's variable.
func contains(s, part string) bool { return strings.Contains(s, part) }

func TestEveryFormOfWritingAnotherPackagesVariableIsRefused(t *testing.T) {
	g := q("fx/internal/netguard")
	for name, body := range map[string]string{
		"assign":       `netguard.ErrRefused = nil`,
		"compound":     `netguard.Count += 1`,
		"increment":    `netguard.Count++`,
		"decrement":    `netguard.Count--`,
		"range value":  `for _, netguard.ErrRefused = range []error{nil} { }`,
		"range key":    `for netguard.Count = range 3 { }`,
		"address":      `_ = &netguard.ErrRefused`,
		"element":      `netguard.Table[0] = 1`,
		"field":        `netguard.State.X = 1`,
		"through star": `(*netguard.Pointer).X = 1`,
		"copy into":    `copy(netguard.Table, []int{1})`,
		"delete from":  `delete(netguard.Map, "a")`,
		"clear":        `clear(netguard.Table)`,
		"element addr": `_ = &netguard.Table[0]`,
	} {
		edits := map[string]string{"internal/checks/web/bad.go": pkg("web", "func f() { "+body+" }", g)}
		v := violations(t, edits)
		if !contains(v, "writes") {
			t.Errorf("%s: %q", name, v)
		}
	}
}

// IG-M2-P7-M01: a local name that looks like an import must not change what a
// method selector is taken to be.
func TestShadowingDoesNotHideAMethod(t *testing.T) {
	for name, file := range map[string]string{
		"shadowed import": pkg("web", `func f(c *x509.Certificate) { x509 := c; _ = x509.Verify }`, q("crypto/x509")),
		"alias reused":    pkg("web", `func f(c *x.Certificate) { strings := c; _ = strings.Verify }`, "x "+q("crypto/x509"), q("strings")),
		"parameter":       pkg("web", `func f(fmt interface{ Other() }, c *x509.Certificate) { fmt2 := c; _ = fmt2.Verify }`, q("crypto/x509")),
	} {
		if v := violations(t, map[string]string{"internal/checks/web/bad.go": file}); !contains(v, "Verify") {
			t.Errorf("%s: %q", name, v)
		}
	}
}

// IG-M2-P7-M02: every directory on the way to a package is inventoried, and a
// boundary that is used must be there.
func TestPackageAncestryAndBoundariesAreInventoried(t *testing.T) {
	linkDir := func(root, dir string) error {
		moved := filepath.Join(root, "moved")
		if err := os.Rename(filepath.Join(root, dir), moved); err != nil {
			return err
		}
		return os.Symlink(moved, filepath.Join(root, dir))
	}
	for name, prepare := range map[string]func(string) error{
		"linked internal":           func(r string) error { return linkDir(r, "internal") },
		"linked dependency":         func(r string) error { return linkDir(r, "internal/helper") },
		"linked boundary":           func(r string) error { return linkDir(r, "internal/netguard") },
		"missing boundary":          func(r string) error { return os.RemoveAll(filepath.Join(r, "internal/findings")) },
		"empty boundary":            func(r string) error { return os.Remove(filepath.Join(r, "internal/findings/f.go")) },
		"linked directory anywhere": func(r string) error { return os.Symlink(r, filepath.Join(r, "internal/other")) },
	} {
		root := writeModule(t, boundaryModule(nil))
		if err := prepare(root); err != nil {
			t.Fatal(err)
		}
		if v, err := Check(root, defaultConfig()); err == nil && len(v) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
	// no native check yet is a legitimate state
	if v, err := Check(writeModule(t, nil), defaultConfig()); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
}

package authz

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/config"
)

// M1B-B01. A compile-time invariant: authorization values cannot be handed to
// this package, because no exported function accepts a configuration.
func TestNoExportedFunctionAcceptsAConfiguration(t *testing.T) {
	files, err := os.ReadDir(".")
	must(t, err)
	fset, exported := token.NewFileSet(), 0
	for _, entry := range files {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		must(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			exported++
			for _, param := range fn.Type.Params.List {
				ast.Inspect(param.Type, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "config" {
							t.Errorf("%s accepts config.%s", fn.Name.Name, sel.Sel.Name)
						}
					}
					return true
				})
			}
		}
	}
	if exported == 0 {
		t.Fatal("nothing inspected")
	}
}

// references collects the backing pointer of every slice and map in v.
func references(v reflect.Value, path string, out map[string]uintptr) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				references(v.Field(i), path+"."+v.Type().Field(i).Name, out)
			}
		}
	case reflect.Slice:
		if v.Len() > 0 {
			out[path] = v.Pointer()
		}
	case reflect.Map:
		out[path] = v.Pointer()
		for _, k := range v.MapKeys() {
			references(v.MapIndex(k), path+"["+k.String()+"]", out)
		}
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Chan:
		// netip values hold no pointers of these kinds; a new field would.
		out[path+" (unclonable kind)"] = 1
	}
}

// Fails if a reference-typed field is added to Config and not cloned.
func TestSettingsShareNoMemory(t *testing.T) {
	f := newFixture(t)
	f.change(&f.configBody, "exclude_domains: [old.corp.example]",
		"exclude_domains: [old.corp.example]\n  dkim_selectors: {app.corp.example: [s1]}")
	r := f.mustOpen(newClock())
	a, b := map[string]uintptr{}, map[string]uintptr{}
	first, second := r.Settings(), r.Settings()
	references(reflect.ValueOf(first), "Config", a)
	references(reflect.ValueOf(second), "Config", b)
	if len(a) < 7 {
		t.Fatalf("only %d references found: %v", len(a), a)
	}
	for path, pointer := range a {
		if b[path] == pointer {
			t.Errorf("%s is shared between copies", path)
		}
	}
	first.Scope.DKIMSelectors["app.corp.example"][0] = "changed"
	first.Scope.DKIMSelectors["extra"] = nil
	again := r.Settings()
	if again.Scope.DKIMSelectors["app.corp.example"][0] != "s1" || len(again.Scope.DKIMSelectors) != 1 {
		t.Fatal("nested map or slice was shared")
	}
}

// M1B-B02. Ending a run ends what it permits, for good.
func TestEndedRunPermitsNothingAndNeedsAFreshOne(t *testing.T) {
	f, c, r := guarded(t)
	addr := netip.MustParseAddr("10.1.0.1")
	if !r.AllowsName("app.corp.example") || !r.AllowsAddressTarget(addr) || !r.ScopePermitsDestination(addr) {
		t.Fatal("setup")
	}
	original := f.grantsBody
	f.grantsBody += "# edit\n"
	f.flush()
	if r.Check() == nil {
		t.Fatal("change not seen")
	}
	f.grantsBody = original
	f.flush()
	if r.AllowsName("app.corp.example") || r.AllowsAddressTarget(addr) || r.ScopePermitsDestination(addr) ||
		len(r.Domains()) != 0 || len(r.CIDRs()) != 0 || r.Check() == nil {
		t.Fatal("ended run still permits something")
	}
	fresh := f.mustOpen(c)
	if fresh.RunID() == r.RunID() || fresh.Check() != nil || r.Check() == nil {
		t.Fatal("a restart must be a new run that does not revive the old one")
	}
}

func TestExpiredRunDeniesWithoutACheck(t *testing.T) {
	f, c := newFixture(t), newClock()
	c.advance(time.Hour - 50*time.Millisecond)
	r := f.mustOpen(c)
	<-r.Context().Done()
	if r.AllowsName("app.corp.example") {
		t.Fatal("expired run still allows a name")
	}
}

// during runs fn once, right after the named file has been read.
func during(t *testing.T, name string, fn func()) {
	t.Helper()
	old := afterRead
	t.Cleanup(func() { afterRead = old })
	done := false
	afterRead = func(got string) {
		if got == name && !done {
			done = true
			fn()
		}
	}
}

// M1B-H01. Success is reported only for authorization still true at the end.
func TestChangesDuringAuthorizationAreRefused(t *testing.T) {
	edit := func(f *fixture, path string) { f.write(path, "changed\n") }
	for name, c := range map[string]struct {
		after string
		act   func(f *fixture, c *fakeClock)
		want  string
	}{
		"expiry while reading document":  {"document", func(_ *fixture, c *fakeClock) { c.advance(2 * time.Hour) }, "expired"},
		"expiry just before returning":   {"recheck", func(_ *fixture, c *fakeClock) { c.advance(time.Hour) }, "expired"},
		"config changed after reading":   {"config", func(f *fixture, _ *fakeClock) { edit(f, f.config) }, "changed"},
		"grants changed after reading":   {"grants", func(f *fixture, _ *fakeClock) { edit(f, f.grants) }, "changed"},
		"document changed after reading": {"document", func(f *fixture, _ *fakeClock) { edit(f, f.doc) }, "changed"},
		"clock set back":                 {"grants", func(_ *fixture, c *fakeClock) { c.skew(-time.Hour) }, "clock"},
		"clock jumps while rechecking":   {"recheck", func(_ *fixture, c *fakeClock) { c.skew(time.Minute) }, "clock"},
	} {
		t.Run(name, func(t *testing.T) {
			f, clock := newFixture(t), newClock()
			during(t, c.after, func() { c.act(f, clock) })
			r, err := f.open(clock)
			if r != nil || kind(t, err) != config.Unauthorized || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("run=%v err=%v, want refusal mentioning %q", r != nil, err, c.want)
			}
		})
	}
}

// M1B-H02. A check stuck in a read must not delay cancellation, nor hold up
// callers who ask after it.
func TestCancellationDoesNotWaitForABlockedCheck(t *testing.T) {
	_, _, r := guarded(t)
	entered, release := make(chan struct{}), make(chan struct{})
	during(t, "recheck", func() { close(entered); <-release })
	first := make(chan error, 1)
	go func() { first <- r.Check() }()
	<-entered
	second := make(chan error, 1)
	go func() { second <- r.Check() }()
	op := operation(r.Context())
	time.Sleep(10 * time.Millisecond) // let the second caller start waiting
	r.Cancel()
	stopped(t, op, ErrCancelled)
	select {
	case err := <-second:
		if !errors.Is(err, ErrCancelled) {
			t.Fatalf("waiting caller got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a waiting caller outlived cancellation")
	}
	close(release)
	if err := <-first; !errors.Is(err, ErrCancelled) {
		t.Fatalf("blocked check got %v", err)
	}
	if context.Cause(r.Context()) != ErrCancelled {
		t.Fatal("cause was overwritten")
	}
}

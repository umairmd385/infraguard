package engine

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/planner"
)

// ErrRegistration reports a registration that is refused.
var ErrRegistration = errors.New("check registration refused")

// checkNamespace is the import path under which check implementations live, so
// that they are held to the capability boundary (docs/design/CHECK-BOUNDARY.md).
var checkNamespace = strings.TrimSuffix(reflect.TypeOf(Registry{}).PkgPath(), "/engine") + "/checks"

// Registration offers an implementation of one catalogued check.
type Registration struct {
	ID    string
	Check Check
}

// Registry is the validated set of implemented checks. A catalogued check that
// is not in it is planned and reported SKIPPED not_implemented.
type Registry struct{ checks map[string]Check }

// Checks returns the implementations by identifier.
func (r Registry) Checks() map[string]Check { return maps.Clone(r.checks) }

// NewRegistry validates registrations. There is no other way to add one: nothing
// registers itself and nothing is read from the environment. One bad
// registration refuses them all.
func NewRegistry(regs ...Registration) (Registry, error) { return newRegistry(checkNamespace, regs) }

func newRegistry(namespace string, regs []Registration) (Registry, error) {
	catalogue := planner.Catalogue()
	checks := map[string]Check{}
	for _, g := range regs {
		refuse := func(why string) (Registry, error) {
			return Registry{}, fmt.Errorf("%w: %q: %s", ErrRegistration, g.ID, why)
		}
		if !slices.ContainsFunc(catalogue, func(c planner.Check) bool { return c.ID == g.ID }) {
			return refuse("not a catalogued check")
		}
		if _, taken := checks[g.ID]; taken {
			return refuse("registered twice")
		}
		v := reflect.ValueOf(g.Check)
		if !v.IsValid() {
			return refuse("no implementation")
		}
		switch v.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice, reflect.UnsafePointer:
			if v.IsNil() {
				return refuse("no implementation")
			}
		}
		t := v.Type()
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if p := t.PkgPath(); p != namespace && !strings.HasPrefix(p, namespace+"/") {
			return refuse("not implemented in the check namespace")
		}
		if g.Check.Version() == "" {
			return refuse("no version")
		}
		checks[g.ID] = g.Check
	}
	return Registry{checks}, nil
}

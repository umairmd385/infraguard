package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

type stub struct{ version string }

func (s stub) Version() string          { return s.version }
func (stub) Operations(string) []string { return nil }
func (stub) Run(context.Context, netguard.Handle, string) (Result, error) {
	return Result{}, nil
}

// here is the package of stub, standing in for the check namespace.
var here = reflect.TypeOf(stub{}).PkgPath()

func TestTheRegistryAcceptsOnlyCataloguedChecksOnce(t *testing.T) {
	one := Registration{"dns.caa", stub{"1"}}
	r, err := newRegistry(here, []Registration{one, {"tls.protocols", &stub{"1"}}})
	if err != nil || len(r.Checks()) != 2 {
		t.Fatal(err)
	}
	delete(r.Checks(), "dns.caa")
	if len(r.Checks()) != 2 {
		t.Error("the registry can be changed from outside")
	}
	var none *stub
	for name, regs := range map[string][]Registration{
		"unknown":    {{"port.scan", stub{"1"}}},
		"old name":   {{"email.records", stub{"1"}}},
		"empty":      {{"", stub{"1"}}},
		"duplicate":  {one, one},
		"nothing":    {{"dns.caa", nil}},
		"typed nil":  {{"dns.caa", none}},
		"no version": {{"dns.caa", stub{}}},
	} {
		got, err := newRegistry(here, regs)
		if !errors.Is(err, ErrRegistration) || len(got.Checks()) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheRegistryRefusesImplementationsFromElsewhere(t *testing.T) {
	if _, err := NewRegistry(Registration{"dns.caa", stub{"1"}}); !errors.Is(err, ErrRegistration) {
		t.Errorf("a check outside internal/checks: %v", err)
	}
	for name, c := range map[string]Check{
		"unnamed type": struct{ stub }{stub{"1"}},
		"pointer":      &stub{"1"},
	} {
		if _, err := NewRegistry(Registration{"dns.caa", c}); !errors.Is(err, ErrRegistration) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a namespace is a path prefix on a boundary, not a string prefix
	if _, err := newRegistry(strings.TrimSuffix(here, "e"), []Registration{{"dns.caa", stub{"1"}}}); !errors.Is(err, ErrRegistration) {
		t.Errorf("a sibling of the namespace: %v", err)
	}
	if !strings.HasSuffix(checkNamespace, "/internal/checks") {
		t.Errorf("namespace %q", checkNamespace)
	}
}

// Splitting the optional checks hides nothing: with every one of them passing,
// one unimplemented mandatory check still leaves coverage insufficient.
func TestOptionalChecksCannotHideAnUnimplementedMandatoryOne(t *testing.T) {
	catalogue := planner.Catalogue()
	for _, missing := range catalogue {
		if !missing.Mandatory {
			continue
		}
		var checks []findings.Check
		for _, c := range catalogue {
			got := findings.Check{ID: c.ID, Target: "a.example", Mandatory: c.Mandatory, State: findings.Pass}
			if c.ID == missing.ID {
				got.State, got.Reason = findings.Skipped, "not_implemented"
			}
			checks = append(checks, got)
		}
		s := Summarise(Results{Checks: checks, MinRatio: 0.8})
		if s.Coverage.Status != "insufficient" || s.Execution == "complete" || s.Outcome == "no_findings" {
			t.Errorf("%s: %+v", missing.ID, s)
		}
	}
}

// IG-M2-P8-L01: every kind of nil value is no implementation.
type (
	nilMap   map[string]string
	nilSlice []string
	nilFunc  func()
	nilChan  chan int
)

func (nilMap) Version() string                                                { return "1" }
func (nilMap) Operations(string) []string                                     { return nil }
func (nilMap) Run(context.Context, netguard.Handle, string) (Result, error)   { return Result{}, nil }
func (nilSlice) Version() string                                              { return "1" }
func (nilSlice) Operations(string) []string                                   { return nil }
func (nilSlice) Run(context.Context, netguard.Handle, string) (Result, error) { return Result{}, nil }
func (nilFunc) Version() string                                               { return "1" }
func (nilFunc) Operations(string) []string                                    { return nil }
func (nilFunc) Run(context.Context, netguard.Handle, string) (Result, error)  { return Result{}, nil }
func (nilChan) Version() string                                               { return "1" }
func (nilChan) Operations(string) []string                                    { return nil }
func (nilChan) Run(context.Context, netguard.Handle, string) (Result, error)  { return Result{}, nil }

func TestNamedNilValuesAreRefused(t *testing.T) {
	for name, c := range map[string]Check{"map": nilMap(nil), "slice": nilSlice(nil), "func": nilFunc(nil), "chan": nilChan(nil)} {
		if _, err := newRegistry(here, []Registration{{"dns.caa", c}}); !errors.Is(err, ErrRegistration) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

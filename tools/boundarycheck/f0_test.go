package main

import "testing"

// IG-M2-F0-M02: production code gives the supervisor its checks only through the
// validated registry; fixtures have their own file.
func TestProductionSuppliesChecksOnlyThroughTheRegistry(t *testing.T) {
	supervisor := func(body string) string {
		return pkg("cli", "func f(r Registry) {\n"+body+"\n}\n"+"type Registry struct{}", q("fx/internal/engine"))
	}
	engine := pkg("engine", "type Supervisor struct{ Registry int; Checks map[string]int; Guard int }")
	for name, edits := range map[string]map[string]string{
		"a literal with checks":         {"internal/cli/x.go": supervisor("_ = engine.Supervisor{Checks: nil}")},
		"a pointer literal with checks": {"internal/cli/x.go": supervisor("_ = &engine.Supervisor{Guard: 1, Checks: nil}")},
		"an assignment":                 {"internal/cli/x.go": supervisor("var s engine.Supervisor\ns.Checks = nil")},
		"in a check-less package":       {"internal/planner/x.go": pkg("planner", "func f() { var s engine.Supervisor; s.Checks = nil }", q("fx/internal/engine"))},
	} {
		edits["internal/engine/engine.go"] = engine
		if v := violations(t, edits); !contains(v, "Supervisor") {
			t.Errorf("%s: %q", name, v)
		}
	}
	for name, edits := range map[string]map[string]string{
		"the registry":         {"internal/cli/x.go": supervisor("_ = engine.Supervisor{Registry: 1, Guard: 1}")},
		"a read":               {"internal/cli/x.go": supervisor("var s engine.Supervisor\n_ = s.Checks")},
		"the approved fixture": {"internal/cli/checks_testhook.go": "//go:build infraguard_testchecks\n\n" + supervisor("var s engine.Supervisor\ns.Checks = nil")},
		"the engine itself":    {"internal/engine/more.go": pkg("engine", "func (s *Supervisor) g() { s.Checks = nil }")},
	} {
		edits["internal/engine/engine.go"] = engine
		if v := violations(t, edits); contains(v, "Supervisor") {
			t.Errorf("%s: %q", name, v)
		}
	}
}

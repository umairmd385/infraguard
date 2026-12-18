package main

import "testing"

const method = `type T struct{}
func (T) Version() string { return "1" }
func (T) Operations(string) []string { return nil }
func (T) Run() {}`

// P8: checks exist only in the namespace, and nothing yet may link one.
func TestChecksAreImplementedAndLinkedOnlyWhereAllowed(t *testing.T) {
	engine := pkg("engine", `type Result struct{}; type Check interface{ Version() string }`)
	for name, edits := range map[string]map[string]string{
		"a check in cli": {"internal/cli/impl.go": pkg("cli", method)},
		"split over files": {
			"internal/helper/a.go": pkg("helper", "type T struct{}\nfunc (*T) Operations(string) []string { return nil }"),
			"internal/helper/b.go": pkg("helper", "func (*T) Run() {}"),
		},
		"generic receiver":  {"internal/cli/impl.go": pkg("cli", "type G[X any] struct{}\nfunc (G[X]) Operations(string) []string { return nil }\nfunc (g *G[X]) Run() {}")},
		"embedded contract": {"internal/cli/impl.go": pkg("cli", `type w struct{ engine.Check }`, q("fx/internal/engine"))},
		"embedded in a check": {
			"internal/engine/engine.go":  engine,
			"internal/checks/web/bad.go": pkg("web", `type W struct{ engine.Check }`, q("fx/internal/engine")),
		},
		"the command links a check": {"cmd/infraguard/wire.go": pkg("main", "", "_ "+q("fx/internal/checks/web"))},
		"cli links outside wire.go": {"internal/cli/other.go": pkg("cli", "", "_ "+q("fx/internal/checks/web"))},
		"a fixture file links one":  {"internal/cli/checks_testhook.go": "//go:build infraguard_testchecks\n\n" + pkg("cli", "", "_ "+q("fx/internal/checks/web"))},
	} {
		if _, ok := edits["internal/engine/engine.go"]; !ok {
			edits["internal/engine/engine.go"] = engine
		}
		if v := violations(t, edits); !contains(v, "check") {
			t.Errorf("%s: %q", name, v)
		}
	}
	for name, edits := range map[string]map[string]string{
		"an implementation in the namespace": {"internal/checks/web/impl.go": pkg("web", method)},
		"only Run":                           {"internal/cli/impl.go": pkg("cli", "type s struct{}\nfunc (s) Run() {}")},
		"one check using another":            {"internal/checks/dns/d.go": pkg("dns", "", "_ "+q("fx/internal/checks/web"))},
	} {
		if v := violations(t, edits); v != "" {
			t.Errorf("%s: %q", name, v)
		}
	}
}

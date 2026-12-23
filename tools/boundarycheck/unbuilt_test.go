package main

import (
	"strings"
	"testing"
)

// The type-checked rules see only what a supported target builds. A file that no
// target builds is refused as uncovered, and the syntactic rules must still say
// what is wrong in it: nothing else reads it. Each case requires its own rule,
// reported against that file, so the uncovered-file line alone never satisfies it.
func TestSyntacticRulesHoldInFilesNoTargetBuilds(t *testing.T) {
	const tag = "//go:build freebsd\n\n"
	g, e, x := q("fx/internal/netguard"), q("fx/internal/engine"), q("crypto/x509")
	checkFile := func(body string, imports ...string) string { return tag + pkg("web", body, imports...) }
	cli := func(body string, imports ...string) string { return tag + pkg("cli", body, imports...) }
	open := func(body string) string {
		return tag + "package netguard\n\nfunc open(run authRun) *Guard {\n" + body + "\n}\n"
	}
	supervisor := func(body string) string { return cli("func f() {\n"+body+"\n}", e) }

	const (
		web      = "internal/checks/web/x.go"
		cliFile  = "internal/cli/x.go"
		netguard = "internal/netguard/x.go"
		outside  = "implements a check outside"
	)
	// capability rules name the check package rather than the file, and the
	// implementation rule names the type
	at := func(file, want string) string {
		switch {
		case file == web:
			return "internal/checks/web:"
		case want == outside:
			return "internal/cli.T:"
		}
		return file
	}
	for name, c := range map[string]struct{ file, body, want string }{
		"sensitive field": {netguard, tag + "package netguard\n\nfunc (g *Guard) loosen() { g.permit = nil }\n", "assigns the sensitive field permit"},
		"literal outside": {netguard, tag + "package netguard\n\nfunc other() *Guard { return &Guard{} }\n", "built outside the constructor"},
		"test hook":       {cliFile, cli("func f() { during = nil }"), "assigns the test hook during"},
		"environment":     {cliFile, cli("var _ = os.Getenv(\"HOME\")", q("os")), "environment read os.Getenv"},
		"constructor value": {netguard, open("return &Guard{port: 8443}"),
			"must set port to 443"},
		"resolver source": {netguard, open("resolver := \"127.0.0.1:53\"\nreturn &Guard{resolver: resolver}"),
			"the resolver is taken from"},
		"run replaced": {netguard, open("run = authRun{}\nreturn &Guard{}"), "replaces the authorised run"},

		"denied name":       {web, checkFile("var _, _ = x509.SystemCertPool()", x), `uses "crypto/x509".SystemCertPool`},
		"denied method":     {web, checkFile("func f(c *x509.Certificate) { _ = c.Verify }", x), "uses a method named Verify"},
		"shadowed method":   {web, checkFile("func f(c *x509.Certificate) { x509 := c; _ = x509.Verify }", x), "uses a method named Verify"},
		"privileged method": {web, checkFile("type p interface{ Publish() }"), "declares the privileged method Publish"},
		"builtin write":     {web, checkFile("func f() { clear(netguard.Table) }", g), "writes, or takes a writable reference to"},

		"embedded contract": {cliFile, cli("type w struct{ engine.Check }", e), "embeds the check contract"},
		"check outside":     {cliFile, cli(method), outside},
		"supervisor literal": {cliFile, supervisor("_ = engine.Supervisor{Checks: nil}"),
			"gives the Supervisor checks"},
		"supervisor assignment": {cliFile, supervisor("var s engine.Supervisor\ns.Checks = nil"), "assigns Checks"},
	} {
		t.Run(name, func(t *testing.T) {
			v := violations(t, map[string]string{c.file: c.body})
			for _, line := range strings.Split(v, "\n") {
				if strings.Contains(line, at(c.file, c.want)) && strings.Contains(line, c.want) {
					return
				}
			}
			t.Errorf("want %q against %s, got %q", c.want, c.file, v)
		})
	}

	t.Run("unapproved constructor field", func(t *testing.T) {
		config := defaultConfig()
		delete(config.Approved, "roots")
		v, err := Check(writeModule(t, map[string]string{netguard: open("return &Guard{roots: nil}")}), config)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range v {
			if strings.HasPrefix(line, netguard) && strings.Contains(line, "must not set roots") {
				return
			}
		}
		t.Errorf("got %q", v)
	})
}

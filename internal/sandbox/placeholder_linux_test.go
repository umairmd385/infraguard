//go:build linux

package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A scanner that ignores the proxy variables is told the bridge on its command
// line. The port is chosen inside the sandbox, so only the sandbox can say it.
func TestProxyPlaceholderIsTheLoopbackBridge(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	entry.Class = "active"
	sock, _ := stubProxy(t)
	bridge := EgressCapability{Transport: "http-connect-loopback", ProxyMechanism: "loopback-bridge",
		DNSBehavior: "proxy-enforced", RedirectPolicy: "disabled", RequiresProxyProof: true}
	spec := Spec{Entry: entry, HostPath: binPath, Flags: []string{"proxyarg", ProxyPlaceholder, "x" + ProxyPlaceholder},
		EgressSocket: sock, EgressCapability: bridge, Timeout: 15 * time.Second}

	var recorded []string
	r := Runner{Record: func(s Start) error { recorded = s.Args; return nil }}
	res, err := r.Run(context.Background(), spec)
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "proxyarg-ok") {
		t.Fatalf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
	}
	if len(recorded) < 2 || recorded[1] != ProxyPlaceholder {
		t.Fatalf("recorded %q", recorded)
	}

	for name, edit := range map[string]func(*Spec){
		"no egress":       func(s *Spec) { s.EgressSocket, s.EgressCapability = "", EgressCapability{} },
		"no bridge":       func(s *Spec) { s.EgressCapability = EgressCapability{} },
		"a data argument": func(s *Spec) { s.Flags, s.DataArgs = []string{"env"}, []string{ProxyPlaceholder} },
	} {
		bad := spec
		edit(&bad)
		started := false
		_, err := Runner{Record: func(Start) error { started = true; return nil }}.Run(context.Background(), bad)
		if !errors.Is(err, ErrInjection) || started {
			t.Errorf("%s: err=%v started=%v", name, err, started)
		}
	}
}

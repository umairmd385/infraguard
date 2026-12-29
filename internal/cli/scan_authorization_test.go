package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/collect"
	"github.com/umairmd385/infraguard/internal/scan"
)

func TestLiveScanRequiresExplicitTargetsBeforeAnyCollection(t *testing.T) {
	e := env(nil)
	e.Hostname = func() (string, error) { return "node-1", nil }
	e.Collect = func(context.Context, scan.Kind, collect.Options) ([]byte, error) {
		t.Fatal("collector ran before all targets were authorized")
		return nil, nil
	}
	for _, args := range [][]string{
		{"scan", "k8s"},
		{"scan", "k8s", "--context", "prod"},
		{"scan", "k8s", "--allow-live-collection", "--context", "prod"},
		{"scan", "k8s", "--allow-live-collection"},
		{"scan", "k8s", "--allow-live-collection", "--context", "bad\x1bname"},
		{"scan", "aws", "--allow-live-collection", "--account", "123"},
		{"scan", "host", "--allow-live-collection", "--host", "other"},
		{"scan", "k8s", "aws", "--allow-live-collection", "--context", "prod"},
	} {
		if code, out, err := run(e, args...); code != ExitUnauthorized || out != "" || !strings.Contains(err, "refusing live collection") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, err)
		}
	}
}

func TestLiveScanRejectsMismatchedSnapshotIdentity(t *testing.T) {
	e := env(nil)
	e.Collect = func(_ context.Context, k scan.Kind, o collect.Options) ([]byte, error) {
		if k != scan.AWS || o.Account != "123456789012" {
			t.Fatalf("unexpected collection: %s %+v", k, o)
		}
		return []byte(`{"metadata":{"target":"999999999999"}}`), nil
	}
	code, out, err := run(e, "scan", "aws", "--allow-live-collection", "--unsafe-legacy-collection", "--account", "123456789012")
	if code != ExitUnmet || strings.Contains(out, "Scanned:") || !strings.Contains(out, "does not match authorized account") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, err)
	}
}

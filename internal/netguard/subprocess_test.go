package netguard

import (
	"errors"
	"testing"

	"github.com/umairmd385/infraguard/internal/audit"
)

func TestRecordSubprocess(t *testing.T) {
	g, fs, _, _ := newGuard(t)
	if err := g.RecordSubprocess("repo.secrets", "gitleaks", "ab12", []string{"detect", "--no-git"}); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	for _, r := range fs.logged {
		if r["_type"] == "subprocess" {
			got = r
		}
	}
	if got["check_id"] != "repo.secrets" || got["tool"] != "gitleaks" || got["binary_sha256"] != "ab12" ||
		got["args"] != `["detect","--no-git"]` || got["argc"] != "2" || len(got["args_sha256"]) != 64 {
		t.Fatalf("record = %v", got)
	}

	g, fs, _, _ = newGuard(t)
	fs.failOn = func(typ string, _ map[string]string) error {
		if typ == "subprocess" {
			return audit.ErrRecord
		}
		return nil
	}
	if err := g.RecordSubprocess("repo.secrets", "gitleaks", "ab12", nil); !errors.Is(err, audit.ErrRecord) {
		t.Fatalf("got %v", err)
	}
	if g.latched() == nil {
		t.Fatal("the guard goes on without its record")
	}
}

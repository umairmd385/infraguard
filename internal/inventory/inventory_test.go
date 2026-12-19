package inventory

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func TestMergeDeduplicatesPreservesEarliestAndCaps(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	a1, err := NewAsset("API.Example.com", "Example.COM", "provider:shodan", t0)
	if err != nil {
		t.Fatal(err)
	}
	a1Later, _ := NewAsset("api.example.com", "example.com", "provider:shodan", t1)
	a2, _ := NewAsset("cdn.example.com", "example.com", "provider:censys", t1)

	merged, trunc, err := Merge([]findings.DiscoveredAsset{a1Later}, []findings.DiscoveredAsset{a1, a2})
	if err != nil || trunc {
		t.Fatalf("Merge failed: trunc=%v err=%v", trunc, err)
	}
	if len(merged) != 2 {
		t.Fatalf("got %d records, want 2", len(merged))
	}
	if !merged[0].FirstSeen.Equal(t0) {
		t.Fatalf("FirstSeen overwritten: got %v, want %v", merged[0].FirstSeen, t0)
	}
	if merged[0].Name != "api.example.com" || merged[0].Status != "discovered" {
		t.Fatalf("unexpected canonical record: %+v", merged[0])
	}

	// Verify 10 000 record ceiling (RESOURCE-LIMITS)
	many := make([]findings.DiscoveredAsset, MaxRecords+2)
	for i := range many {
		many[i] = findings.DiscoveredAsset{
			Name:         "s" + string(rune('a'+i%26)) + "-" + string(rune('a'+(i/26)%26)) + "-" + string(rune('a'+(i/676)%26)) + ".example.com",
			ParentDomain: "example.com",
			Source:       "provider:shodan",
			Status:       "discovered",
			FirstSeen:    t0,
		}
	}
	// Generate unique names cleanly
	for i := range many {
		many[i].Name = "n" + itoa(i) + ".example.com"
	}
	capped, trunc, err := Merge(nil, many)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc || len(capped) != MaxRecords {
		t.Fatalf("expected trunc=true and %d records, got trunc=%v len=%d", MaxRecords, trunc, len(capped))
	}
}

func TestParseRejectsMalformedAndNonLinuxAppendRefuses(t *testing.T) {
	if _, err := Parse([]byte(`{"schema":2,"assets":[]}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
	if _, err := Parse([]byte(`{"schema":1,"assets":[{"name":"bad host","parent_domain":"example.com","source":"s","status":"discovered","first_seen":"2026-12-19T00:00:00Z"}]}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad host got %v, want ErrInvalid", err)
	}
	if runtime.GOOS != "linux" {
		if _, _, err := Append(t.TempDir(), nil); !errors.Is(err, safefile.ErrUnsupported) {
			t.Fatalf("non-Linux Append got %v, want ErrUnsupported", err)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

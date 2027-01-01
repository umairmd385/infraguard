package assessment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/intelligence"
)

// BenchmarkReportStages measures graph construction and serialization separately.
// Larger inputs are processed as bounded batches.
func BenchmarkReportStages(b *testing.B) {
	for _, size := range []int{100, 1000, 10000, 100000} {
		entries := make([]intelligence.Entry, 1000)
		for i := range entries {
			entries[i] = intelligence.Entry{Source: "synthetic", Resource: fmt.Sprintf("resource-%d", i), Rule: "example", Severity: "high", Confidence: "medium", Evidence: "synthetic"}
		}
		b.Run(fmt.Sprintf("%d/graph", size), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				for offset := 0; offset < size; offset += len(entries) {
					intelligence.Build(entries[:min(len(entries), size-offset)])
				}
			}
		})
		r := Result{Version: 1, Profile: "offline", Status: "complete", Intelligence: intelligence.Build(entries[:min(size, len(entries))])}
		b.Run(fmt.Sprintf("%d/render-batches", size), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				for offset := 0; offset < size; offset += len(entries) {
					if err := Render(io.Discard, "json", r); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

// BenchmarkLocalPipeline exercises safe input reads, evaluation, aggregation and
// serialization. Larger workloads use repeated bounded batches.
func BenchmarkLocalPipeline(b *testing.B) {
	for _, size := range []int{100, 1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			dir := b.TempDir()
			now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			batch := min(size, 1000)
			resources := make([]map[string]any, batch)
			for i := range resources {
				resources[i] = map[string]any{"id": fmt.Sprintf("storage-%d", i), "type": "storage-account",
					"facts": map[string]bool{"public_blob_access": true, "secure_transport": true, "encryption_enabled": true}}
			}
			write := func(name string, v any) {
				raw, err := json.Marshal(v)
				if err != nil {
					b.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					b.Fatal(err)
				}
			}
			write("cloud.json", map[string]any{"version": 1, "provider": "azure", "target": "sub",
				"exported_at": now, "resources": resources})
			write("manifest.json", Manifest{Version: 1, Profile: "cloud",
				Sources: []Source{{ID: "azure", Kind: "azure", Path: "cloud.json", Target: "sub"}}})
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				for offset := 0; offset < size; offset += batch {
					r, err := LoadContext(context.Background(), filepath.Join(dir, "manifest.json"), now, 2)
					if err != nil {
						b.Fatal(err)
					}
					if err = Render(io.Discard, "json", r); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

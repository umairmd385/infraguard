package offline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/umairmd385/infraguard/internal/protection"
)

// BenchmarkManifestAssessment measures parsing and evaluation in bounded
// batches. The synthetic workloads have explicit non-root users and limits.
func BenchmarkManifestAssessment(b *testing.B) {
	const pod = "---\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    securityContext: {runAsUser: 1000}\n    resources: {limits: {cpu: '1', memory: 128Mi}}\n"
	batch := bytes.Repeat([]byte(pod), 100)
	for _, size := range []int{100, 1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				a := assessor{seen: map[string]bool{}}
				for range size / 100 {
					a.kube("synthetic.yaml", batch)
				}
				if a.Incomplete || len(a.Findings) != 0 {
					b.Fatal("unexpected findings or incomplete coverage")
				}
			}
		})
	}
}

func BenchmarkOfflineSerializationAndEncryption(b *testing.B) {
	r := Result{Version: "1", Findings: make([]Finding, 10000)}
	for i := range r.Findings {
		r.Findings[i] = Finding{RuleID: "iac-k8s-privileged", Path: fmt.Sprintf("file-%d.yaml", i), Line: 1}
	}
	raw, err := json.Marshal(r)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("serialize", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := json.Marshal(r); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("encrypt", func(b *testing.B) {
		key := bytes.Repeat([]byte{1}, 32)
		b.ReportAllocs()
		for range b.N {
			if _, err := protection.SealStored(key, "benchmark", "report.json", raw); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkTerraformAssessment measures parsing and literal checks in bounded
// files. It excludes traversal, reporting and encryption.
func BenchmarkTerraformAssessment(b *testing.B) {
	var batch bytes.Buffer
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&batch, "resource \"aws_db_instance\" \"db%d\" { publicly_accessible = false }\n", i)
	}
	raw := batch.Bytes()
	for _, size := range []int{100, 1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw) * (size / 100)))
			for range b.N {
				a := assessor{seen: map[string]bool{}}
				for range size / 100 {
					a.terraform("synthetic.tf", raw)
				}
				if a.Incomplete || len(a.Findings) != 0 {
					b.Fatal("unexpected assessment")
				}
			}
		})
	}
}

package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// BenchmarkJudgeKubernetes measures offline evaluation on deterministic inventories.
func BenchmarkJudgeKubernetes(b *testing.B) {
	counts := []int{100, 1000, 10000}
	if os.Getenv("INFRAGUARD_BENCH_LARGE") == "1" {
		counts = append(counts, 100000)
	}
	for _, count := range counts {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			var data strings.Builder
			data.WriteString(`{"metadata":{"target":"benchmark"},"workloads":[`)
			for i := range count {
				if i > 0 {
					data.WriteByte(',')
				}
				fmt.Fprintf(&data, `{"namespace":"apps","name":"deployment/app-%d","replicas":1,"privileged":true,"host_namespace":false,"run_as_non_root":false,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["default"]}`, i)
			}
			data.WriteString(`]}`)
			raw := []byte(data.String())
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			var result Result
			for b.Loop() {
				var err error
				if result, err = Judge(K8s, raw); err != nil {
					b.Fatal(err)
				}
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(len(result.Findings)), "findings/op")
			b.ReportMetric(float64(len(encoded)), "result-json-B/op")
		})
	}
}

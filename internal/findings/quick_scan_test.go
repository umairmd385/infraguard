package findings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// quick is a report as "scan --out" writes it.
func quick(t *testing.T) Report {
	t.Helper()
	r := valid(t)
	r.QuickScan = true
	r.Activity, r.Network = "host", "local"
	r.Modules, r.NotAssessed = []string{"docker-daemon", "host-sysctl", "host-ssh"}, nil
	r.TrustStore, r.TrustStoreSHA256 = "", ""
	r.Digests = map[string]string{"snapshot": strings.Repeat("2", 64)}
	return r
}

func decodeOf(t *testing.T, r Report) error {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Decode(data)
	return err
}

func TestQuickScanReport(t *testing.T) {
	for activity, network := range map[string]string{"host": "local", "kubernetes": "cluster", "cloud": "provider"} {
		r := quick(t)
		r.Activity, r.Network = activity, network
		r.Modules = map[string][]string{"host": hostModules, "kubernetes": k8sModules, "cloud": cloudModules}[activity]
		if err := decodeOf(t, r); err != nil {
			t.Errorf("%s: %v", activity, err)
		}
	}
	data, err := json.Marshal(quick(t))
	if err != nil || !strings.Contains(string(data), `"quick_scan":true`) {
		t.Fatalf("%v %s", err, data)
	}
	for name, edit := range map[string]func(*Report){
		"grant digest":      func(r *Report) { r.Digests["grant"] = strings.Repeat("3", 64) },
		"config digest":     func(r *Report) { r.Digests["config"] = strings.Repeat("3", 64) },
		"no snapshot":       func(r *Report) { r.Digests = nil },
		"other digest only": func(r *Report) { r.Digests = map[string]string{"config": strings.Repeat("3", 64)} },
		"trust store": func(r *Report) {
			r.TrustStore, r.TrustStoreSHA256 = "debian-ca-certificates", strings.Repeat("1", 64)
		},
		"trust digest":  func(r *Report) { r.TrustStoreSHA256 = strings.Repeat("1", 64) },
		"resolver":      func(r *Report) { r.Resolver = "1.1.1.1:53" },
		"audit head":    func(r *Report) { r.AuditHead = AuditHead{Seq: 1, Hash: strings.Repeat("4", 64)} },
		"wrong network": func(r *Report) { r.Network = "public" },
		"networked kind": func(r *Report) {
			r.Activity, r.Network, r.Modules = "baseline", "public", []string{"http"}
			r.NotAssessed = []string{"dns", "email", "tls"}
		},
		"schema 1.7":        func(r *Report) { r.SchemaVersion = "1.7" },
		"schema 1.1":        func(r *Report) { r.SchemaVersion = "1.1" },
		"schema 1.0":        func(r *Report) { r.SchemaVersion = "1.0" },
		"schema 1.07":       func(r *Report) { r.SchemaVersion = "1.07" },
		"other rules apply": func(r *Report) { r.Outcome = "no_findings" },
	} {
		r := quick(t)
		edit(&r)
		if err := decodeOf(t, r); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s validated: %v", name, err)
		}
	}
}

// What a quick scan may leave out, every other report must still carry.
func TestOrdinaryReportStillNeedsConfigAndTrustStore(t *testing.T) {
	for name, edit := range map[string]func(*Report){
		"config":      func(r *Report) { delete(r.Digests, "config") },
		"trust store": func(r *Report) { r.TrustStore, r.TrustStoreSHA256 = "", "" },
		"quick scan shape": func(r *Report) {
			q := quick(t)
			q.QuickScan = false
			*r = q
		},
	} {
		r := valid(t)
		edit(&r)
		if err := decodeOf(t, r); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	later := quick(t)
	later.SchemaVersion = "1.10"
	if err := decodeOf(t, later); err != nil {
		t.Errorf("quick scan 1.10: %v", err)
	}
	r := valid(t)
	r.SchemaVersion = "1.7"
	if err := decodeOf(t, r); err != nil {
		t.Errorf("1.7: %v", err)
	}
}

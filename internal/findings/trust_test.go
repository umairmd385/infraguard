package findings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// M2-0 P5: from schema 1.1 a report identifies the trust snapshot it used.
func TestReportRequiresTrustIdentity(t *testing.T) {
	if SchemaVersion != "1.9" {
		t.Fatalf("schema %s", SchemaVersion)
	}
	for name, mutate := range map[string]func(*Report){
		"no source":      func(r *Report) { r.TrustStore = "" },
		"unnamed system": func(r *Report) { r.TrustStore = "system" },
		"unknown source": func(r *Report) { r.TrustStore = "/etc/ssl/certs/ca-certificates.crt" },
		"no digest":      func(r *Report) { r.TrustStoreSHA256 = "" },
		"short digest":   func(r *Report) { r.TrustStoreSHA256 = "ab" },
		"upper case":     func(r *Report) { r.TrustStoreSHA256 = strings.Repeat("A", 64) },
	} {
		r := valid(t)
		mutate(&r)
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s accepted", name)
		}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(data); !errors.Is(err, ErrReport) {
			t.Errorf("%s decoded", name)
		}
		newer := strings.Replace(string(data), `"schema_version":"1.9"`, `"schema_version":"1.10"`, 1)
		if _, err := Decode([]byte(newer)); !errors.Is(err, ErrReport) {
			t.Errorf("%s decoded as a newer minor", name)
		}
	}
}

// A 1.0 report stays readable as what it was: it identifies no snapshot and
// may not claim one.
func TestSchema10ReportsStayReadableWithoutAnIdentity(t *testing.T) {
	for _, store := range []string{"", "system"} {
		r := valid(t)
		r.SchemaVersion, r.TrustStore, r.TrustStoreSHA256 = "1.0", store, ""
		r.Checks[0].Completeness, r.Checks[0].Observations, r.Checks[0].EndpointCoverage = "", nil, ""
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(data)
		if err != nil || got.SchemaVersion != "1.0" || got.TrustStoreSHA256 != "" {
			t.Errorf("%q: %v", store, err)
		}
		if r.Validate() == nil {
			t.Error("a 1.0 report can still be written")
		}
	}
	r := valid(t) // only the digest is wrong here
	r.SchemaVersion, r.TrustStore = "1.0", "system"
	r.Checks[0].Completeness, r.Checks[0].Observations, r.Checks[0].EndpointCoverage = "", nil, ""
	digestOnly, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(digestOnly); !errors.Is(err, ErrReport) {
		t.Error("a 1.0 report carrying a digest was accepted")
	}
	r = valid(t)
	r.SchemaVersion = "1.0"
	r.Checks[0].Completeness, r.Checks[0].Observations, r.Checks[0].EndpointCoverage = "", nil, ""
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); !errors.Is(err, ErrReport) {
		t.Error("a 1.0 report claiming a snapshot was accepted")
	}
}

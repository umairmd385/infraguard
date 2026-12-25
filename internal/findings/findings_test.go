package findings

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

var at = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func TestFingerprintVectors(t *testing.T) {
	// Computed independently of this code.
	for want, in := range map[string][4]string{
		"4a7e99c2bd1bb8f8c78558950b0cca25f88698df0871c84917a7c82b5e0cf24f": {"http.response", "domain", "app.example.com", "header:strict-transport-security"},
		"79146f3a75c8b1fd29ef35dbe5e6aefdcd19b642c6913b12df26a02cf45e7ce9": {"a", "domain", "b.example", "c"},
	} {
		if got := Fingerprint(in[0], in[1], in[2], in[3]); got != want {
			t.Errorf("Fingerprint(%q) = %s", in, got)
		}
	}
}

func TestFingerprintFieldsCannotRunTogether(t *testing.T) {
	seen := map[string][]string{}
	for _, in := range [][]string{
		{"ab", "c", "d", "e"}, {"a", "bc", "d", "e"}, {"a", "b", "cd", "e"}, {"a", "b", "c", "de"},
		{"abcde", "", "", ""}, {"", "", "", "abcde"}, {"a\x00", "b", "c", "d"}, {"a", "\x00b", "c", "d"},
	} {
		got := Fingerprint(in[0], in[1], in[2], in[3])
		if other, dup := seen[got]; dup {
			t.Errorf("%q and %q collide", in, other)
		}
		seen[got] = in
	}
}

func TestEvidenceCaptureIsAllowlisted(t *testing.T) {
	ok, err := NewEvidence("http_header", map[string]string{"name": "Server", "value": "nginx"}, at)
	if err != nil || ok.Data["value"] != "nginx" || len(ok.SHA256) != 64 || ok.Truncated {
		t.Fatalf("%+v %v", ok, err)
	}
	if err := ok.Verify(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		typ  string
		data map[string]string
	}{
		"unknown type":        {"response_body", map[string]string{"body": "x"}},
		"unknown field":       {"http_header", map[string]string{"name": "Server", "value": "x", "body": "y"}},
		"cookie value":        {"cookie_attributes", map[string]string{"name": "sid", "value": "x"}},
		"authorization":       {"http_header", map[string]string{"name": "Authorization", "value": "x"}},
		"cookie header":       {"http_header", map[string]string{"name": "cookie", "value": "x"}},
		"set-cookie header":   {"http_header", map[string]string{"name": "Set-Cookie", "value": "x"}},
		"proxy-authorization": {"http_header", map[string]string{"name": "Proxy-Authorization", "value": "x"}},
		"empty":               {"dns_record", map[string]string{}},
	} {
		if _, err := NewEvidence(c.typ, c.data, at); !errors.Is(err, ErrEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A correctly hashed Evidence built by hand, outside NewEvidence, or a
// captured Evidence whose mutable Data map was altered afterward and
// rehashed to match, must still fail Verify: a matching digest only proves
// internal consistency, not that the content passed through the capture and
// redaction contract (M1E-B01).
func TestPolicyInvalidButCorrectlyHashedEvidenceFailsVerify(t *testing.T) {
	ok, err := NewEvidence("http_header", map[string]string{"name": "Server", "value": "nginx"}, at)
	if err != nil {
		t.Fatal(err)
	}

	disallowedField := ok
	disallowedField.Data = map[string]string{"name": "Server", "value": "nginx", "body": "leak"}
	disallowedField.SHA256 = disallowedField.digest()
	if err := disallowedField.Verify(); !errors.Is(err, ErrEvidence) {
		t.Errorf("disallowed field: got %v, want ErrEvidence", err)
	}

	refusedHeader := ok
	refusedHeader.Data = map[string]string{"name": "authorization", "value": "Bearer x"}
	refusedHeader.SHA256 = refusedHeader.digest()
	if err := refusedHeader.Verify(); !errors.Is(err, ErrEvidence) {
		t.Errorf("refused header: got %v, want ErrEvidence", err)
	}

	// Truncated must never exempt a record from sanitization: it is a
	// caller-writable field like any other, not proof the content was
	// ever cleaned. A record claiming to be truncated, carrying content
	// clean() would still change, with a digest recomputed to match, must
	// still fail (M1E-B01-R2).
	unsafeTruncated := ok
	unsafeTruncated.Data = map[string]string{"name": "Server", "value": "nginx\x01leak"}
	unsafeTruncated.Truncated = true
	unsafeTruncated.SHA256 = unsafeTruncated.digest()
	if err := unsafeTruncated.Verify(); !errors.Is(err, ErrEvidence) {
		t.Errorf("unsafe truncated: got %v, want ErrEvidence", err)
	}
}

// Evidence missing its identifying field, or carrying no data at all, is
// not usable evidence however it was built — a correct digest over empty
// or unidentified content does not make it meaningful (M1E-B01).
func TestVerifyRequiresIdentifyingDataField(t *testing.T) {
	ok, err := NewEvidence("http_header", map[string]string{"name": "Server", "value": "nginx"}, at)
	if err != nil {
		t.Fatal(err)
	}

	empty := ok
	empty.Data = map[string]string{}
	empty.SHA256 = empty.digest()
	if err := empty.Verify(); !errors.Is(err, ErrEvidence) {
		t.Errorf("empty data: got %v, want ErrEvidence", err)
	}

	noName := ok
	noName.Data = map[string]string{"name": "", "value": "nginx"}
	noName.SHA256 = noName.digest()
	if err := noName.Verify(); !errors.Is(err, ErrEvidence) {
		t.Errorf("blank identifying field: got %v, want ErrEvidence", err)
	}
}

func TestSecretsNeverSurviveCapture(t *testing.T) { // AT-17
	const s = "SEEDSECRET123"
	for _, data := range []map[string]string{
		{"name": "X-Api-Key", "value": s},
		{"name": "X-Auth-Token", "value": s},
		{"name": "X-Session-Id", "value": s},
		{"name": "Location", "value": "https://user:" + s + "@example.com/p"},
		{"name": "Location", "value": "https://example.com/p?code=" + s + "#" + s},
		{"name": "Link", "value": "<//example.com/p?" + s + ">; rel=next"},
		{"name": "Server", "value": "x password=" + s},
		{"name": "Server", "value": "x\r\nAuthorization: Bearer " + s},
	} {
		e, err := NewEvidence("http_header", data, at)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(e)
		if strings.Contains(string(out), s) {
			t.Errorf("%v leaked: %s", data, out)
		}
	}
}

func TestOversizedEvidenceIsMarkedTruncated(t *testing.T) {
	e, err := NewEvidence("dns_record", map[string]string{"name": "a.example", "type": "TXT", "value": strings.Repeat("é", 20000)}, at)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(e.Data)
	if !e.Truncated || len(out) > MaxEvidence || e.Verify() != nil || e.Data["type"] != "TXT" {
		t.Fatalf("truncated=%v size=%d", e.Truncated, len(out))
	}
	e.Data["type"] = "A"
	if e.Verify() == nil {
		t.Fatal("altered evidence verified")
	}
}

func input() Input {
	return Input{
		CheckID: "http.response", CheckVersion: "1",
		Asset: Asset{Kind: "domain", Name: "App.Example.com."},
		Key:   "header:strict-transport-security", State: Warning, Severity: "low", Confidence: "high",
		Title: "Missing header", Impact: "i", Remediation: Remediation{General: "g"}, Verification: "v",
	}
}

func TestNewFinding(t *testing.T) {
	f, err := New(input())
	if err != nil {
		t.Fatal(err)
	}
	if f.Asset.Name != "app.example.com" || f.FingerprintVersion != "ig-fp-1" ||
		f.Fingerprint != "4a7e99c2bd1bb8f8c78558950b0cca25f88698df0871c84917a7c82b5e0cf24f" ||
		f.ID != "F-"+f.Fingerprint[:16] {
		t.Fatalf("%+v", f)
	}
	// Identity ignores wording, severity, check version, addresses and time.
	other := input()
	other.CheckVersion, other.Severity, other.Title = "2", "high", "Different"
	other.Asset.ResolvedIPs = []string{"192.0.2.1"}
	g, err := New(other)
	if err != nil || g.Fingerprint != f.Fingerprint {
		t.Fatalf("fingerprint changed: %v %v", g.Fingerprint, err)
	}
	for name, mutate := range map[string]func(*Input){
		"pass state":     func(i *Input) { i.State = Pass },
		"severity":       func(i *Input) { i.Severity = "severe" },
		"confidence":     func(i *Input) { i.Confidence = "sure" },
		"no title":       func(i *Input) { i.Title = "" },
		"no key":         func(i *Input) { i.Key = "" },
		"no check":       func(i *Input) { i.CheckID = "" },
		"bad asset":      func(i *Input) { i.Asset.Name = "a b" },
		"bad kind":       func(i *Input) { i.Asset.Kind = "thing" },
		"bad address":    func(i *Input) { i.Asset.ResolvedIPs = []string{"x"} },
		"bad evidence":   func(i *Input) { i.Evidence = []Evidence{{Type: "dns_record"}} },
		"no remediation": func(i *Input) { i.Remediation.General = "" },
	} {
		in := input()
		mutate(&in)
		if _, err := New(in); !errors.Is(err, ErrFinding) {
			t.Errorf("%s: %v", name, err)
		}
	}
	in := input()
	in.Title = "token=SEEDSECRET\x1b[31m" + strings.Repeat("x", 5000)
	h, err := New(in)
	if err != nil || strings.Contains(h.Title, "SEEDSECRET") || strings.Contains(h.Title, "\x1b") || len(h.Title) > 256 {
		t.Fatalf("title not sanitised: %q %v", h.Title[:40], err)
	}
}

func finding(t *testing.T, check, key string) Finding {
	t.Helper()
	in := input()
	in.CheckID, in.Key = check, key
	f, err := New(in)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCollectorLimitsCountWhatIsOmitted(t *testing.T) { // RESOURCE-LIMITS
	var c Collector
	for i := range MaxFindingsPerCheck + 3 {
		err := c.Add(finding(t, "one", strings.Repeat("k", i+1)))
		if (i < MaxFindingsPerCheck) != (err == nil) {
			t.Fatalf("finding %d: %v", i, err)
		}
	}
	if len(c.Findings()) != MaxFindingsPerCheck || c.Omitted().Findings != 3 {
		t.Fatalf("%d kept, %+v", len(c.Findings()), c.Omitted())
	}
	if err := c.Add(c.Findings()[0]); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	for i := 0; len(c.Findings()) < MaxFindings; i++ {
		_ = c.Add(finding(t, "check"+strings.Repeat("x", i%200), strings.Repeat("y", i/200+1)))
	}
	if err := c.Add(finding(t, "last", "z")); !errors.Is(err, ErrOmitted) {
		t.Fatalf("run limit: %v", err)
	}
}

func valid(t *testing.T) Report {
	t.Helper()
	return Report{
		SchemaVersion: SchemaVersion, ToolVersion: "dev", RunID: strings.Repeat("ab", 16),
		Activity: "baseline", Network: "public",
		TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("1", 64),
		Modules: []string{"http"}, NotAssessed: []string{"dns", "email", "tls"},
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Policy:  Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:   at, End: at.Add(time.Second),
		Execution: "complete", Outcome: "findings",
		Coverage: Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []Check{{ID: "http.response", Version: "1", Target: "app.example.com", State: Warning, Mandatory: true,
			Completeness: Complete, EndpointCoverage: Unverified, Observations: []Observation{{ID: "app.example.com", Status: Observed}}}},
		Findings: []Finding{finding(t, "http.response", "header:strict-transport-security")},
	}
}

func TestReportInvariants(t *testing.T) { // S20, ADR-0008
	if r := valid(t); r.Validate() != nil {
		t.Fatal(r.Validate())
	}
	clean := valid(t)
	clean.Findings, clean.Checks[0].State, clean.Outcome = nil, Pass, "no_findings"
	if err := clean.Validate(); err != nil {
		t.Fatal(err)
	}

	passiveRep := Report{
		SchemaVersion: SchemaVersion, ToolVersion: "dev", RunID: strings.Repeat("cd", 16),
		Activity: "passive", Network: "provider",
		TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("2", 64),
		Modules: []string{"discovery"}, NotAssessed: nil,
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Policy:  Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:   at, End: at.Add(time.Second),
		Execution: "complete", Outcome: "no_findings",
		Coverage: Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []Check{{ID: "discovery.shodan", Version: "1", Target: "example.com", State: Pass,
			Completeness: Complete, EndpointCoverage: Unverified,
			Observations: []Observation{{ID: "provider:shodan", Status: Observed}}}},
		Discovered: []DiscoveredAsset{{
			Name: "api.example.com", ParentDomain: "example.com",
			Source: "provider:shodan", Status: "discovered", FirstSeen: at,
		}},
	}
	if err := passiveRep.Validate(); err != nil {
		t.Fatalf("valid passive report failed: %v", err)
	}
	badDisc := passiveRep
	badDisc.Discovered = []DiscoveredAsset{{
		Name: "api.example.com", ParentDomain: "example.com",
		Source: "provider:shodan", Status: "authorized", FirstSeen: at,
	}}
	if err := badDisc.Validate(); !errors.Is(err, ErrReport) {
		t.Fatalf("invalid discovered status got %v, want ErrReport", err)
	}

	repoFind, err := New(Input{
		CheckID: "repo.secrets", CheckVersion: "1", Key: "rule:main.go:1",
		Asset: Asset{Kind: "repository", Name: "/repo"}, State: Fail, Severity: "high", Confidence: "medium",
		Title: "Potential secret", Impact: "Exposed key.", Verification: "Inspect and rotate.",
		Remediation: Remediation{General: "Rotate key."},
	})
	if err != nil {
		t.Fatalf("repository finding refused: %v", err)
	}
	repoRep := Report{
		SchemaVersion: SchemaVersion, ToolVersion: "dev", RunID: strings.Repeat("ef", 16),
		Activity: "repository", Network: "offline",
		TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("3", 64),
		Modules: []string{"repo-secrets"}, NotAssessed: nil,
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Policy:  Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:   at, End: at.Add(time.Second),
		Execution: "complete", Outcome: "findings",
		Coverage: Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []Check{{ID: "repo.secrets", Version: "1", Target: "/repo", State: Fail,
			Completeness: Complete, EndpointCoverage: Unverified,
			Observations: []Observation{{ID: "sandbox:gitleaks", Status: Observed}}}},
		Findings: []Finding{repoFind},
	}
	if err := repoRep.Validate(); err != nil {
		t.Fatalf("valid repository report failed: %v", err)
	}
	if _, err := New(Input{
		CheckID: "repo.secrets", CheckVersion: "1", Key: "k",
		Asset: Asset{Kind: "repository", Name: "bad\nrepo"}, State: Fail, Severity: "high", Confidence: "medium",
		Title: "t", Impact: "i", Verification: "v", Remediation: Remediation{General: "g"},
	}); !errors.Is(err, ErrFinding) {
		t.Fatalf("newline repository name accepted, got %v", err)
	}
	for name, mutate := range map[string]func(*Report){
		"complete with error":     func(r *Report) { r.Checks[0].State = Error },
		"complete with skipped":   func(r *Report) { r.Checks[0].State, r.Checks[0].Reason = Skipped, "cancelled" },
		"complete with omitted":   func(r *Report) { r.Omitted.Findings = 1 },
		"complete with no checks": func(r *Report) { r.Checks, r.Findings, r.Outcome = nil, nil, "undetermined" },
		"findings hidden":         func(r *Report) { r.Outcome = "no_findings" },
		"claimed findings":        func(r *Report) { r.Findings = nil },
		"clean but incomplete": func(r *Report) {
			r.Findings, r.Checks[0].State, r.Outcome, r.Execution = nil, Pass, "no_findings", "incomplete"
		},
		"clean but insufficient": func(r *Report) {
			r.Findings, r.Checks[0].State, r.Outcome = nil, Unknown, "no_findings"
			r.Coverage = Coverage{Status: "insufficient", Applicable: 1}
		},
		"sufficient with unknown mandatory": func(r *Report) {
			r.Findings, r.Checks[0].State, r.Outcome = nil, Unknown, "undetermined"
			r.Coverage = Coverage{Status: "sufficient", Applicable: 1}
		},
		"inflated coverage": func(r *Report) { r.Coverage.Conclusive, r.Coverage.Applicable = 5, 5 },
		"wrong ratio":       func(r *Report) { r.Coverage.Ratio = 0.5 },
		"skip without reason": func(r *Report) {
			r.Checks = append(r.Checks, Check{ID: "x", Version: "1", Target: "a.example", State: Skipped})
		},
		"open reason code": func(r *Report) {
			r.Checks = append(r.Checks, Check{ID: "x", Version: "1", Target: "a.example", State: NotApplicable, Reason: "because"})
		},
		"orphan finding":        func(r *Report) { r.Checks[0].ID = "other" },
		"duplicate finding":     func(r *Report) { r.Findings = append(r.Findings, r.Findings[0]) },
		"duplicate check":       func(r *Report) { r.Checks = append(r.Checks, r.Checks[0]) },
		"coverage hides module": func(r *Report) { r.NotAssessed = nil },
		"run id":                func(r *Report) { r.RunID = "../x" },
		"execution value":       func(r *Report) { r.Execution = "done" },
		"state value":           func(r *Report) { r.Checks[0].State = "OK" },
		"time order":            func(r *Report) { r.End = at.Add(-time.Hour) },
		"altered fingerprint":   func(r *Report) { r.Findings[0].Fingerprint = strings.Repeat("0", 64) },
		"mixed fingerprint":     func(r *Report) { r.Findings[0].FingerprintVersion = "ig-fp-2" }, // N35
	} {
		r := valid(t)
		mutate(&r)
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A duplicate JSON key, at the top level or nested, must never be decoded
// silently with "last one wins": that would let an attacker-controlled
// duplicate disagree with the field everything else (Validate included)
// reasoned about (M1E-H02).
// A fuzzer found that duplicateOrAliasedKey's recursion, unbounded by depth
// or total work, let an adversarial input (either very deeply nested or
// very wide but shallow — both trivially within MaxReport's size cap) hang
// Decode for many seconds instead of rejecting it quickly. Both shapes must
// resolve well inside a short timeout (M1E-H02).
func TestDecodeResolvesQuicklyOnAdversarialShapes(t *testing.T) {
	cases := map[string]string{
		"deeply nested": `{"digests":` + strings.Repeat("[", 2000000) + strings.Repeat("]", 2000000) + `}`,
		"very wide":     `{"digests":{` + strings.Repeat(`"k":"v",`, 500000) + `"k":"v"}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = Decode([]byte(body))
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Decode did not return within 5s")
			}
		})
	}
}

// nestedObjectWithDuplicateAt builds a JSON document whose "digests" field
// wraps `levels` nested single-key objects, with a literal duplicate key
// ("a" appearing twice) inside the innermost one. walk's depth parameter for
// that innermost object equals `levels` (the top-level Report object is
// walked at depth 0; each nested wrapper level below "digests" adds one).
// levels is empirically one less than the innermost object's walk depth
// (confirmed by probing: levels=maxWalkDepth-1 lands the duplicate exactly
// at depth=maxWalkDepth, the last depth still processed normally), because
// walk(rt, 0) processes the top-level Report object itself before the
// first wrapper level is even reached.
// dupOnly discards duplicateOrAliasedKey's incomplete flag for tests that
// only assert on whether a duplicate was found, not on completeness.
func dupOnly(data []byte, rt reflect.Type) bool {
	dup, _ := duplicateOrAliasedKey(data, rt)
	return dup
}

func nestedObjectWithDuplicateAt(levels int) string {
	var open, closeB strings.Builder
	for i := 0; i < levels-1; i++ {
		open.WriteString(`{"w":`)
		closeB.WriteString(`}`)
	}
	return `{"digests":` + open.String() + `{"a":1,"a":2}` + closeB.String() + `}`
}

// A deterministic, boundary-exact alternative to a timeout: this directly
// exercises duplicateOrAliasedKey's depth cap (maxWalkDepth=64) by placing
// an actual duplicate key at a controlled nesting depth, instead of
// inferring the cap's effect from how long Decode takes. The input stays a
// few hundred tokens regardless of depth, far under maxWalkTokens, so the
// token budget cannot mask the depth cap's behavior either way (M1E-H02).
//
// By design (documented where duplicateOrAliasedKey aborts): a duplicate
// beyond the depth cap is not proven, not flagged as invalid — walking
// farther than maxWalkDepth risks the stack-overflow the cap exists to
// prevent, so the scanner gives up detection there rather than continuing.
// That is the actual security boundary this test proves: at and below the
// cap, every duplicate is found; past it, none are — by design, not by
// accident. Removing the depth check collapses that boundary: the
// duplicate at depth 65 would then be found too, which is exactly what the
// M1E-H02-DEPTH mutation flips, independent of the token budget.
func TestDuplicateKeyDepthBoundary(t *testing.T) {
	rt := reflect.TypeOf(Report{})
	cases := []struct {
		name    string
		depth   int
		wantDup bool
	}{
		{"well below the cap", 10, true},
		{"one below the cap", maxWalkDepth - 2, true},
		{"exactly at the cap", maxWalkDepth - 1, true},
		{"one past the cap", maxWalkDepth, false},
		{"well past the cap", maxWalkDepth + 9, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := nestedObjectWithDuplicateAt(c.depth)
			if got := dupOnly([]byte(data), rt); got != c.wantDup {
				t.Fatalf("depth %d: duplicateOrAliasedKey() = %v, want %v", c.depth, got, c.wantDup)
			}
		})
	}
}

// nestedArrayWithDuplicateAt is the array-nesting counterpart to
// nestedObjectWithDuplicateAt: `levels` nested one-element arrays, with an
// object containing a literal duplicate key at the innermost position.
func nestedArrayWithDuplicateAt(levels int) string {
	var open, closeB strings.Builder
	for i := 0; i < levels-1; i++ {
		open.WriteString(`[`)
		closeB.WriteString(`]`)
	}
	return `{"digests":` + open.String() + `[{"a":1,"a":2}]` + closeB.String() + `}`
}

// Same boundary as TestDuplicateKeyDepthBoundary, through array nesting
// instead of object nesting, and through mixed nesting (alternating object
// and array wrapper levels), since the depth cap applies to walk's
// recursion regardless of which JSON container type is doing the nesting.
func TestDuplicateKeyDepthBoundaryArraysAndMixed(t *testing.T) {
	rt := reflect.TypeOf(Report{})

	t.Run("arrays: at the cap is detected", func(t *testing.T) {
		// One level deeper per `levels` than the object helper: the
		// innermost position here is "[{duplicate}]" (array wrapping an
		// object), two walk frames, versus the object helper's one.
		data := nestedArrayWithDuplicateAt(maxWalkDepth - 2)
		if !dupOnly([]byte(data), rt) {
			t.Fatal("expected duplicate at the depth cap to be detected")
		}
	})
	t.Run("arrays: past the cap is not detected", func(t *testing.T) {
		data := nestedArrayWithDuplicateAt(maxWalkDepth - 1)
		if dupOnly([]byte(data), rt) {
			t.Fatal("expected duplicate past the depth cap to not be detected")
		}
	})

	mixed := func(levels int, dup string) string {
		var open, closeB strings.Builder
		for i := 0; i < levels-1; i++ {
			if i%2 == 0 {
				open.WriteString(`{"w":`)
				closeB.WriteString(`}`)
			} else {
				open.WriteString(`[`)
				closeB.WriteString(`]`)
			}
		}
		return `{"digests":` + open.String() + dup + closeB.String() + `}`
	}
	t.Run("mixed nesting: at the cap is detected", func(t *testing.T) {
		data := mixed(maxWalkDepth-1, `{"a":1,"a":2}`)
		if !dupOnly([]byte(data), rt) {
			t.Fatal("expected duplicate at the depth cap to be detected")
		}
	})
	t.Run("mixed nesting: past the cap is not detected", func(t *testing.T) {
		data := mixed(maxWalkDepth, `{"a":1,"a":2}`)
		if dupOnly([]byte(data), rt) {
			t.Fatal("expected duplicate past the depth cap to not be detected")
		}
	})
}

// A deterministic, boundary-exact alternative to a timeout for the token
// budget (maxWalkTokens=20000): a single flat object (depth well under the
// cap) with enough unique keys ahead of a literal duplicate that reaching
// the duplicate costs more than maxWalkTokens tokens. Each "k":v pair costs
// two tokens (key, value), so maxWalkTokens/2 pairs comfortably exceeds the
// budget before the final, duplicated pair is reached (M1E-H02).
//
// Note on scope, per the relationship the owner asked to be documented if
// the token boundary cannot be tested exactly in isolation: MaxReport (64
// MiB) does not make this boundary unreachable — a flat object with
// ~maxWalkTokens/2 short keys is a few hundred KB, far under that cap — so
// no separate "controlled test budget" constant is needed here; the real
// production constants are exercised directly in both directions.
func TestDuplicateKeyTokenBudgetBoundary(t *testing.T) {
	rt := reflect.TypeOf(Report{})

	buildFlatObject := func(uniquePairs int, dupKey string) string {
		var b strings.Builder
		b.WriteString(`{"digests":{`)
		for i := 0; i < uniquePairs; i++ {
			b.WriteString(`"k`)
			b.WriteString(strconv.Itoa(i))
			b.WriteString(`":"v",`)
		}
		b.WriteString(`"` + dupKey + `":1,"` + dupKey + `":2}}`)
		return b.String()
	}

	t.Run("well below the budget: duplicate detected", func(t *testing.T) {
		data := buildFlatObject(10, "dup")
		if !dupOnly([]byte(data), rt) {
			t.Fatal("expected a duplicate well within the token budget to be detected")
		}
	})
	t.Run("duplicate reachable only past the budget: not detected", func(t *testing.T) {
		// maxWalkTokens/2 unique pairs alone already spend the whole budget
		// (plus the object's own opening delims), so the duplicate pair
		// appended after them is never reached while the budget is active.
		data := buildFlatObject(maxWalkTokens/2+100, "dup")
		if dupOnly([]byte(data), rt) {
			t.Fatal("expected a duplicate reachable only past the token budget to not be detected")
		}
	})
}

func TestDecodeRefusesDuplicateJSONKeys(t *testing.T) {
	r := valid(t)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for name, mutated := range map[string]string{
		"top-level duplicate": strings.Replace(s, `"run_id":"`+r.RunID+`"`,
			`"run_id":"`+r.RunID+`","run_id":"`+r.RunID+`"`, 1),
		"nested duplicate": strings.Replace(s, `"status":"`+r.Coverage.Status+`"`,
			`"status":"`+r.Coverage.Status+`","status":"`+r.Coverage.Status+`"`, 1),
		"case-variant alias of a known struct field": strings.Replace(s, `"run_id":"`+r.RunID+`"`,
			`"run_id":"`+r.RunID+`","Run_Id":"`+r.RunID+`"`, 1),
		"case-variant alias of a nested struct field": strings.Replace(s, `"status":"`+r.Coverage.Status+`"`,
			`"status":"`+r.Coverage.Status+`","Status":"`+r.Coverage.Status+`"`, 1),
	} {
		if _, err := Decode([]byte(mutated)); !errors.Is(err, ErrReport) {
			t.Errorf("%s: got %v, want ErrReport", name, err)
		}
	}
	// A free-form map (Digests) is checked for exact duplicates only: its
	// keys are not struct fields, and case-folding them would change their
	// meaning, which the schema never asked for (M1E-H02).
	caseVariantMapKey := strings.Replace(s, `"config":"`+r.Digests["config"]+`"`,
		`"config":"`+r.Digests["config"]+`","Config":"`+r.Digests["config"]+`"`, 1)
	if caseVariantMapKey == s {
		t.Fatal("fixture has no config digest entry to mutate")
	}
	if _, err := Decode([]byte(caseVariantMapKey)); err != nil {
		t.Errorf("case-variant map key wrongly rejected as a struct-field alias: %v", err)
	}
}

func TestDecodeRefusesOtherSchemas(t *testing.T) { // N35
	r := valid(t)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); err != nil {
		t.Fatal(err)
	}
	s := string(data)
	newer := strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1.10","added_later":true`, 1)
	if _, err := Decode([]byte(newer)); err != nil {
		t.Errorf("newer minor refused: %v", err)
	}
	for name, doc := range map[string]string{
		"newer major":  strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"2.0"`, 1),
		"older major":  strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"0.9"`, 1),
		"no version":   strings.Replace(s, `"schema_version":"1.9",`, "", 1),
		"empty":        strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":""`, 1),
		"non-numeric":  strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1.foo"`, 1),
		"trailing dot": strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1."`, 1),
		"three parts":  strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1.2.3"`, 1),
		"negative":     strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1.-1"`, 1),
		"plus sign":    strings.Replace(s, `"schema_version":"1.9"`, `"schema_version":"1.+2"`, 1),
		"garbage":      "{",
		"two values":   s + s,
		"too large":    s + strings.Repeat(" ", MaxReport),
	} {
		if _, err := Decode([]byte(doc)); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeSchemaVersions(t *testing.T) {
	// 1.0: no trust snapshot, no 1.2 observation fields.
	r10 := valid(t)
	r10.SchemaVersion, r10.TrustStore, r10.TrustStoreSHA256 = "1.0", "", ""
	r10.Checks[0].Completeness, r10.Checks[0].Observations, r10.Checks[0].EndpointCoverage = "", nil, ""
	d10, err := json.Marshal(r10)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(d10); err != nil || got.SchemaVersion != "1.0" {
		t.Errorf("1.0: got %q, %v", got.SchemaVersion, err)
	}

	// 1.1: trust snapshot required, no 1.2 observation fields.
	r11 := valid(t)
	r11.SchemaVersion = "1.1"
	r11.Checks[0].Completeness, r11.Checks[0].Observations, r11.Checks[0].EndpointCoverage = "", nil, ""
	d11, err := json.Marshal(r11)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(d11); err != nil || got.SchemaVersion != "1.1" {
		t.Errorf("1.1: got %q, %v", got.SchemaVersion, err)
	}

	// 1.2 to 1.8 are still read; 1.9 is written; a later minor is read as current.
	current, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9"} {
		doc := strings.Replace(string(current), `"schema_version":"1.9"`, `"schema_version":"`+v+`"`, 1)
		if got, err := Decode([]byte(doc)); err != nil || got.SchemaVersion != v {
			t.Errorf("%s: got %q, %v", v, got.SchemaVersion, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"schema_version":"1.0"}`))
	f.Add([]byte(`{"schema_version":"1.0","execution":"complete","outcome":"no_findings"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err == nil && r.Execution == "complete" && len(r.Checks) == 0 {
			t.Fatal("complete report without checks accepted")
		}
	})
}

func TestReportEnforcesPerCheckAndEvidenceLimits(t *testing.T) { // RESOURCE-LIMITS
	r := valid(t)
	r.Findings = nil
	for i := range MaxFindingsPerCheck + 1 {
		r.Findings = append(r.Findings, finding(t, "http.response", strings.Repeat("k", i+1)))
	}
	if err := r.Validate(); !errors.Is(err, ErrReport) {
		t.Errorf("per-check limit not enforced by the report: %v", err)
	}
}

// Evidence for heavy findings, about 40 KB per finding, built once.
var heavyEvidence []Evidence

// heavy returns a finding with it.
func heavy(t *testing.T, i int) Finding {
	t.Helper()
	in := input()
	in.CheckID, in.Key = "check"+strings.Repeat("x", i%100+1), strings.Repeat("y", i/100+1)
	for n := range 8 {
		if heavyEvidence != nil {
			break
		}
		e, err := NewEvidence("dns_record", map[string]string{"name": strings.Repeat("n", n+1), "value": strings.Repeat("v ", 5000)}, at)
		if err != nil {
			t.Fatal(err)
		}
		in.Evidence = append(in.Evidence, e)
	}
	if heavyEvidence == nil {
		heavyEvidence = in.Evidence
	}
	in.Evidence = heavyEvidence
	f, err := New(in)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestEmbeddedEvidenceTotalIsBounded(t *testing.T) {
	var c Collector
	var refused int
	for i := range 1000 {
		if err := c.Add(heavy(t, i)); errors.Is(err, ErrOmitted) {
			refused++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for _, f := range c.Findings() {
		for _, e := range f.Evidence {
			total += size(e.Data)
		}
	}
	if total > MaxEvidenceTotal || refused == 0 || c.Omitted().Findings != refused {
		t.Fatalf("total=%d refused=%d omitted=%+v", total, refused, c.Omitted())
	}
	r := valid(t)
	r.Findings, r.Checks = nil, nil
	for i := range 900 {
		f := heavy(t, i)
		r.Findings = append(r.Findings, f)
		r.Checks = append(r.Checks, Check{
			ID:               f.CheckID,
			Version:          "1",
			Target:           f.Asset.Name,
			State:            Warning,
			Completeness:     Complete,
			EndpointCoverage: Unverified,
			Observations:     []Observation{{ID: "one", Status: Observed}},
		})
	}
	r.Checks = dedupe(r.Checks)
	r.Coverage = Coverage{Status: "sufficient", Conclusive: len(r.Checks), Applicable: len(r.Checks), Ratio: 1}
	within := r
	within.Findings = r.Findings[:100]
	within.Checks = checksForFindings(r.Checks, within.Findings)
	within.Coverage = Coverage{Status: "sufficient", Conclusive: len(within.Checks), Applicable: len(within.Checks), Ratio: 1}
	if err := within.Validate(); err != nil {
		t.Fatalf("setup: the report must be valid below the limit: %v", err)
	}
	if err := r.Validate(); !errors.Is(err, ErrReport) {
		t.Errorf("report over the evidence total accepted: %v", err)
	}
}

func checksForFindings(checks []Check, found []Finding) []Check {
	have := map[string]bool{}
	for _, f := range found {
		have[f.CheckID+"\x00"+f.Asset.Name] = true
	}
	var out []Check
	for _, c := range checks {
		if have[c.ID+"\x00"+c.Target] {
			out = append(out, c)
		}
	}
	return out
}

func dedupe(in []Check) []Check {
	seen := map[string]bool{}
	var out []Check
	for _, c := range in {
		if !seen[c.ID+c.Target] {
			seen[c.ID+c.Target] = true
			out = append(out, c)
		}
	}
	return out
}

// A mutation-qualification and independent-review finding (M1E-B02-R2):
// Decode must fail closed when duplicateOrAliasedKey's own validation
// could not finish, not fall through to json.Unmarshal's silent "last
// write wins" on a duplicate key or map entry. This exercises the public
// Decode() API end to end, not just the internal scanner, with an input
// shallow and narrow enough to never trip the depth cap, so only the
// token budget is in play.
func TestDecodeFailsClosedOnValidationBudgetExhaustion(t *testing.T) {
	// Built from an otherwise fully valid, decodable report: if this
	// failed for some unrelated reason, the mutation this test exists to
	// catch -- Decode ignoring an aborted, incomplete scan -- would be
	// masked. Two earlier versions of this test hit exactly that trap:
	// one used a bare, schema-incomplete fragment (always rejected by
	// the schema-version check); the other padded Digests with
	// non-hex values (always rejected by Validate's digest-format
	// check, regardless of the mutation). An unknown top-level field is
	// used instead: duplicateOrAliasedKey still walks into it (forcing
	// the depth-cap abort, hence incomplete), but json.Unmarshal and
	// Validate both ignore a field the Report struct doesn't declare,
	// so nothing else in Decode can reject this document on its own.
	body, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	var nest strings.Builder
	for i := 0; i < maxWalkDepth+10; i++ {
		nest.WriteString(`[`)
	}
	for i := 0; i < maxWalkDepth+10; i++ {
		nest.WriteString(`]`)
	}
	data := strings.Replace(string(body), `{"schema_version"`, `{"_padding":`+nest.String()+`,"schema_version"`, 1)
	if _, err := Decode([]byte(data)); !errors.Is(err, ErrReport) {
		t.Fatalf("got %v, want ErrReport: a document whose duplicate-key scan could not finish must not be decoded", err)
	}
}

// End-to-end Decode() compatibility with the documented largest legitimate
// report (maxChecks checks, matching the qualification suite's resource
// -limit test): this must still pass now that maxWalkTokens is large
// enough to let its scan finish, not merely stay below MaxReport's byte
// cap (M1E-B02-R2).
func TestDecodeAcceptsMaximumSizedLegitimateReport(t *testing.T) {
	r := valid(t)
	r.Findings = nil
	r.Outcome = "no_findings"
	r.Checks = make([]Check, 0, maxChecks)
	var scope []Observation // the most each check may carry
	for i := range MaxObservations {
		scope = append(scope, Observation{ID: "192.0.2." + strconv.Itoa(i), Status: Observed})
	}
	for i := 0; i < maxChecks; i++ {
		r.Checks = append(r.Checks, Check{
			ID: "bulk.check", Version: "1",
			Target: "host" + strconv.Itoa(i) + ".example.com",
			State:  Pass, Mandatory: true, Completeness: Complete, EndpointCoverage: Unverified, Observations: scope,
		})
	}
	r.Coverage = Coverage{Status: "sufficient", Conclusive: maxChecks, Applicable: maxChecks, Ratio: 1}
	if err := r.Validate(); err != nil {
		t.Fatalf("setup: %v", err)
	}
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > MaxReport {
		t.Fatalf("test report is %d bytes, over MaxReport (%d) -- adjust the test, not the limit", len(body), MaxReport)
	}
	decoded, err := Decode(body)
	if err != nil {
		t.Fatalf("Decode of a %d-byte, %d-check legitimate report: %v", len(body), maxChecks, err)
	}
	if len(decoded.Checks) != maxChecks {
		t.Fatalf("got %d checks back, want %d", len(decoded.Checks), maxChecks)
	}
}

// The execution rule on its own: every other figure here is consistent.
func TestCompleteExecutionRefusesErrorsAndSkips(t *testing.T) {
	for _, c := range []Check{
		{ID: "extra", Version: "1", Target: "a.example", State: Error},
		{ID: "extra", Version: "1", Target: "a.example", State: Skipped, Reason: "window closed"},
	} {
		r := valid(t)
		r.Checks = append(r.Checks, c)
		r.Coverage = Coverage{Status: "insufficient", Conclusive: 1, Applicable: 2, Ratio: 0.5}
		r.Execution = "incomplete"
		if err := r.Validate(); err != nil {
			t.Fatalf("setup: %v", err)
		}
		r.Execution = "complete"
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("complete with %s: %v", c.State, err)
		}
	}
}

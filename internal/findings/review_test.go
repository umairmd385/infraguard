package findings

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

// IG-R2-01: omission counts must not overflow into "nothing was omitted".
func TestOmissionsAtMaxIntAreNeverCompleteOrClean(t *testing.T) {
	for _, o := range []Omitted{{Findings: math.MaxInt, Evidence: math.MaxInt}, {Findings: math.MaxInt, Evidence: 1}, {Findings: 1, Evidence: math.MaxInt}, {Findings: math.MaxInt}, {Evidence: math.MaxInt}} {
		for _, outcome := range []string{"undetermined", "no_findings"} {
			r := valid(t)
			r.Findings, r.Checks[0].State, r.Omitted, r.Outcome = nil, Pass, o, outcome
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Validate(); !errors.Is(err, ErrReport) {
				t.Errorf("Validate %v complete/%s: %v", o, outcome, err)
			}
			if _, err := Decode(data); !errors.Is(err, ErrReport) {
				t.Errorf("Decode %v complete/%s: %v", o, outcome, err)
			}
		}
		r := valid(t)
		r.Findings, r.Checks[0].State, r.Omitted, r.Outcome, r.Execution = nil, Pass, o, "no_findings", "incomplete"
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("Validate %v incomplete/no_findings: %v", o, err)
		}
	}
}

// edit replaces the first occurrence and insists there was one.
func edit(t *testing.T, s, old, new string) []byte {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("fixture lacks %q", old)
	}
	return []byte(strings.Replace(s, old, new, 1))
}

// IG-R2-02: a key the decoder folds onto a field is an alias of that field.
func TestDecodeRefusesUnicodeFoldedAliases(t *testing.T) {
	body, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	// Setup: the decoder really does treat U+017F as "s".
	var probe Report
	if err := json.Unmarshal([]byte(`{"check`+"ſ"+`":[{"id":"x"}]}`), &probe); err != nil || len(probe.Checks) != 1 {
		t.Fatalf("setup: decoder did not fold: %v %v", probe.Checks, err)
	}
	for name, doc := range map[string][]byte{
		"long s":         edit(t, s, `"checks":`, `"check`+"ſ"+`":[],"checks":`),
		"escaped long s": edit(t, s, `"checks":`, `"checkſ":[],"checks":`),
		"nested":         edit(t, s, `"status":`, `"`+"ſ"+`tatus":"insufficient","status":`),
		"nested escaped": edit(t, s, `"status":`, `"ſtatus":"insufficient","status":`),
		"in an array":    edit(t, s, `"state":`, `"ſtate":"pass","state":`),
		"kelvin":         edit(t, s, `"stable_key":`, `"stable_Key":"x","stable_key":`),
		"escaped ascii":  edit(t, s, `"status":`, `"Status":"insufficient","status":`),
	} {
		if _, err := Decode(doc); !errors.Is(err, ErrReport) {
			t.Errorf("%s: got %v, want ErrReport", name, err)
		}
	}
	// Free-form map keys stay exact.
	digest := valid(t).Digests["config"]
	doc := edit(t, s, `"config":`, `"s":"`+digest+`","ſ":"`+digest+`","config":`)
	if _, err := Decode(doc); err != nil {
		t.Errorf("folded map keys wrongly rejected: %v", err)
	}
}

// IG-R2-03: an oversized document is refused before any of it is scanned.
func TestDecodeChecksSizeBeforeScanning(t *testing.T) {
	body, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	data := append(body, strings.Repeat(" ", MaxReport)...)
	var got error
	if n := testing.AllocsPerRun(1, func() { _, got = Decode(data) }); n > 2 || !errors.Is(got, ErrReport) {
		t.Fatalf("err=%v after %v allocations: the document was scanned", got, n)
	}
}

// IG-R2-03: a scan stopped by a token error has not established anything.
func TestScanTokenErrorIsIncompleteAndRefused(t *testing.T) {
	rt := reflect.TypeOf(Report{})
	for _, doc := range []string{"", "{", `{"a":`, `{"a":1`, "[", "[1", `{"a" 1}`, `{"_x":1e400}`} {
		if _, incomplete := duplicateOrAliasedKey([]byte(doc), rt); !incomplete {
			t.Errorf("%q: scan claimed to be complete", doc)
		}
	}
	// json.Unmarshal skips an unknown field holding a number the tokenizer
	// cannot represent, so only the scan can refuse this one.
	body, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	doc := edit(t, string(body), `"run_id":`, `"_x":1e400,"run_id":`)
	if _, err := Decode(doc); !errors.Is(err, ErrReport) {
		t.Fatalf("got %v, want ErrReport", err)
	}
}

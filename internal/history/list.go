package history

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/store"
)

var runDirRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// RunRecord describes one run directory under a reports root.
// Unverified or tampered directories have Published=false and Reason populated.
type RunRecord struct {
	RunID     string            `json:"run_id"`
	Published bool              `json:"published"`
	Reason    string            `json:"reason,omitempty"`
	Digest    string            `json:"digest,omitempty"`
	Activity  string            `json:"activity,omitempty"`
	Network   string            `json:"network,omitempty"`
	Start     time.Time         `json:"start,omitempty"`
	End       time.Time         `json:"end,omitempty"`
	Execution string            `json:"execution,omitempty"`
	Outcome   string            `json:"outcome,omitempty"`
	Coverage  findings.Coverage `json:"coverage,omitempty"`
	Findings  int               `json:"findings,omitempty"`
}

// List inspects every run directory inside root via store.Inspect using a safely
// held directory descriptor and returns records sorted chronologically.
func List(root string, keys ...[]byte) ([]RunRecord, error) {
	var key []byte
	if len(keys) > 0 {
		key = keys[0]
	}
	names, err := safefile.ListSubdirs(root)
	if err != nil {
		return nil, err
	}

	var out []RunRecord
	for _, name := range names {
		if !runDirRe.MatchString(name) {
			continue
		}
		res, ierr := store.InspectWithKey(root, name, key)
		rec := RunRecord{RunID: name, Published: res.Published, Reason: res.Reason, Digest: res.Digest}
		if ierr != nil {
			rec.Published = false
			rec.Reason = ierr.Error()
		} else if res.Published && res.Report != nil {
			r := res.Report
			rec.Activity = r.Activity
			rec.Network = r.Network
			rec.Start = r.Start
			rec.End = r.End
			rec.Execution = r.Execution
			rec.Outcome = r.Outcome
			rec.Coverage = r.Coverage
			rec.Findings = len(r.Findings)
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b RunRecord) int {
		return cmp.Or(
			a.Start.Compare(b.Start),
			cmp.Compare(a.RunID, b.RunID),
		)
	})
	return out, nil
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// RenderHistoryText writes a concise, terminal-safe tabular timeline of inspected run directories.
func RenderHistoryText(w io.Writer, records []RunRecord) error {
	clean := func(s string) string { return output.Clean(output.Redact(s)) }
	var b strings.Builder
	fmt.Fprintf(&b, "runs: %d\n", len(records))
	for _, r := range records {
		if !r.Published {
			fmt.Fprintf(&b, "%s  UNVERIFIED  reason=%s\n", r.RunID, clean(r.Reason))
			continue
		}
		fmt.Fprintf(&b, "%s  %s  %s/%s  exec=%s  outcome=%s  coverage=%s  findings=%d  digest=%s\n",
			r.RunID, r.Start.UTC().Format(time.RFC3339), clean(r.Activity), clean(r.Network), r.Execution, r.Outcome, r.Coverage.Status, r.Findings, shortDigest(r.Digest))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// RenderHistoryJSON writes verified/unverified run records as JSON.
func RenderHistoryJSON(w io.Writer, records []RunRecord) error {
	raw, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
	"github.com/umairmd385/infraguard/internal/scan"
)

// quickReport builds the report of one judged snapshot and the summary it
// states. No run stands behind it: engine.Assemble needs one.
func quickReport(r scan.Result, toolVersion, platform string, start, end time.Time, failOn string) (findings.Report, engine.Summary) {
	s := engine.Summarise(engine.Results{
		Checks: r.Checks, Findings: r.Findings, Omitted: r.Omitted, Internal: r.Internal,
		MinRatio: scanMinRatio,
	})
	activity, network := "host", "local"
	switch r.Kind {
	case scan.K8s:
		activity, network = "kubernetes", "cluster"
	case scan.AWS:
		activity, network = "cloud", "provider"
	}
	var id [16]byte
	rand.Read(id[:]) // never fails: it ends the process instead
	// As publishing a run does: a reason is free text.
	checks := slices.Clone(r.Checks)
	for i := range checks {
		checks[i].Reason = output.Redact(output.Clean(checks[i].Reason))
	}
	// Wall clock times, which are what is written; it may have been set back.
	start, end = start.Round(0).UTC(), end.Round(0).UTC()
	if end.Before(start) {
		end = start
	}
	return findings.Report{
		SchemaVersion: findings.SchemaVersion,
		QuickScan:     true,
		ToolVersion:   toolVersion,
		RunID:         hex.EncodeToString(id[:]),
		Activity:      activity,
		Network:       network,
		Modules:       r.Modules,
		Digests:       map[string]string{"snapshot": r.SnapshotSHA256},
		Policy:        findings.Policy{FailOn: failOn, FailOnMinConfidence: "medium", MinConclusiveRatio: scanMinRatio},
		Platform:      platform,
		Start:         start,
		End:           end,
		Execution:     s.Execution,
		Outcome:       s.Outcome,
		Coverage:      s.Coverage,
		Omitted:       r.Omitted,
		Checks:        checks,
		Findings:      r.Findings,
	}, s
}

// saveScan saves one report under dir and says where, or why not.
func saveScan(dir string, r scan.Result, rep findings.Report, out, diag *output.Sink) bool {
	// The target is scan.Name's or an account ID, so it is safe in a file name.
	paths, err := saveReport(dir, string(r.Kind)+"-"+r.Target, rep)
	for _, p := range paths {
		out.Line("saved %s", p)
	}
	if err != nil {
		diag.Line("cannot save the report: %s", err)
	}
	return err == nil
}

// saveReport writes rep as JSON, HTML and SARIF to new files named after prefix
// and the start of the scan, and returns those it wrote. It works on any
// filesystem: nothing later trusts these files.
func saveReport(dir, prefix string, rep findings.Report) (paths []string, err error) {
	render := []struct {
		ext   string
		write func(io.Writer) error
	}{
		{".json", func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}},
		{".html", func(w io.Writer) error { return htmlreport.RenderHTML(w, rep) }},
		{".sarif", func(w io.Writer) error { return htmlreport.RenderSARIF(w, rep) }},
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := prefix + "-" + rep.Start.UTC().Format("20060102T150405Z")
	for _, f := range render {
		var body bytes.Buffer
		if err := f.write(&body); err != nil {
			return paths, err
		}
		path := filepath.Join(dir, name+f.ext)
		if err := writeNewFile(path, body.Bytes()); err != nil {
			return paths, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// writeNewFile creates path, mode 0600, and never replaces anything. A file it
// could not finish is removed.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

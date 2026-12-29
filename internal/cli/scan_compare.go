package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/history"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/scan"
)

// maxCompared is how many findings of one kind of change a scan lists.
const maxCompared = 10

// lastSaved is the newest report saveReport wrote under dir with this prefix, or
// "" if there is none. The UTC time in a name sorts as text.
func lastSaved(dir, prefix string) (string, error) {
	entries, err := os.ReadDir(dir) // sorted by name
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// Exact, so that the reports of "prod" are not taken for those of "prod-eu".
	name := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-\d{8}T\d{6}Z\.json$`)
	last := ""
	for _, e := range entries {
		if name.MatchString(e.Name()) {
			last = filepath.Join(dir, e.Name())
		}
	}
	return last, nil
}

// compareScan says what changed since the last report of this target saved in
// dir. It is information only: the exit status stays that of this scan.
func compareScan(dir string, r scan.Result, rep findings.Report, out *output.Sink) {
	cannot := func(err error) { out.Line("NOT COMPARED  with the last run: %s", err) }
	path, err := lastSaved(dir, string(r.Kind)+"-"+r.Target)
	if err != nil {
		cannot(err)
		return
	}
	if path == "" {
		out.Line("No earlier %s report for %s in %s: nothing to compare with yet.", r.Kind, r.Target, dir)
		return
	}
	raw, err := safefile.Read(path, findings.MaxReport)
	if err != nil {
		cannot(fmt.Errorf("%w (a report is read only where others cannot write: chmod go-w fixes it)", err))
		return
	}
	previous, err := findings.Decode(raw)
	if err != nil {
		cannot(err)
		return
	}
	c, err := history.Compare(previous, rep)
	if err != nil {
		cannot(err)
		return
	}
	out.Line("Compared with the last run (%s, a saved file that is not verified): %d new · %d fixed · %d unchanged · %d could not be checked",
		previous.Start.UTC().Format(time.RFC3339), c.Summary.New, c.Summary.Fixed, c.Summary.Persistent, c.Summary.Indeterminate)
	line := func(label, severity, title, note string) {
		out.Line("%-8s %-8s  %s%s", label, strings.ToUpper(severity), output.Redact(output.Clean(title)), note)
	}
	more := func(label string, n int) {
		if n > maxCompared {
			out.Line("%-8s +%d more (diff lists them all)", label, n-maxCompared)
		}
	}
	for _, f := range c.New[:min(len(c.New), maxCompared)] {
		line("NEW", f.Severity, f.Title, "")
	}
	more("NEW", len(c.New))
	for _, f := range c.Fixed[:min(len(c.Fixed), maxCompared)] {
		line("FIXED", f.Severity, f.Title, "")
	}
	more("FIXED", len(c.Fixed))
	for _, f := range c.Indeterminate[:min(len(c.Indeterminate), maxCompared)] {
		line("UNKNOWN", f.Finding.Severity, f.Finding.Title, " ("+f.Reason+")")
	}
	more("UNKNOWN", len(c.Indeterminate))
}

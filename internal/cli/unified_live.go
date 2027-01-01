package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/assessment"
	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/store"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

type livePlan struct {
	Version       int              `json:"version"`
	LocalManifest string           `json:"local_manifest,omitempty"`
	Policy        string           `json:"policy,omitempty"`
	Sources       []livePlanSource `json:"sources"`
}
type livePlanSource struct {
	ID           string   `json:"id"`
	Config       string   `json:"config"`
	PreviousRuns []string `json:"previous_runs,omitempty"`
}
type liveRun struct {
	run *authz.Run
}

var liveID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func liveDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func unchangedLivePlan(path, expected string) bool {
	raw, err := safefile.Read(path, 64<<10)
	if err != nil {
		return false
	}
	defer clear(raw)
	return liveDigest(raw) == expected
}

func planRelative(base, name string) (string, bool) {
	if name == "" || !filepath.IsLocal(name) || filepath.Clean(name) != name {
		return "", false
	}
	return filepath.Join(base, name), true
}

func loadLivePlan(path string) (livePlan, string, string, error) {
	abs, err := safefile.Absolute(path)
	if err != nil {
		return livePlan{}, "", "", protection.ErrVault
	}
	raw, err := safefile.Read(abs, 64<<10)
	if err != nil {
		return livePlan{}, "", "", err
	}
	defer clear(raw)
	var p livePlan
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !strictjson.Valid(raw) || d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF ||
		p.Version != 1 || len(p.Sources) == 0 || len(p.Sources) > 8 {
		return livePlan{}, "", "", assessment.ErrManifest
	}
	base := filepath.Dir(abs)
	seen := map[string]bool{}
	historyCount := 0
	for _, s := range p.Sources {
		_, ok := planRelative(base, s.Config)
		if !ok || !liveID.MatchString(s.ID) || output.Redact(s.ID) != s.ID || seen[s.ID] {
			return livePlan{}, "", "", assessment.ErrManifest
		}
		seen[s.ID] = true
		prior := map[string]bool{}
		for _, id := range s.PreviousRuns {
			historyCount++
			if historyCount > 4 || !runFolder.MatchString(id) || prior[id] {
				return livePlan{}, "", "", assessment.ErrManifest
			}
			prior[id] = true
		}
	}
	if p.LocalManifest != "" {
		if _, ok := planRelative(base, p.LocalManifest); !ok {
			return livePlan{}, "", "", assessment.ErrManifest
		}
	}
	if p.Policy != "" {
		if _, ok := planRelative(base, p.Policy); !ok {
			return livePlan{}, "", "", assessment.ErrManifest
		}
	}
	return p, base, liveDigest(raw), nil
}

// readHistory accepts only publications in the current run's configured store.
// Local ledger integrity does not establish an independently anchored identity.
func readHistory(run *authz.Run, source assessment.PublishedSource, ids []string) ([]assessment.HistoricalPublication, bool) {
	if len(ids) == 0 {
		return nil, true
	}
	settings := run.Settings()
	var keys [][]byte
	if settings.Reporting.KeyVault != "" {
		var err error
		keys, err = protection.VaultKeys(settings.Reporting.KeyVault)
		if err != nil {
			return nil, false
		}
	} else {
		key, ok := run.EncryptionKey()
		if !ok {
			return nil, false
		}
		keys = append(keys, key)
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	var history []assessment.HistoricalPublication
	for _, id := range ids {
		pub, err := store.InspectWithKeys(settings.Reporting.OutputDirectory, id, keys...)
		if err != nil || !pub.Published || pub.Report == nil {
			return nil, false
		}
		// Confidential histories must themselves be sealed. A locally
		// consistent plaintext ledger cannot establish this property.
		if !sealedHistory(pub.ReportRaw, keys...) {
			clear(pub.ReportRaw)
			clear(pub.LedgerRaw)
			return nil, false
		}
		clear(pub.ReportRaw)
		clear(pub.LedgerRaw)
		pub.ReportRaw = nil
		pub.LedgerRaw = nil
		rep := pub.Report
		if rep.Activity != run.Activity() || rep.Network != run.Network() || !slices.Equal(rep.Modules, run.Modules()) ||
			rep.End.IsZero() || rep.End.After(time.Now().Add(5*time.Minute)) {
			return nil, false
		}
		for k, v := range run.Digests() {
			if rep.Digests[k] != v {
				return nil, false
			}
		}
		if len(rep.Checks) == 0 {
			return nil, false
		}
		for _, c := range rep.Checks {
			if c.Target != source.Target {
				return nil, false
			}
		}
		history = append(history, assessment.HistoricalPublication{Source: source, Publication: pub})
	}
	return history, true
}

// Publication integrity is checked by the store. This additionally requires
// the confidential envelope promised by the current source configuration.
func sealedHistory(raw []byte, keys ...[]byte) bool {
	_, err := protection.SelectStoredKey(raw, keys...)
	return err == nil
}

// liveScope accepts only existing guarded collection paths. Each config is
// opened independently and must bind a single target. No legacy collector is used.
func liveScope(id string, run *authz.Run) (assessment.PublishedSource, bool) {
	if run == nil || run.Check() != nil {
		return assessment.PublishedSource{}, false
	}
	settings := run.Settings()
	if !settings.Reporting.Confidential {
		return assessment.PublishedSource{}, false
	}
	kind, target := "", ""
	switch run.Activity() {
	case "baseline":
		if run.Network() != "private" || len(run.Domains()) != 1 || len(run.CIDRs()) != 0 {
			return assessment.PublishedSource{}, false
		}
		kind, target = "infrastructure-report", run.Domains()[0]
	case "cloud":
		if len(run.Accounts()) != 1 || settings.Infra.AWSConnectionFile == "" || settings.Infra.SnapshotFile != "" {
			return assessment.PublishedSource{}, false
		}
		if _, ok := run.AWSBinding(); !ok {
			return assessment.PublishedSource{}, false
		}
		kind, target = "aws", run.Accounts()[0]
	case "kubernetes":
		if len(run.Clusters()) != 1 || settings.Infra.KubernetesConnectionFile == "" || settings.Infra.SnapshotFile != "" {
			return assessment.PublishedSource{}, false
		}
		if _, ok := run.KubernetesBinding(); !ok {
			return assessment.PublishedSource{}, false
		}
		kind, target = "kubernetes", run.Clusters()[0]
	case "host":
		// Host assessment currently consumes a local snapshot only.
		if len(run.Hosts()) != 1 || settings.Infra.SnapshotFile == "" ||
			settings.Infra.AWSConnectionFile != "" || settings.Infra.KubernetesConnectionFile != "" {
			return assessment.PublishedSource{}, false
		}
		kind, target = "host", run.Hosts()[0]
	default:
		return assessment.PublishedSource{}, false
	}
	if kind != "host" {
		_, expiry := run.NotAfter()
		if run.GrantID() == "" || !expiry {
			return assessment.PublishedSource{}, false
		}
	}
	if !liveID.MatchString(target) || output.Redact(target) != target {
		return assessment.PublishedSource{}, false
	}
	// Digests include the loaded configuration and authorization inputs. A
	// changed grant or config conservatively changes comparison scope.
	b, _ := json.Marshal(struct {
		Activity, Network, Target string
		Modules                   []string
		Digests                   map[string]string
	}{
		run.Activity(), run.Network(), target, run.Modules(), run.Digests()})
	isolation := run.ConnectionIsolation()
	if isolation == "" {
		isolation = "application_guarded"
	}
	if kind == "host" {
		isolation = "local_snapshot"
	}
	return assessment.PublishedSource{ID: id, Kind: kind, Target: target, ScopeSHA256: liveDigest(b), Isolation: isolation}, true
}

func runUnifiedLive(f offlineFlags, env Env, out, diag *output.Sink) int {
	if platform.Supported(env.System.GOOS, env.System.GOARCH) != nil {
		diag.Line("assess: live orchestration requires a supported Linux host")
		return ExitUnmet
	}
	if _, ok := separateVaultOutput(f.sealVault, f.out); !ok {
		diag.Line("assess: encrypted output must be outside the vault")
		return ExitInvalid
	}
	selection, err := protection.SelectVault(f.sealVault)
	if err != nil {
		diag.Line("assess: cannot select output vault")
		return ExitInvalid
	}
	clear(selection.Key)
	p, base, planHash, err := loadLivePlan(f.livePlan)
	if err != nil {
		diag.Line("assess: invalid live plan")
		return ExitInvalid
	}
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// A changed selection file revokes the orchestration context. Each guarded
	// run independently watches its own authorization inputs as well.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !unchangedLivePlan(f.livePlan, planHash) {
					cancel()
					return
				}
			}
		}
	}()
	var local *assessment.Result
	var policy *assessment.PreparedPolicy
	if p.Policy != "" {
		policy, err = assessment.PreparePolicy(base, p.Policy, time.Now().UTC())
		if err != nil {
			diag.Line("assess: invalid unified policy")
			return ExitInvalid
		}
	}
	if p.LocalManifest != "" {
		path, _ := planRelative(base, p.LocalManifest)
		r, e := assessment.LoadContext(ctx, path, time.Now().UTC(), 2)
		if e != nil || r.Policy != nil {
			diag.Line("assess: invalid local manifest or unsupported live policy")
			return ExitInvalid
		}
		local = &r
	}
	var runs []liveRun
	var history []assessment.HistoricalPublication
	defer func() {
		for _, r := range runs {
			r.run.Cancel()
		}
	}()
	var pubs []assessment.PublishedSource
	for _, src := range p.Sources {
		path, _ := planRelative(base, src.Config)
		run, e := env.Open(ctx, path, env.Clock)
		if e != nil {
			diag.Line("assess: authorization refused before collection")
			return ExitUnauthorized
		}
		runs = append(runs, liveRun{run: run})
		scope, ok := liveScope(src.ID, run)
		if !ok {
			diag.Line("assess: scope, grant, binding or confidential storage unavailable")
			return ExitUnauthorized
		}
		pubs = append(pubs, scope)
		prior, ok := readHistory(run, scope, src.PreviousRuns)
		if !ok {
			diag.Line("assess: historical publication or scope does not verify")
			return ExitUnauthorized
		}
		history = append(history, prior...)
	}
	// Validate combined source identities and budgets before any collection.
	if _, err = assessment.MergePublished(planHash, local, pubs); err != nil {
		diag.Line("assess: incompatible combined sources")
		return ExitInvalid
	}
	for _, r := range runs {
		if r.run.Check() != nil {
			diag.Line("assess: authorization changed before collection")
			return ExitUnauthorized
		}
	}
	for _, r := range runs {
		go r.run.Watch()
	}
	discard := output.New(io.Discard)
	for i, r := range runs {
		valid := ctx.Err() == nil
		valid = valid && unchangedLivePlan(f.livePlan, planHash)
		for _, other := range runs {
			if other.run.Check() != nil {
				valid = false
			}
		}
		if !valid {
			break
		}
		audit(r.run, r.run.Exceptions(), env, discard, discard, func(pub store.Result) {
			// Results arriving after revocation are discarded.
			if r.run.Check() == nil && ctx.Err() == nil {
				pubs[i].Publication = pub
			}
		})
	}
	if ctx.Err() != nil || !unchangedLivePlan(f.livePlan, planHash) {
		for i := range pubs {
			pubs[i].Publication = store.Result{}
		}
	}
	result, err := assessment.MergePublished(planHash, local, pubs)
	if err != nil {
		diag.Line("assess: cannot aggregate publications")
		return ExitInternal
	}
	policy.Apply(&result, time.Now().UTC())
	if err = assessment.ApplyHistory(&result, pubs, history); err != nil {
		diag.Line("assess: lifecycle history exceeds limits or is invalid")
		return ExitInternal
	}
	err = writeSealedAssessment(f.sealVault, f.out, func(w io.Writer) error { return assessment.Render(w, "json", result) })
	if err != nil {
		diag.Line("assess: encrypted output publication failed")
		return ExitInternal
	}
	out.Line("assess: encrypted assessment written; status %s", result.Status)
	if result.Policy != nil && len(result.Policy.Violations) > 0 {
		return engine.ExitFindings
	}
	if result.Status != "complete" || result.Policy != nil && !result.Policy.CoverageMet {
		return engine.ExitIncomplete
	}
	if result.Policy == nil && result.HasFindings() {
		return engine.ExitFindings
	}
	return ExitOK
}

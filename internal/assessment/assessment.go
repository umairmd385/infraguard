// Package assessment combines explicitly selected evidence sources.
// Live collection is performed by the separately authorized CLI audit adapter.
// Source files are never executed.
package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/cloudposture"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/intelligence"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

const (
	maxManifest = 64 << 10
	maxSnapshot = 4 << 20
	maxSources  = 8
	maxFindings = 10000
	maxAge      = 24 * time.Hour
)

var ErrManifest = errors.New("invalid or unsupported assessment manifest")
var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Manifest selects local inputs. Paths are relative to the manifest directory.
// Targets bind snapshots to the explicitly named asset.
type Manifest struct {
	Version             int        `json:"version"`
	Profile             string     `json:"profile"`
	Sources             []Source   `json:"sources"`
	Advisories          string     `json:"advisories,omitempty"`
	AdvisorySHA256      string     `json:"advisories_sha256,omitempty"`
	AdvisoriesNotBefore *time.Time `json:"advisories_not_before,omitempty"`
	Policy              string     `json:"policy,omitempty"`
}

type Source struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Target string `json:"target,omitempty"`
}

// SourceResult retains unknown and partial checks alongside findings.
type SourceResult struct {
	Provenance           string `json:"provenance,omitempty"`
	Isolation            string `json:"isolation,omitempty"`
	PublicationSHA256    string `json:"publication_sha256,omitempty"`
	RunID                string `json:"run_id,omitempty"`
	inventory            []intelligence.Asset
	links                []intelligence.Link
	ScopeSHA256          string                 `json:"scope_sha256"`
	ID                   string                 `json:"id"`
	Kind                 string                 `json:"kind"`
	Target               string                 `json:"target,omitempty"`
	SHA256               string                 `json:"sha256,omitempty"`
	Status               string                 `json:"status"`
	Reason               string                 `json:"reason,omitempty"`
	Checks               []findings.Check       `json:"checks,omitempty"`
	Findings             []findings.Finding     `json:"findings,omitempty"`
	FileFindings         []offline.Finding      `json:"file_findings,omitempty"`
	FileEvidence         []offline.FileEvidence `json:"file_evidence,omitempty"`
	SBOMs                []offline.Inventory    `json:"sboms,omitempty"`
	FileCoverage         *offline.Coverage      `json:"file_coverage,omitempty"`
	CloudChecks          []cloudposture.Check   `json:"cloud_checks,omitempty"`
	CloudResources       int                    `json:"cloud_resources,omitempty"`
	UnsupportedResources int                    `json:"unsupported_resources,omitempty"`
	OmittedChecks        int                    `json:"omitted_checks,omitempty"`
	OmittedFindings      int                    `json:"omitted_findings,omitempty"`
}

type Result struct {
	Lifecycle      []LifecycleRecord   `json:"lifecycle,omitempty"`
	Comparison     *Comparison         `json:"comparison,omitempty"`
	Version        int                 `json:"version"`
	Profile        string              `json:"profile"`
	ManifestSHA256 string              `json:"manifest_sha256"`
	Status         string              `json:"status"`
	Sources        []SourceResult      `json:"sources"`
	Intelligence   intelligence.Result `json:"intelligence"`
	Policy         *Decision           `json:"policy,omitempty"`
}

var profiles = map[string][]string{
	"infrastructure": {"aws", "aws-posture", "azure", "gcp", "kubernetes", "host", "infrastructure-report"},
	"cloud":          {"aws", "aws-posture", "azure", "gcp"},
	"kubernetes":     {"kubernetes"},
	"application":    {"files"},
	"iac":            {"files"},
	"supply-chain":   {"files"},
	"offline":        {"files", "aws", "aws-posture", "azure", "gcp", "kubernetes", "host", "infrastructure-report"},
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func local(path string) bool {
	return path != "" && filepath.IsLocal(path) && filepath.Clean(path) == path
}

// Load reads a bounded manifest and assesses only its selected local sources.
// A missing, stale or invalid source remains visible as incomplete.
func Load(path string, now time.Time) (Result, error) {
	return LoadContext(context.Background(), path, now, 2)
}

// LoadContext processes explicitly selected sources with at most four workers.
func LoadContext(ctx context.Context, path string, now time.Time, workers int) (Result, error) {
	if workers < 1 || workers > 4 {
		return Result{}, ErrManifest
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return Result{}, ErrManifest
	}
	base := filepath.Dir(absolute)
	fd, err := safefile.OpenDir(base)
	if err != nil {
		return Result{}, ErrManifest
	}
	held := os.NewFile(uintptr(fd), "assessment-directory")
	if held == nil {
		return Result{}, ErrManifest
	}
	defer held.Close()
	raw, err := safefile.ReadAt(fd, filepath.Base(absolute), maxManifest)
	if err != nil {
		return Result{}, ErrManifest
	}
	defer clear(raw)
	if !strictjson.Valid(raw) {
		return Result{}, ErrManifest
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m.Version != 1 ||
		len(m.Sources) == 0 || len(m.Sources) > maxSources || len(profiles[m.Profile]) == 0 {
		return Result{}, ErrManifest
	}
	ids := map[string]bool{}
	for _, s := range m.Sources {
		if !identifier.MatchString(s.ID) || output.Redact(s.ID) != s.ID || ids[s.ID] || !local(s.Path) ||
			!slices.Contains(profiles[m.Profile], s.Kind) ||
			(s.Kind != "files" && (!identifier.MatchString(s.Target) || output.Redact(s.Target) != s.Target)) ||
			(s.Kind == "files" && s.Target != "") {
			return Result{}, ErrManifest
		}
		ids[s.ID] = true
	}
	if (m.Advisories == "") != (m.AdvisorySHA256 == "") || m.Advisories != "" && !local(m.Advisories) ||
		m.AdvisoriesNotBefore != nil && (m.Advisories == "" || m.AdvisoriesNotBefore.After(now)) {
		return Result{}, ErrManifest
	}
	var policy effectivePolicy
	if m.Policy != "" {
		policy, err = loadPolicy(base, m.Policy, now)
		if err != nil {
			return Result{}, ErrManifest
		}
	}
	var db *offline.Database
	if m.Advisories != "" {
		advisory, readErr := safefile.Read(filepath.Join(base, m.Advisories), 8<<20)
		if readErr != nil {
			return Result{}, ErrManifest
		}
		db, err = offline.ParseDatabase(advisory, m.AdvisorySHA256, now)
		clear(advisory)
		if err != nil || m.AdvisoriesNotBefore != nil && db.GeneratedAt.Before(*m.AdvisoriesNotBefore) {
			return Result{}, ErrManifest
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return Result{}, ErrManifest
	}
	defer root.Close()
	heldInfo, e1 := held.Stat()
	rootInfo, e2 := root.Stat(".")
	if e1 != nil || e2 != nil || !os.SameFile(heldInfo, rootInfo) {
		return Result{}, ErrManifest
	}
	result := Result{Version: 1, Profile: m.Profile, ManifestSHA256: digest(raw), Status: "complete", Sources: []SourceResult{}}
	results := make([]SourceResult, len(m.Sources))
	jobs := make(chan int, len(m.Sources))
	for i := range m.Sources {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(workers, len(m.Sources)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				results[i] = assessSource(ctx, root, base, m.Sources[i], m.Profile, db, now)
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	count := 0
	for _, r := range results {
		remaining := maxFindings - count
		if len(r.Findings)+len(r.FileFindings) > remaining {
			r.OmittedFindings = len(r.Findings) + len(r.FileFindings) - remaining
			if len(r.Findings) > remaining {
				r.Findings = r.Findings[:remaining]
			}
			r.FileFindings = r.FileFindings[:min(len(r.FileFindings), remaining-len(r.Findings))]
			r.Status, r.Reason = "incomplete", "finding_limit"
		}
		count += len(r.Findings) + len(r.FileFindings)
		if r.Status != "complete" {
			result.Status = "incomplete"
		}
		result.Sources = append(result.Sources, r)
	}
	slices.SortFunc(result.Sources, func(a, b SourceResult) int { return strings.Compare(a.ID, b.ID) })
	entries, truncated := evidenceEntries(result.Sources)
	if truncated {
		result.Status = "incomplete"
	}
	var assets []intelligence.Asset
	var links []intelligence.Link
	for _, source := range result.Sources {
		assets = append(assets, source.inventory...)
		links = append(links, source.links...)
	}
	if len(assets) > intelligence.MaxAssets || len(links) > intelligence.MaxLinks {
		result.Status = "incomplete"
	}
	if m.Policy != "" {
		decision := policy.decide(entries, result.Sources, result.Status != "complete", now)
		result.Policy = &decision
	}
	result.Intelligence = intelligence.BuildWithLinks(entries, assets, links)
	if result.Intelligence.Truncated {
		result.Status = "incomplete"
	}
	result.Intelligence.Truncated = result.Intelligence.Truncated || truncated
	return result, nil
}

func assessSource(ctx context.Context, root *os.Root, base string, s Source, profile string, db *offline.Database, now time.Time) SourceResult {
	r := SourceResult{ID: s.ID, Kind: s.Kind, Target: s.Target, ScopeSHA256: digest([]byte(s.Path)), Status: "incomplete"}
	if s.Kind == "files" {
		files, e := offline.AssessInRootContext(ctx, root, s.Path, db)
		if e != nil {
			r.Reason = "source_unreadable"
		} else {
			r.FileCoverage = &files.Coverage
			r.FileEvidence = files.Evidence
			r.SBOMs = files.SBOMs
			inventory, _ := json.Marshal(files.Evidence)
			r.SHA256 = digest(inventory)
			for _, f := range files.Evidence {
				r.inventory = append(r.inventory, intelligence.Asset{Source: s.ID, Resource: f.Path, Kind: "file", Evidence: "sha256:" + f.SHA256})
			}
			hashes := map[string]string{}
			for _, f := range files.Evidence {
				hashes[f.Path] = f.SHA256
			}
			for _, bom := range files.SBOMs {
				refs := make([]string, len(bom.Components))
				evidence := "sha256:" + hashes[bom.Path]
				for i, c := range bom.Components {
					if len(r.inventory) > intelligence.MaxAssets {
						r.Reason = "inventory_limit"
						break
					}
					ref := fmt.Sprintf("%s#component-%d:%s", bom.Path, i, c.Name)
					refs[i] = ref
					r.inventory = append(r.inventory, intelligence.Asset{Source: s.ID, Resource: ref, Kind: "package", Evidence: evidence})
				}
				for _, edge := range bom.Relationships {
					if len(r.links) > intelligence.MaxLinks {
						r.Reason = "relationship_limit"
						break
					}
					if edge.From < 0 || edge.To < 0 || edge.From >= len(refs) || edge.To >= len(refs) || refs[edge.From] == "" || refs[edge.To] == "" {
						r.Reason = "relationship_incomplete"
						continue
					}
					r.links = append(r.links, intelligence.Link{Source: s.ID, From: refs[edge.From], To: refs[edge.To], Relation: "depends_on", Evidence: evidence})
				}
			}
			r.FileFindings = files.Findings
			relevant := files.Files > 0
			switch profile {
			case "iac":
				relevant = files.Coverage.Terraform+files.Coverage.Workloads+files.Coverage.Dockerfiles+files.Coverage.Templates+files.Coverage.Compose+files.Coverage.Kustomize > 0
				r.FileFindings = slices.DeleteFunc(r.FileFindings, func(f offline.Finding) bool { return !strings.HasPrefix(f.RuleID, "iac-") })
			case "supply-chain":
				relevant = files.Coverage.SBOMs > 0
				r.FileFindings = slices.DeleteFunc(r.FileFindings, func(f offline.Finding) bool { return !strings.HasPrefix(f.RuleID, "dependency-") })
			case "application":
				relevant = files.Coverage.Workloads+files.Coverage.Dockerfiles+files.Coverage.SecretFiles+files.Coverage.OCI+files.Coverage.Compose > 0
				r.FileFindings = slices.DeleteFunc(r.FileFindings, func(f offline.Finding) bool {
					return strings.HasPrefix(f.RuleID, "dependency-") || strings.HasPrefix(f.RuleID, "iac-tf-")
				})
			}
			if !files.Incomplete && relevant && r.Reason == "" {
				r.Status = "complete"
			} else if r.Reason == "" {
				r.Reason = "partial_or_no_applicable_files"
			}
		}
	} else {
		raw, e := safefile.Read(filepath.Join(base, s.Path), maxSnapshot)
		if e != nil {
			r.Reason = "source_unreadable"
		} else {
			r.SHA256 = digest(raw)
			if s.Kind == "azure" || s.Kind == "gcp" || s.Kind == "aws-posture" {
				provider := s.Kind
				if provider == "aws-posture" {
					provider = "aws"
				}
				cloud, err := cloudposture.Assess(raw, provider, s.Target, now)
				if err != nil {
					r.Reason = "snapshot_invalid_or_stale"
				} else {
					r.CloudChecks = cloud.Checks
					for _, asset := range cloud.Inventory {
						r.inventory = append(r.inventory, intelligence.Asset{Source: s.ID, Resource: asset.ID, Kind: asset.Type, Evidence: "sha256:" + r.SHA256})
					}
					r.CloudResources, r.UnsupportedResources, r.OmittedChecks = cloud.Resources, cloud.Unsupported, cloud.OmittedChecks
					if cloud.Incomplete {
						r.Reason = "partial_checks"
					}
				}
				if r.Reason == "" {
					r.Status = "complete"
				}
				clear(raw)
			} else {
				r.Checks, r.Findings, r.Reason = snapshot(s, raw, now)
				seen := map[string]bool{}
				for _, c := range r.Checks {
					target := output.Redact(output.Clean(c.Target))
					if !seen[target] {
						seen[target] = true
						r.inventory = append(r.inventory, intelligence.Asset{Source: s.ID, Resource: target, Kind: s.Kind, Evidence: "sha256:" + r.SHA256})
					}
				}
				clear(raw)
				if r.Reason == "" {
					r.Status = "complete"
					if len(r.Checks) == 0 {
						r.Status, r.Reason = "incomplete", "no_checks"
					}
					for _, c := range r.Checks {
						if !c.Conclusive() {
							r.Status, r.Reason = "incomplete", "partial_checks"
						}
					}
				}
			}
		}
	}
	return r
}

// evidenceEntries uses only the finding and its source reference. It does not
// infer network access or exploitation from a configuration finding.
func evidenceEntries(sources []SourceResult) ([]intelligence.Entry, bool) {
	entries := make([]intelligence.Entry, 0)
	truncated := false
	add := func(e intelligence.Entry) {
		if len(entries) >= intelligence.MaxEntries {
			truncated = true
			return
		}
		e.Resource = output.Redact(output.Clean(e.Resource))
		e.Evidence = output.Redact(output.Clean(e.Evidence))
		entries = append(entries, e)
	}
	for _, s := range sources {
		ref := "sha256:" + s.SHA256
		for _, c := range s.CloudChecks {
			if c.State == "fail" {
				add(intelligence.Entry{Source: s.ID, Resource: c.Resource, Rule: c.RuleID, Key: c.Fact, Severity: c.Severity, Confidence: "medium", Evidence: ref})
			}
		}
		for _, f := range s.Findings {
			add(intelligence.Entry{Source: s.ID, Resource: f.Asset.Name, Rule: f.CheckID, Key: f.Fingerprint, Severity: f.Severity, Confidence: f.Confidence, Evidence: ref, Accepted: f.Acceptance != nil})
		}
		fileHashes := map[string]string{}
		for _, f := range s.FileEvidence {
			fileHashes[f.Path] = f.SHA256
		}
		for _, f := range s.FileFindings {
			evidence := fmt.Sprintf("%s:%d", f.Path, f.Line)
			if h := fileHashes[f.Path]; h != "" {
				evidence = fmt.Sprintf("sha256:%s#L%d", h, f.Line)
			}
			add(intelligence.Entry{Source: s.ID, Resource: f.Path, Rule: f.RuleID, Key: fileKey(f), Severity: f.Severity, Confidence: func() string {
				if f.Confidence != "" {
					return f.Confidence
				}
				return "low"
			}(), Evidence: evidence})
		}
	}
	return entries, truncated
}

func fileKey(f offline.Finding) string {
	return fmt.Sprintf("%d:%s:%s", f.Line, f.Advisory, f.Component)
}

func modules(checks []planner.Check) []string {
	var out []string
	for _, c := range checks {
		if !slices.Contains(out, c.Module) {
			out = append(out, c.Module)
		}
	}
	return out
}

func snapshot(s Source, raw []byte, now time.Time) ([]findings.Check, []findings.Finding, string) {
	if !strictjson.Valid(raw) {
		return nil, nil, "snapshot_invalid"
	}
	var meta *infra.SnapshotMetadata
	var checks []findings.Check
	var found []findings.Finding
	switch s.Kind {
	case "infrastructure-report":
		report, err := findings.Decode(raw)
		if err != nil || (report.Activity != "passive" && report.Activity != "baseline") ||
			report.End.IsZero() || report.End.Before(report.Start) || report.End.After(now.Add(5*time.Minute)) ||
			now.Sub(report.End) > maxAge {
			return nil, nil, "report_invalid_or_stale"
		}
		for _, c := range report.Checks {
			if c.Target != s.Target {
				return nil, nil, "report_target_mismatch"
			}
		}
		for _, f := range report.Findings {
			if f.Asset.Name != s.Target {
				return nil, nil, "report_target_mismatch"
			}
		}
		if report.Execution != "complete" {
			return report.Checks, report.Findings, "report_incomplete"
		}
		return report.Checks, report.Findings, ""
	case "aws":
		snap, err := infra.ParseAWSSnapshot(raw)
		if err != nil {
			return nil, nil, "snapshot_invalid"
		}
		meta = snap.Metadata
		if !current(meta, s.Target, now) {
			return nil, nil, "snapshot_target_or_freshness"
		}
		checks, found = infra.EvaluateAWS(s.Target, modules(planner.CloudCatalogue()), snap)
	case "kubernetes":
		snap, err := infra.ParseK8sSnapshot(raw)
		if err != nil {
			return nil, nil, "snapshot_invalid"
		}
		meta = snap.Metadata
		if !current(meta, s.Target, now) {
			return nil, nil, "snapshot_target_or_freshness"
		}
		checks, found = infra.EvaluateK8s(s.Target, modules(planner.K8sCatalogue()), snap)
	case "host":
		snap, err := infra.ParseHostSnapshot(raw)
		if err != nil {
			return nil, nil, "snapshot_invalid"
		}
		meta = snap.Metadata
		if !current(meta, s.Target, now) {
			return nil, nil, "snapshot_target_or_freshness"
		}
		checks, found = infra.EvaluateHost(s.Target, modules(planner.HostCatalogue()), snap)
	default:
		return nil, nil, "unsupported_source"
	}
	// No findings from an unbound or stale snapshot may be presented as current.
	if meta == nil || meta.Target != s.Target || infra.CheckSnapshotFreshness(meta.ExportedAt, maxAge, now) != nil {
		return nil, nil, "snapshot_target_or_freshness"
	}
	return checks, found, ""
}

func current(meta *infra.SnapshotMetadata, target string, now time.Time) bool {
	return meta != nil && meta.Target == target && infra.CheckSnapshotFreshness(meta.ExportedAt, maxAge, now) == nil
}

// HasFindings reports whether any source produced findings.
func (r Result) HasFindings() bool {
	for _, s := range r.Sources {
		if len(s.Findings)+len(s.FileFindings) > 0 {
			return true
		}
		for _, c := range s.CloudChecks {
			if c.State == "fail" {
				return true
			}
		}
	}
	return false
}

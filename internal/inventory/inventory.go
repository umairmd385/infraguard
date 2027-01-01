// Package inventory stores passively discovered domain/subdomain assets (M3, F07).
// Discovered assets are inventory only and are never read by authz or planner (S14).
package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
)

const (
	// MaxRecords bounds stored inventory entries (RESOURCE-LIMITS: 10 000 fixed).
	MaxRecords = findings.MaxDiscovered
	// maxFileBytes bounds serialized inventory.json reads/writes.
	maxFileBytes = 8 << 20
	fileName     = "inventory.json"
)

var (
	// ErrInvalid reports malformed inventory input or file contents.
	ErrInvalid = errors.New("invalid inventory record")
	// ErrPublicationUncertain means the rename succeeded but directory sync failed.
	// The published file remains available for inspection and retry.
	ErrPublicationUncertain = errors.New("inventory publication durability uncertain")
)

// File is the JSON document persisted in inventory.json.
type File struct {
	Schema int                        `json:"schema"`
	Assets []findings.DiscoveredAsset `json:"assets"`
}

func assetKey(a findings.DiscoveredAsset) string {
	return a.Name + "\x00" + a.ParentDomain + "\x00" + a.Source
}

func validateAsset(a findings.DiscoveredAsset) (findings.DiscoveredAsset, error) {
	name, err := hostname.Canonical(a.Name)
	if err != nil {
		return findings.DiscoveredAsset{}, ErrInvalid
	}
	parent, err := hostname.Canonical(a.ParentDomain)
	if err != nil {
		return findings.DiscoveredAsset{}, ErrInvalid
	}
	if strings.TrimSpace(a.Source) == "" || len(a.Source) > 256 || a.FirstSeen.IsZero() {
		return findings.DiscoveredAsset{}, ErrInvalid
	}
	if a.Status != "" && a.Status != "discovered" {
		return findings.DiscoveredAsset{}, ErrInvalid
	}
	return findings.DiscoveredAsset{
		Name:         name,
		ParentDomain: parent,
		Source:       a.Source,
		Status:       "discovered",
		FirstSeen:    a.FirstSeen.UTC(),
	}, nil
}

// Parse strictly decodes and validates an inventory JSON document.
func Parse(raw []byte) (File, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return File{}, errors.Join(ErrInvalid, err)
	}
	if dec.More() || f.Schema != 1 || len(f.Assets) > MaxRecords {
		return File{}, ErrInvalid
	}
	seen := make(map[string]bool, len(f.Assets))
	out := make([]findings.DiscoveredAsset, 0, len(f.Assets))
	for _, a := range f.Assets {
		v, err := validateAsset(a)
		if err != nil {
			return File{}, err
		}
		k := assetKey(v)
		if seen[k] {
			return File{}, ErrInvalid
		}
		seen[k] = true
		out = append(out, v)
	}
	return File{Schema: 1, Assets: out}, nil
}

// Merge deduplicates incoming discovered entries against existing records while
// preserving the earliest FirstSeen timestamp and enforcing MaxRecords.
func Merge(existing, incoming []findings.DiscoveredAsset) ([]findings.DiscoveredAsset, bool, error) {
	byKey := make(map[string]findings.DiscoveredAsset, len(existing)+len(incoming))
	truncated := false

	for _, raw := range existing {
		a, err := validateAsset(raw)
		if err != nil {
			return nil, false, err
		}
		k := assetKey(a)
		if prev, ok := byKey[k]; ok {
			if a.FirstSeen.Before(prev.FirstSeen) {
				byKey[k] = a
			}
		} else if len(byKey) < MaxRecords {
			byKey[k] = a
		} else {
			truncated = true
		}
	}
	for _, raw := range incoming {
		a, err := validateAsset(raw)
		if err != nil {
			return nil, false, err
		}
		k := assetKey(a)
		if prev, ok := byKey[k]; ok {
			if a.FirstSeen.Before(prev.FirstSeen) {
				byKey[k] = a
			}
			continue
		}
		if len(byKey) >= MaxRecords {
			truncated = true
			continue
		}
		byKey[k] = a
	}

	out := make([]findings.DiscoveredAsset, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y findings.DiscoveredAsset) int {
		if x.ParentDomain != y.ParentDomain {
			return strings.Compare(x.ParentDomain, y.ParentDomain)
		}
		if x.Name != y.Name {
			return strings.Compare(x.Name, y.Name)
		}
		return strings.Compare(x.Source, y.Source)
	})
	return out, truncated, nil
}

// NewAsset builds a validated discovered asset record.
func NewAsset(name, parentDomain, source string, now time.Time) (findings.DiscoveredAsset, error) {
	return validateAsset(findings.DiscoveredAsset{
		Name:         name,
		ParentDomain: parentDomain,
		Source:       source,
		Status:       "discovered",
		FirstSeen:    now,
	})
}

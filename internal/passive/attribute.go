package passive

import (
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/inventory"
)

// Attribute validates, canonicalizes, deduplicates, and filters raw discovered
// names against parentDomain and excluded domains (SCANNER-ADAPTER-SPEC, S14).
// Out-of-scope, excluded, invalid, or special-use names are dropped and counted.
func Attribute(parentDomain string, excluded, rawNames []string, source string, now time.Time) (assets []findings.DiscoveredAsset, dropped int, capped bool) {
	parent, err := hostname.Canonical(parentDomain)
	if err != nil {
		return nil, len(rawNames), false
	}
	seen := make(map[string]bool)
	for _, raw := range rawNames {
		canon, err := hostname.Canonical(raw)
		if err != nil || config.SpecialUseSuffix(canon) || slices.Contains(excluded, canon) {
			dropped++
			continue
		}
		if canon != parent && !strings.HasSuffix(canon, "."+parent) {
			dropped++
			continue
		}
		if seen[canon] {
			continue
		}
		if len(assets) >= MaxRecords {
			capped = true
			break
		}
		a, err := inventory.NewAsset(canon, parent, source, now)
		if err != nil {
			dropped++
			continue
		}
		seen[canon] = true
		assets = append(assets, a)
	}
	return assets, dropped, capped
}

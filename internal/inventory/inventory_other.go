//go:build !linux

package inventory

import (
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

// Append refuses on unsupported platforms (ADR-0009).
func Append(string, []findings.DiscoveredAsset) (File, bool, error) {
	return File{}, false, safefile.ErrUnsupported
}

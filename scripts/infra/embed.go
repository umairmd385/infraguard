// Package infrascripts carries the read-only snapshot collectors inside the
// binary, so that `infraguard init` can put them in a new workspace.
package infrascripts

import "embed"

// Collectors holds collect-aws.sh, collect-k8s.sh and collect-snapshots.sh.
//
//go:embed collect-aws.sh collect-k8s.sh collect-snapshots.sh
var Collectors embed.FS

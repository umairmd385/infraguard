// Package infrascripts carries the read-only snapshot collectors inside the
// binary, so that `infraguard init` can put them in a new workspace and
// `infraguard scan` can run them.
package infrascripts

import "embed"

// Collectors holds collect-aws.sh, collect-k8s.sh, collect-snapshots.sh,
// discover.sh and kube-context.sh.
//
//go:embed collect-aws.sh collect-k8s.sh collect-snapshots.sh discover.sh kube-context.sh
var Collectors embed.FS

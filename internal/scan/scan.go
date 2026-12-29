// Package scan judges a collected snapshot without configuration.
package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// Kind is what a scan looks at.
type Kind string

const (
	K8s  Kind = "k8s"
	AWS  Kind = "aws"
	Host Kind = "host"
)

// ErrNoAccount means an AWS snapshot does not say which account it was read from.
var ErrNoAccount = errors.New("scan: snapshot names no 12-digit AWS account")

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// Result is one judged snapshot. CollectedAt is shown, not enforced: there is
// no configured age to check it against.
type Result struct {
	Kind        Kind
	Target      string
	CollectedAt string
	// Modules are the ones judged: every module of the kind.
	Modules  []string
	Checks   []findings.Check
	Findings []findings.Finding
	Omitted  findings.Omitted
	// PowersUnrecorded says a k8s snapshot came from a collector that did not
	// record what bindings permit. It is not part of the report.
	PowersUnrecorded bool
	// Internal says a finding was refused as invalid, or that its evidence
	// could not be captured.
	Internal bool
	// SnapshotSHA256 is the digest of exactly the bytes judged.
	SnapshotSHA256 string
}

// Name turns a context or host name into a target name.
func Name(s string) string {
	s = s[strings.LastIndex(s, "/")+1:]
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(s))
	s = strings.TrimLeft(s, "._-")
	if s == "" {
		return "unnamed"
	}
	return s[:min(len(s), 128)]
}

// Judge evaluates every module of the kind against the snapshot.
func Judge(k Kind, raw []byte) (Result, error) {
	var (
		meta     *infra.SnapshotMetadata
		modules  []string
		evaluate func(target string) ([]findings.Check, []findings.Finding)
		err      error
		// unrecorded is of k8s only.
		unrecorded bool
	)
	switch k {
	case K8s:
		var s infra.K8sSnapshot
		s, err = infra.ParseK8sSnapshot(raw)
		meta = s.Metadata
		unrecorded = meta == nil || !meta.PowersRecorded
		modules = []string{"k8s-workloads", "k8s-rbac", "k8s-network"}
		evaluate = func(t string) ([]findings.Check, []findings.Finding) {
			return infra.EvaluateK8s(t, modules, s)
		}
	case AWS:
		var s infra.AWSSnapshot
		s, err = infra.ParseAWSSnapshot(raw)
		meta = s.Metadata
		modules = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}
		evaluate = func(t string) ([]findings.Check, []findings.Finding) {
			return infra.EvaluateAWS(t, modules, s)
		}
	case Host:
		var s infra.HostSnapshot
		s, err = infra.ParseHostSnapshot(raw)
		meta = s.Metadata
		modules = []string{"docker-daemon", "host-sysctl", "host-ssh"}
		evaluate = func(t string) ([]findings.Check, []findings.Finding) {
			return infra.EvaluateHost(t, modules, s)
		}
	default:
		return Result{}, fmt.Errorf("scan: unknown kind %q", k)
	}
	if err != nil {
		return Result{}, err
	}
	if meta == nil {
		meta = &infra.SnapshotMetadata{}
	}

	target := meta.Target
	if k != AWS {
		target = Name(target)
	} else if !accountID.MatchString(target) {
		return Result{}, ErrNoAccount
	}

	checks, finds := evaluate(target)
	collector, internal := collect(finds)
	sum := sha256.Sum256(raw)
	return Result{
		Kind: k, Target: target, CollectedAt: meta.ExportedAt, PowersUnrecorded: unrecorded,
		Modules:        modules,
		Checks:         checks,
		Findings:       collector.Findings(),
		Omitted:        collector.Omitted(),
		Internal:       internal,
		SnapshotSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

// collect applies the limits. internal is Result.Internal, decided on what was
// found: the collector may leave evidence out on purpose.
func collect(found []findings.Finding) (c findings.Collector, internal bool) {
	internal = c.AddRun(found) || infra.LacksEvidence(found)
	return c, internal
}

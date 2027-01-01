//go:build !linux

package store

import (
	"context"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Run is unavailable on this platform (ADR-0009).
type Run struct{}

// Create refuses: there is no weaker fallback.
func Create(context.Context, string, string, func() time.Time) (*Run, error) {
	return nil, ErrUnsupported
}

// Seal refuses.
func (*Run) Seal([]byte) error { return ErrUnsupported }

// SealConfidential refuses.
func (*Run) SealConfidential([]byte) error { return ErrUnsupported }

// Publish refuses.
func (*Run) Publish(findings.Report) (string, error) { return "", ErrUnsupported }

// AddEvidence refuses.
func (*Run) AddEvidence(findings.Evidence) error { return ErrUnsupported }

// AddInput refuses.
func (*Run) AddInput([]byte) error { return ErrUnsupported }

// Distrust does nothing: no Run can exist here.
func (*Run) Distrust(error) {}

// Audit refuses.
func (*Run) Audit(string, map[string]string) error { return ErrUnsupported }

// Context is already irrelevant: no Run can exist here.
func (*Run) Context() context.Context { return context.Background() }

// Err reports the platform.
func (*Run) Err() error { return ErrUnsupported }

// OmittedEvidence returns zero: no Run can exist here.
func (*Run) OmittedEvidence() int { return 0 }

// Close does nothing.
func (*Run) Close() error { return nil }

// Inspect refuses.
func Inspect(string, string) (Result, error) { return Result{}, ErrUnsupported }

// InspectWithKey refuses.
func InspectWithKey(string, string, []byte) (Result, error) { return Result{}, ErrUnsupported }

func InspectWithKeys(string, string, ...[]byte) (Result, error) { return Result{}, ErrUnsupported }

// QualifyDir refuses: there is no weaker fallback.
func QualifyDir(string) error { return ErrUnsupported }

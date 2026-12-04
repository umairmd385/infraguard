//go:build !linux

package store

import (
	"context"
	"time"

	"example.invalid/infraguard/internal/findings"
)

// Run is unavailable on this platform (ADR-0009).
type Run struct{}

// Create refuses: there is no weaker fallback.
func Create(context.Context, string, string, func() time.Time) (*Run, error) {
	return nil, ErrUnsupported
}

// Publish refuses.
func (*Run) Publish(findings.Report) (string, error) { return "", ErrUnsupported }

// Inspect refuses.
func Inspect(string, string) (Result, error) { return Result{}, ErrUnsupported }

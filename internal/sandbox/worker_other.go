//go:build !linux

package sandbox

import (
	"context"
	"io"
)

// Worker is unavailable outside Linux.
type Worker struct{ io.ReadWriteCloser }

// StartWorker always refuses outside Linux.
func StartWorker(context.Context, string, Limits) (*Worker, error) { return nil, ErrIsolation }

// Wait is never reached: no worker starts.
func (w *Worker) Wait() error { return ErrIsolation }

// Kill is never reached: no worker starts.
func (w *Worker) Kill() {}

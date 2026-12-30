package sandbox

import (
	"errors"
	"io"
)

// ErrIsolation means a worker could not be started inside verified isolation.
// Callers must not continue with weaker controls.
var ErrIsolation = errors.New("sandbox: isolation unavailable or unverified")

// WorkerFunc is Go code of this same program that runs isolated. Its only way
// out is ch: it has no network, no host files, no environment and no new
// processes.
type WorkerFunc func(ch io.ReadWriter) error

var workers = map[string]WorkerFunc{}

// RegisterWorker names a worker. Call it from a package init, so that the
// re-executed program knows the name before EnterInit runs.
func RegisterWorker(name string, fn WorkerFunc) {
	if name == "" || fn == nil || workers[name] != nil {
		panic("sandbox: invalid worker registration")
	}
	workers[name] = fn
}

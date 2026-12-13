package netguard

import (
	"context"
	"errors"
	"maps"
	"os"
	"strconv"
)

// The ledger discipline of the guard (M2-0 P3). Every record the guard writes
// goes through record, and a record that cannot be written ends the guard: no
// network action follows one that is not on file, whatever kind of failure the
// storage reported.

// record writes one ledger record. The first failure stops the guard for good,
// interrupts whatever is in flight and leaves the run publishable only as
// aborted. No other record is attempted and nothing is admitted between the
// failed append and that (see Guard.records).
func (g *Guard) record(typ string, data map[string]string) error {
	g.records.Lock()
	defer g.records.Unlock()
	if p := g.broken.Load(); p != nil && *p != nil {
		return *p
	}
	live := g.ctx.Err() == nil // read before: the storage may cancel as it refuses
	err := g.store.Audit(typ, data)
	if err != nil && live && g.broken.CompareAndSwap(nil, &err) {
		g.store.Distrust(err)
		g.cancel()
	}
	return err
}

// latched is the ledger failure that stopped the guard, if any. It waits for an
// append under way, so that its failure cannot be overtaken.
func (g *Guard) latched() error {
	g.records.RLock()
	defer g.records.RUnlock()
	if p := g.broken.Load(); p != nil {
		return *p
	}
	return nil
}

// action is one network step: a TCP connection, a TLS handshake or an HTTP
// request. Its intent is on file before it starts, and its outcome before
// anything else may start. The identifier is unique in the run's ledger.
//
// Records carry codes only: never a header, a body or any other remote text.
type action struct {
	g    *Guard
	id   string
	data map[string]string
}

func (g *Guard) begin(h *handle, kind string, fields map[string]string) (action, error) {
	id := "a" + strconv.FormatInt(g.actions.Add(1), 10)
	data := map[string]string{"check": h.check, "asset": h.asset, "action": kind, "action_id": id}
	maps.Copy(data, fields)
	return action{g, id, data}, g.record("connection", data)
}

// end records how the action ended. If this fails the outcome stays unknown in
// the ledger, which is the truth; nothing is invented and nothing follows.
func (a action) end(outcome string, fields ...string) error {
	data := maps.Clone(a.data)
	data["outcome"] = outcome
	for i := 0; i+1 < len(fields); i += 2 {
		data[fields[i]] = fields[i+1]
	}
	return a.g.record("connection", data)
}

// interrupted names the ending of an action that failed because its context
// ended, or gives otherwise.
func interrupted(ctx context.Context, err error, otherwise string) string {
	// perform passes a caller's deadline on as the cause of a cancellation, so
	// it is told from a cancellation that was one.
	switch {
	case errors.Is(ctx.Err(), context.Canceled) && !errors.Is(context.Cause(ctx), context.DeadlineExceeded):
		return "cancelled"
	case ctx.Err() != nil, errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	return otherwise
}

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

// record writes one ledger record. The first failure stops the guard for good
// and interrupts whatever is in flight.
func (g *Guard) record(typ string, data map[string]string) error {
	err := g.store.Audit(typ, data)
	if err != nil && g.ctx.Err() == nil && g.broken.CompareAndSwap(nil, &err) {
		g.cancel()
	}
	return err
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
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return "cancelled"
	case ctx.Err() != nil, errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	return otherwise
}

package netguard

import (
	"context"
	"sync"
	"time"
)

// rates are releases per second (RESOURCE-LIMITS). "Each" applies to every
// name and, separately, to every destination address.
type rates struct{ dns, tcp, tcpEach, http, httpEach int }

type limit struct {
	key       string
	perSecond int
}

// pacer spaces what is sent evenly, with no bursts.
type pacer struct {
	mu      sync.Mutex
	next    map[string]time.Time
	busy    map[string]bool // released and not yet sent
	changed chan struct{}   // closed when anything stops being busy
}

// wait returns when every limit allows one more send, or when ctx ends. The
// caller must call sent as the thing leaves, or on giving up. Until then the
// keys stay taken and the interval is counted from that call, so time spent
// between release and send (an audit write) cannot bunch what is sent.
func (p *pacer) wait(ctx context.Context, limits ...limit) (sent func(), err error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if p.next == nil {
			p.next, p.busy, p.changed = map[string]time.Time{}, map[string]bool{}, make(chan struct{})
		}
		now := time.Now()
		due, taken := now, false
		for _, l := range limits {
			taken = taken || p.busy[l.key]
			if at := p.next[l.key]; at.After(due) {
				due = at
			}
		}
		if !taken && !due.After(now) {
			for _, l := range limits {
				p.busy[l.key] = true
			}
			p.mu.Unlock()
			return sync.OnceFunc(func() { p.release(limits) }), nil
		}
		changed := p.changed
		p.mu.Unlock()
		var timer <-chan time.Time
		if !taken {
			timer = time.After(due.Sub(now))
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case <-timer:
		}
	}
}

func (p *pacer) release(limits []limit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, l := range limits {
		p.busy[l.key] = false
		p.next[l.key] = now.Add(time.Second / time.Duration(l.perSecond))
	}
	close(p.changed)
	p.changed = make(chan struct{})
}

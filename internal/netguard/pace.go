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

// pacer spaces releases evenly, with no bursts.
type pacer struct {
	mu   sync.Mutex
	next map[string]time.Time
}

// wait returns when every limit allows one more release, or when ctx ends. The
// next slot is counted from the actual release, so a late waker cannot bunch
// releases closer than the rate.
func (p *pacer) wait(ctx context.Context, limits ...limit) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.mu.Lock()
		now := time.Now()
		due := now
		for _, l := range limits {
			if at := p.next[l.key]; at.After(due) {
				due = at
			}
		}
		if !due.After(now) {
			if p.next == nil {
				p.next = map[string]time.Time{}
			}
			for _, l := range limits {
				p.next[l.key] = now.Add(time.Second / time.Duration(l.perSecond))
			}
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(due.Sub(now)):
		}
	}
}

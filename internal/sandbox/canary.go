package sandbox

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// canaryFile is the file the canary tries to overwrite in each read-only tree.
const canaryFile = "keep"

const canaryTimeout = 15 * time.Second

// Canary proves once, inside the sandbox, that a write to a read-only tree and a
// connection to the host's network both fail. The zero value is ready. A failed
// proof stays failed: no scanner that shares it runs.
type Canary struct {
	once  sync.Once
	err   error
	prove func(context.Context, string) error // nil: proveContainment
}

func (c *Canary) check(ctx context.Context, helper string) error {
	c.once.Do(func() {
		prove := c.prove
		if prove == nil {
			prove = proveContainment
		}
		// The answer is shared, so one check's cancellation must not decide it.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), canaryTimeout)
		defer cancel()
		if err := prove(pctx, helper); err != nil {
			c.err = fmt.Errorf("%w: %w", ErrCanary, err)
		}
	})
	return c.err
}

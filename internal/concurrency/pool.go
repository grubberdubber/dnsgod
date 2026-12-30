// Package concurrency provides bounded worker fan-out with optional rate
// limiting. Operators control concurrency and rate; no artificial ceilings.
package concurrency

import (
	"context"
	"sync"

	"golang.org/x/time/rate"
)

// Pool runs bounded concurrent work.
type Pool struct {
	size    int
	limiter *rate.Limiter
}

// New creates a Pool. rps <= 0 means unlimited rate.
func New(size int, rps float64) *Pool {
	if size <= 0 {
		size = 1
	}
	p := &Pool{size: size}
	if rps > 0 {
		p.limiter = rate.NewLimiter(rate.Limit(rps), size)
	}
	return p
}

// Size returns the worker bound.
func (p *Pool) Size() int { return p.size }

// Map invokes fn for each index in [0,n) with at most Size concurrent calls
// (plus optional rate limiting). It cancels remaining work on the first error
// and returns that error.
func (p *Pool) Map(ctx context.Context, n int, fn func(ctx context.Context, i int) error) error {
	if n <= 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, p.size)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error

	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		if p.limiter != nil {
			if err := p.limiter.Wait(ctx); err != nil {
				break
			}
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			i = n
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := fn(ctx, idx); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// ForEach is like Map but skips indices when cancelled.
func (p *Pool) ForEach(ctx context.Context, n int, fn func(ctx context.Context, i int)) {
	_ = p.Map(ctx, n, func(ctx context.Context, i int) error {
		fn(ctx, i)
		return nil
	})
}

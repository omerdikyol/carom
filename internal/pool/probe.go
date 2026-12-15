package pool

import (
	"context"
	"net"
	"sync"
	"time"
)

// Probe runs until ctx ends. Every interval it opens a TCP connection to each
// proxy upstream (direct members have nothing to probe):
//   - a failed probe counts like a failed dial (Fail), so a dead hop opens
//     before real traffic has to discover it;
//   - a successful probe of an open member lets the next connection through
//     as its half-open trial right away instead of waiting out the backoff.
//
// It only checks that the port accepts connections, not that the proxy
// handshake works; real traffic still decides half-open -> closed.
func (p *Pool) Probe(ctx context.Context, interval, timeout time.Duration) {
	p.probeWith(ctx, interval, func(m *Member) error {
		d := net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "tcp", m.Up.Addr)
		if err == nil {
			c.Close()
		}
		return err
	})
}

func (p *Pool) probeWith(ctx context.Context, interval time.Duration, check func(*Member) error) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		p.probeOnce(ctx, check)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *Pool) probeOnce(ctx context.Context, check func(*Member) error) {
	var wg sync.WaitGroup
	for _, m := range p.members {
		if m.Up.Scheme == "direct" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := check(m); err != nil {
				if ctx.Err() == nil { // a cancelled probe says nothing about the upstream
					p.Fail(m)
				}
				return
			}
			p.mu.Lock()
			if m.state == Open {
				m.openUntil = p.now() // reachable again: allow a trial now
			}
			p.mu.Unlock()
		}()
	}
	wg.Wait()
}

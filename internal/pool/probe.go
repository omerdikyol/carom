package pool

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/omerdikyol/carom/internal/upstream"
)

// Probe runs until ctx ends. Every interval it checks each proxy upstream
// (direct members have nothing to probe):
//   - a failed probe counts like a failed dial (Fail), so a dead hop opens
//     before real traffic has to discover it;
//   - a successful handshake probe ends a closed member's failure streak; a
//     TCP-only one takes back just the failures probes added to it;
//   - a successful probe of an open member lets the next connection through
//     as its half-open trial right away instead of waiting out the backoff.
//
// With target == "" the probe only checks that the upstream's port accepts a
// TCP connection. With a target ("host:port") it performs the full SOCKS5 /
// HTTP CONNECT handshake through the upstream to that target, which also
// catches upstreams that accept TCP but are broken. A destination-side
// failure (the target refusing) still counts as a healthy upstream, same as
// for real traffic.
func (p *Pool) Probe(ctx context.Context, interval, timeout time.Duration, target string) {
	p.probeWith(ctx, interval, target == "", func(m *Member) error {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if target == "" {
			d := net.Dialer{}
			c, err := d.DialContext(cctx, "tcp", m.Up.Addr)
			if err == nil {
				c.Close()
			}
			return err
		}
		c, err := m.Up.Dial(cctx, target)
		if err == nil {
			c.Close()
			return nil
		}
		var te upstream.TargetError
		if errors.As(err, &te) {
			return nil
		}
		return err
	})
}

func (p *Pool) probeWith(ctx context.Context, interval time.Duration, tcpOnly bool, check func(*Member) error) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		p.probeOnce(ctx, tcpOnly, check)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *Pool) probeOnce(ctx context.Context, tcpOnly bool, check func(*Member) error) {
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
					p.fail(m, true, true)
				}
				return
			}
			p.mu.Lock()
			switch m.state {
			case Open:
				m.openUntil = p.now() // reachable again: allow a trial now
			case Closed:
				if tcpOnly {
					m.fails -= m.probed // an open port says nothing about failed handshakes
				} else {
					m.fails = 0
				}
				m.probed = 0
			}
			p.mu.Unlock()
		}()
	}
	wg.Wait()
}

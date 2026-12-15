// Package pool chooses which upstream serves the next connection.
package pool

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/omerdikyol/hopper/internal/upstream"
)

// Member is an upstream plus the live state strategies rank on.
type Member struct {
	Up     *upstream.Upstream
	active atomic.Int64
	ewma   atomic.Uint64 // float64 bits: smoothed dial latency in ns, 0 = unknown
}

// Active is the number of connections currently relayed through this member.
func (m *Member) Active() int64 { return m.active.Load() }

// Latency is the smoothed handshake latency (0 until the first success).
func (m *Member) Latency() time.Duration {
	return time.Duration(math.Float64frombits(m.ewma.Load()))
}

// Acquire marks one connection as in flight; call the returned func when it ends.
func (m *Member) Acquire() (release func()) {
	m.active.Add(1)
	return func() { m.active.Add(-1) }
}

const ewmaAlpha = 0.3

func (m *Member) observe(d time.Duration) {
	for {
		old := m.ewma.Load()
		cur := math.Float64frombits(old)
		next := float64(d)
		if cur > 0 {
			next = ewmaAlpha*float64(d) + (1-ewmaAlpha)*cur
		}
		if m.ewma.CompareAndSwap(old, math.Float64bits(next)) {
			return
		}
	}
}

// Pool hands out upstreams ordered by a Strategy and sidelines failing ones
// for a cooldown. Limit: health is passive (learned from real dial failures).
type Pool struct {
	members  []*Member
	strat    Strategy
	cooldown time.Duration
	now      func() time.Time

	mu        sync.Mutex
	downUntil map[*Member]time.Time
}

func New(ups []*upstream.Upstream, strat Strategy, cooldown time.Duration) *Pool {
	p := &Pool{strat: strat, cooldown: cooldown, now: time.Now, downUntil: map[*Member]time.Time{}}
	for _, u := range ups {
		p.members = append(p.members, &Member{Up: u})
	}
	return p
}

// Members returns the pool's members in configuration order.
func (p *Pool) Members() []*Member { return p.members }

// Order returns every member once: healthy ones first, ranked by the
// strategy (key identifies the client, for sticky strategies), then the ones
// in cooldown, so a fully-down pool still gets tried.
func (p *Pool) Order(key string) []*Member {
	var healthy, down []*Member
	p.mu.Lock()
	for _, m := range p.members {
		if t, ok := p.downUntil[m]; ok && p.now().Before(t) {
			down = append(down, m)
		} else {
			healthy = append(healthy, m)
		}
	}
	p.mu.Unlock()
	if len(healthy) > 1 {
		healthy = p.strat.Rank(healthy, key)
	}
	return append(healthy, down...)
}

// Success records a completed handshake and its latency.
func (p *Pool) Success(m *Member, d time.Duration) {
	m.observe(d)
	p.mu.Lock()
	delete(p.downUntil, m)
	p.mu.Unlock()
}

// Fail sidelines m for the cooldown.
func (p *Pool) Fail(m *Member) {
	p.mu.Lock()
	p.downUntil[m] = p.now().Add(p.cooldown)
	p.mu.Unlock()
}

// Down reports how many members are currently in cooldown.
func (p *Pool) Down() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, t := range p.downUntil {
		if p.now().Before(t) {
			n++
		}
	}
	return n
}

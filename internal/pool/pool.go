// Package pool chooses which upstream serves the next connection.
package pool

import (
	"github.com/omerdikyol/hopper/internal/upstream"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"
)

// Pool hands out upstreams in round-robin or random order and sidelines
// failing ones for a cooldown. Limit: health is passive (learned from real
// dial failures); there is no active probing. Upgrade path: a probe goroutine.
type Pool struct {
	ups      []*upstream.Upstream
	random   bool
	cooldown time.Duration
	next     atomic.Uint64
	now      func() time.Time

	mu        sync.Mutex
	downUntil map[*upstream.Upstream]time.Time
}

func New(ups []*upstream.Upstream, random bool, cooldown time.Duration) *Pool {
	return &Pool{ups: ups, random: random, cooldown: cooldown, now: time.Now,
		downUntil: map[*upstream.Upstream]time.Time{}}
}

// Order returns every upstream once: healthy ones first (in strategy order),
// then the ones in cooldown, so a fully-down pool still gets tried.
func (p *Pool) Order() []*upstream.Upstream {
	n := len(p.ups)
	start := 0
	if p.random {
		start = rand.Intn(n)
	} else {
		start = int(p.next.Add(1)-1) % n
	}
	var healthy, down []*upstream.Upstream
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < n; i++ {
		u := p.ups[(start+i)%n]
		if t, ok := p.downUntil[u]; ok && p.now().Before(t) {
			down = append(down, u)
		} else {
			healthy = append(healthy, u)
		}
	}
	return append(healthy, down...)
}

func (p *Pool) Fail(u *upstream.Upstream) {
	p.mu.Lock()
	p.downUntil[u] = p.now().Add(p.cooldown)
	p.mu.Unlock()
}

func (p *Pool) OK(u *upstream.Upstream) {
	p.mu.Lock()
	delete(p.downUntil, u)
	p.mu.Unlock()
}

// Down reports how many upstreams are currently in cooldown.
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

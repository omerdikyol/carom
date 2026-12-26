// Package pool chooses which upstream serves the next connection.
package pool

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/omerdikyol/carom/internal/upstream"
)

// Member is an upstream plus the live state strategies rank on.
type Member struct {
	Up     *upstream.Upstream
	active atomic.Int64
	ewma   atomic.Uint64 // float64 bits: smoothed dial latency in ns, 0 = unknown

	// circuit breaker state, guarded by Pool.mu
	state     State
	fails     int       // consecutive failures while closed
	probed    int       // how many of fails came from probes
	trips     int       // consecutive times the breaker opened without closing
	openUntil time.Time // when an open breaker lets one trial through
	trialAt   time.Time // when the half-open trial was handed out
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

// State is a circuit breaker state.
type State int

const (
	Closed   State = iota // healthy, normal traffic
	Open                  // failing, skipped until openUntil
	HalfOpen              // one trial connection decides: success closes, failure reopens
)

func (s State) String() string { return [...]string{"closed", "open", "half-open"}[s] }

// Options tunes the breaker. Zero values get defaults.
type Options struct {
	Threshold  int           // consecutive failures that open the breaker (default 1)
	Cooldown   time.Duration // first open period (default 30s); doubles per consecutive trip
	MaxBackoff time.Duration // cap for the doubled period (default 10m)
}

// trialTimeout bounds how long a handed-out half-open trial blocks other
// trials; it covers the case where Order picked the member but a faster
// member answered first, so the trial was never dialled. It is longer than the
// default dial budget (30s) so a slow trial is not overtaken by a second one
// whose result the first would then overwrite.
const trialTimeout = 35 * time.Second

// Pool hands out upstreams ordered by a Strategy and protects them with a
// per-member circuit breaker. Health is passive (learned from real dials)
// unless Probe is running.
type Pool struct {
	members []*Member
	strat   Strategy
	opt     Options
	now     func() time.Time

	mu sync.Mutex
}

func New(ups []*upstream.Upstream, strat Strategy, opt Options) *Pool {
	if opt.Threshold < 1 {
		opt.Threshold = 1
	}
	if opt.Cooldown <= 0 {
		opt.Cooldown = 30 * time.Second
	}
	if opt.MaxBackoff <= 0 {
		opt.MaxBackoff = 10 * time.Minute
	}
	p := &Pool{strat: strat, opt: opt, now: time.Now}
	for _, u := range ups {
		p.members = append(p.members, &Member{Up: u})
	}
	return p
}

// Members returns the pool's members in configuration order.
func (p *Pool) Members() []*Member { return p.members }

// Order returns every member once: usable ones first, ranked by the strategy
// (key identifies the client, for sticky strategies), then the ones the
// breaker is holding back, so a fully-down pool still gets tried. A member
// whose open period has elapsed becomes half-open and is offered to exactly
// one connection until that trial resolves (or trialTimeout passes).
func (p *Pool) Order(key string) []*Member {
	ms, _ := p.OrderTrial(key)
	return ms
}

// OrderTrial is Order plus the member, if any, for which this call took the
// half-open trial. Only a failure reported through FailTrial for that member
// may reopen a half-open breaker.
func (p *Pool) OrderTrial(key string) (ordered []*Member, trial *Member) {
	var usable, held []*Member
	now := p.now()
	p.mu.Lock()
	for _, m := range p.members {
		if m.state == Open && !now.Before(m.openUntil) {
			m.state = HalfOpen
			m.trialAt = time.Time{}
		}
		switch {
		case m.state == Closed:
			usable = append(usable, m)
		case m.state == HalfOpen && now.Sub(m.trialAt) >= trialTimeout:
			m.trialAt = now
			trial = m
			usable = append(usable, m)
		default:
			held = append(held, m)
		}
	}
	p.mu.Unlock()
	if len(usable) > 1 {
		usable = p.strat.Rank(usable, key)
	}
	if trial != nil {
		// The request holding the trial must actually dial it, so it goes first.
		// If the strategy had ranked another member ahead, that member answering
		// would leave the trial unused until trialTimeout. A failing trial just
		// falls through to the next member within the same request.
		for i, m := range usable {
			if m == trial {
				copy(usable[1:i+1], usable[:i])
				usable[0] = trial
				break
			}
		}
	}
	return append(usable, held...), trial
}

// Success records a completed handshake and its latency and closes the breaker.
func (p *Pool) Success(m *Member, d time.Duration) {
	m.observe(d)
	p.mu.Lock()
	m.state, m.fails, m.probed, m.trips = Closed, 0, 0, 0
	p.mu.Unlock()
}

// Fail counts a failure of the upstream itself (not of the destination).
// Threshold consecutive failures while closed open the breaker for
// Cooldown * 2^trips (capped at MaxBackoff). Failures of a member the breaker
// is already holding (open, or half-open without being the trial) are
// last-resort attempts and change nothing.
func (p *Pool) Fail(m *Member) { p.fail(m, false, false) }

// FailTrial reports the failure of the half-open trial connection: unlike Fail
// it reopens a half-open breaker with a longer backoff.
func (p *Pool) FailTrial(m *Member) { p.fail(m, true, false) }

// fail counts one failure. A trial or a probe may reopen a half-open breaker.
func (p *Pool) fail(m *Member, trial, probe bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m.state == Open || (m.state == HalfOpen && !trial) {
		return
	}
	if m.state == Closed {
		if probe {
			m.probed++
		}
		if m.fails++; m.fails < p.opt.Threshold {
			return
		}
	}
	d := p.opt.Cooldown << min(m.trips, 20)
	if d > p.opt.MaxBackoff || d <= 0 {
		d = p.opt.MaxBackoff
	}
	m.state, m.fails, m.probed = Open, 0, 0
	m.trips++
	m.openUntil = p.now().Add(d)
}

// Down reports how many members are not closed.
func (p *Pool) Down() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, m := range p.members {
		if m.state != Closed {
			n++
		}
	}
	return n
}

// Snapshot is a point-in-time view of one member, for the admin API.
type Snapshot struct {
	Upstream  string        `json:"upstream"`
	State     string        `json:"state"`
	Active    int64         `json:"active"`
	Latency   time.Duration `json:"latency_ns"`
	Weight    int           `json:"weight"`
	OpenUntil *time.Time    `json:"open_until,omitempty"`
}

func (p *Pool) Snapshot() []Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Snapshot, 0, len(p.members))
	for _, m := range p.members {
		s := Snapshot{Upstream: m.Up.Raw, State: m.state.String(), Active: m.Active(), Latency: m.Latency(), Weight: m.Up.Weight}
		if m.state == Open {
			t := m.openUntil
			s.OpenUntil = &t
		}
		out = append(out, s)
	}
	return out
}

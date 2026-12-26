package pool

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func breakerPool(t *testing.T, opt Options, specs ...string) (*Pool, *clock) {
	p := New(ups(t, specs...), &RoundRobin{}, opt)
	c := &clock{t: time.Unix(1_000_000, 0)}
	p.now = c.now
	return p, c
}

func TestThresholdNeedsConsecutiveFailures(t *testing.T) {
	p, _ := breakerPool(t, Options{Threshold: 3, Cooldown: time.Minute}, "socks5://a:1")
	m := p.members[0]
	p.Fail(m)
	p.Fail(m)
	p.Success(m, time.Millisecond) // resets the streak
	p.Fail(m)
	p.Fail(m)
	if m.state != Closed {
		t.Fatalf("2 consecutive failures after a success must not open, state=%v", m.state)
	}
	p.Fail(m)
	if m.state != Open {
		t.Fatalf("3rd consecutive failure must open, state=%v", m.state)
	}
}

func TestOpenHalfOpenSingleTrialAndRecovery(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1", "socks5://b:1")
	a, b := p.members[0], p.members[1]
	p.Fail(a)
	if o := p.Order(""); o[len(o)-1] != a {
		t.Fatal("open member must be held back to last")
	}
	c.advance(61 * time.Second)
	p.Order("")
	if a.trialAt.IsZero() {
		t.Fatal("first caller after the open period must get the trial")
	}
	if a.state != HalfOpen {
		t.Fatalf("want half-open, got %v", a.state)
	}
	for i := 0; i < 3; i++ {
		if o := p.Order(""); o[len(o)-1] != a || o[0] != b {
			t.Fatal("while the trial is out, nobody else may get it")
		}
	}
	p.Success(a, time.Millisecond)
	if a.state != Closed || a.trips != 0 {
		t.Fatalf("successful trial must close and reset backoff, got %v trips=%d", a.state, a.trips)
	}
}

func TestFailedTrialDoublesBackoffAndCaps(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Minute, MaxBackoff: 5 * time.Minute}, "socks5://a:1")
	a := p.members[0]
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		if i == 0 {
			p.Fail(a) // closed -> open
		} else {
			p.FailTrial(a) // half-open trial failed -> reopen, longer
		}
		if got := a.openUntil.Sub(c.now()); got != w {
			t.Fatalf("trip %d: open for %v, want %v", i, got, w)
		}
		c.advance(w + time.Second)
		p.Order("") // -> half-open
		if a.state != HalfOpen {
			t.Fatalf("trip %d: want half-open", i)
		}
	}
}

func TestFailOnHeldMemberDoesNotEscalate(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1")
	a := p.members[0]
	p.Fail(a)
	until := a.openUntil
	c.advance(time.Second)
	p.Fail(a) // last-resort attempt while open
	if !a.openUntil.Equal(until) || a.trips != 1 {
		t.Fatal("failing while open must not extend or escalate")
	}
}

func TestTrialExpiresIfNeverDialled(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1", "socks5://b:1")
	a := p.members[0]
	p.Fail(a)
	c.advance(2 * time.Minute)
	p.Order("") // hands the trial out, caller never dials it
	c.advance(trialTimeout + time.Second)
	found := false
	for _, m := range p.Order("")[:2] {
		found = found || m == a
	}
	if !found || a.trialAt.IsZero() {
		t.Fatal("a stale trial must be offered again")
	}
}

func TestProbeOpensDeadAndReleasesRecovered(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Hour}, "socks5://a:1", "direct")
	a := p.members[0]
	down := true
	check := func(*Member) error {
		if down {
			return errors.New("refused")
		}
		return nil
	}
	p.probeOnce(context.Background(), false, check)
	if a.state != Open {
		t.Fatal("failed probe must open the breaker")
	}
	if p.members[1].state != Closed {
		t.Fatal("direct members are never probed")
	}
	down = false
	p.probeOnce(context.Background(), false, check)
	p.Order("") // open period was cut short, so this promotes to half-open
	if a.state != HalfOpen {
		t.Fatalf("recovered probe must allow a trial now, state=%v (clock %v)", a.state, c.now())
	}
}

// A successful probe ends the failure streak, but a TCP-only one vouches for
// the port alone, so it must not forget failed handshakes from real traffic.
func TestSuccessfulProbeEndsFailureStreak(t *testing.T) {
	ok := func(*Member) error { return nil }
	bad := func(*Member) error { return errors.New("refused") }
	for _, tcpOnly := range []bool{true, false} {
		p, _ := breakerPool(t, Options{Threshold: 3, Cooldown: time.Hour}, "socks5://a:1")
		m := p.members[0]
		probe := func(check func(*Member) error) { p.probeOnce(context.Background(), tcpOnly, check) }
		for range 5 {
			probe(bad)
			probe(ok)
		}
		if m.state != Closed {
			t.Fatalf("tcpOnly=%v: probe failures between successes must not add up, state=%v", tcpOnly, m.state)
		}

		p.Fail(m)
		probe(bad)
		probe(ok)
		p.Fail(m)
		probe(ok)
		p.Fail(m)
		want := Closed
		if tcpOnly {
			want = Open // the three dial failures are still consecutive
		}
		if m.state != want {
			t.Fatalf("tcpOnly=%v: state after 3 failed dials = %v, want %v", tcpOnly, m.state, want)
		}
	}
}

func TestCancelledProbeDoesNotTripBreakers(t *testing.T) {
	p, _ := breakerPool(t, Options{Cooldown: time.Hour}, "socks5://a:1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.probeOnce(ctx, false, func(*Member) error { return context.Canceled })
	if p.members[0].state != Closed {
		t.Fatal("probes cancelled by a reload must not open breakers")
	}
}

func TestSortingStrategiesTolerateMovingCounters(t *testing.T) {
	var specs []string
	for i := 0; i < 40; i++ {
		specs = append(specs, "socks5://h"+strconv.Itoa(i)+":1")
	}
	p := New(ups(t, specs...), LeastConn{}, Options{})
	stop := make(chan struct{})
	for _, m := range p.members {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
					m.Acquire()()
					m.observe(time.Millisecond)
				}
			}
		}()
	}
	for i := 0; i < 2000; i++ {
		if len(p.Order("")) != 40 {
			t.Fatal("lost members while ranking")
		}
	}
	close(stop)
}

func TestOnlyTheTrialCanReopenAHalfOpenBreaker(t *testing.T) {
	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1")
	a := p.members[0]
	p.Fail(a)
	c.advance(2 * time.Minute)
	_, trial := p.OrderTrial("")
	if trial != a || a.state != HalfOpen {
		t.Fatal("first caller must get the trial")
	}
	// a second request reaches the held member as a last resort and fails: no effect
	ms, trial2 := p.OrderTrial("")
	if trial2 != nil || ms[0] != a {
		t.Fatal("second caller must not hold the trial but may still reach the member")
	}
	p.Fail(a)
	if a.state != HalfOpen || a.trips != 1 {
		t.Fatalf("a non-trial failure must not reopen or escalate: state=%v trips=%d", a.state, a.trips)
	}
	p.FailTrial(a)
	if a.state != Open || a.trips != 2 {
		t.Fatalf("the trial's failure must reopen with a longer backoff: state=%v trips=%d", a.state, a.trips)
	}
}

func TestTrialIsDialledFirstWhateverTheStrategyRanks(t *testing.T) {
	// round-robin would put b first on this call; the trial member must still lead
	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1", "socks5://b:1", "socks5://c:1")
	a := p.members[0]
	p.Fail(a)
	c.advance(2 * time.Minute)
	p.strat.Rank(p.members, "") // advance the round-robin so it would not start at a
	ms, trial := p.OrderTrial("")
	if trial != a || ms[0] != a {
		t.Fatalf("the member holding the trial must be tried first, got trial=%v first=%v", trial, ms[0].Up.Addr)
	}
	if len(ms) != 3 || ms[1] == a || ms[2] == a {
		t.Fatal("every member must still appear exactly once")
	}
}

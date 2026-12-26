package pool

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func waitUntil(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	if cond() {
		return
	}
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", desc)
		case <-tick.C:
			if cond() {
				return
			}
		}
	}
}

func startProbeProxy(t *testing.T, status func() string, onProbe func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(conn, status()+"\r\n\r\n")
				if onProbe != nil {
					onProbe()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProbeTCPFailureOpensAndStopsOnCancel(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()

	p := New(ups(t, "socks5://"+deadAddr, "direct"), &RoundRobin{}, Options{Cooldown: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Probe did not exit during cleanup")
		}
	})

	go func() {
		defer close(done)
		p.Probe(ctx, 10*time.Millisecond, 200*time.Millisecond, "")
	}()

	waitUntil(t, "dead TCP upstream to open", func() bool {
		snap := p.Snapshot()
		return snap[0].State == "open" && snap[0].OpenUntil != nil
	})

	snap := p.Snapshot()
	if snap[1].State != "closed" {
		t.Fatalf("direct member must stay closed, got %s", snap[1].State)
	}
	if p.Down() != 1 {
		t.Fatalf("Down() = %d, want 1", p.Down())
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Probe did not stop after context cancellation")
	}
}

func TestProbeTCPSuccessEnablesImmediateTrial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	p := New(ups(t, "socks5://"+ln.Addr().String()), &RoundRobin{}, Options{Cooldown: time.Hour, MaxBackoff: time.Hour})
	m := p.Members()[0]
	p.Fail(m)
	if snap := p.Snapshot(); snap[0].State != "open" || snap[0].OpenUntil == nil || !snap[0].OpenUntil.After(time.Now().Add(30*time.Minute)) {
		t.Fatalf("expected open member with long backoff, got %+v", snap[0])
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-done
	})
	go func() {
		defer close(done)
		p.Probe(ctx, 10*time.Millisecond, 200*time.Millisecond, "")
	}()

	waitUntil(t, "successful probe to cut openUntil to now", func() bool {
		snap := p.Snapshot()
		return snap[0].OpenUntil != nil && !snap[0].OpenUntil.After(time.Now())
	})

	// Successful probe does not close the breaker; it makes it eligible for a half-open trial immediately.
	if snap := p.Snapshot(); snap[0].State != "open" {
		t.Fatalf("probe must leave member open until trial succeeds, got %s", snap[0].State)
	}
	ms, trial := p.OrderTrial("")
	if trial != m || len(ms) != 1 || ms[0] != m {
		t.Fatalf("expected immediate trial for %v, got trial=%v ms=%v", m.Up.Addr, trial, ms)
	}
	if snap := p.Snapshot(); snap[0].State != "half-open" || snap[0].OpenUntil != nil {
		t.Fatalf("expected half-open snapshot with nil OpenUntil, got %+v", snap[0])
	}
	p.Success(m, 3*time.Millisecond)
	if snap := p.Snapshot(); snap[0].State != "closed" || p.Down() != 0 {
		t.Fatalf("expected closed after trial success, got %+v down=%d", snap[0], p.Down())
	}
}

func TestProbeTargetHandshakeStates(t *testing.T) {
	var resp atomic.Value
	resp.Store("HTTP/1.1 502 Bad Gateway")
	hit := make(chan struct{}, 32)
	addr := startProbeProxy(t, func() string { return resp.Load().(string) }, func() {
		select {
		case hit <- struct{}{}:
		default:
		}
	})

	p := New(ups(t, "http://"+addr), &RoundRobin{}, Options{Cooldown: time.Hour})
	m := p.Members()[0]

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-done
	})

	go func() {
		defer close(done)
		p.Probe(ctx, 10*time.Millisecond, 500*time.Millisecond, "127.0.0.1:80")
	}()

	// Initial 502 is a TargetError (destination fault), so repeated probes must keep member closed.
	for i := 0; i < 2; i++ {
		select {
		case <-hit:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 502 probe")
		}
	}
	if p.Down() != 0 {
		t.Fatalf("TargetError (502) must not open upstream, Down()=%d", p.Down())
	}

	// Upstream 500 is a proxy error -> must open the breaker.
	resp.Store("HTTP/1.1 500 Internal Server Error")
	waitUntil(t, "500 response to open breaker", func() bool {
		return p.Down() == 1 && p.Snapshot()[0].State == "open"
	})

	// Recover proxy -> 200 Connection Established must allow immediate half-open trial.
	resp.Store("HTTP/1.1 200 Connection Established")
	waitUntil(t, "200 response to clear openUntil", func() bool {
		snap := p.Snapshot()
		return snap[0].OpenUntil != nil && !snap[0].OpenUntil.After(time.Now())
	})
	_, trial := p.OrderTrial("")
	if trial != m {
		t.Fatalf("expected half-open trial after 200 probe, got %v", trial)
	}

	// A failed probe while half-open must reopen with escalated backoff (FailTrial).
	resp.Store("HTTP/1.1 500 Internal Server Error")
	waitUntil(t, "500 response to reopen half-open member", func() bool {
		return p.Snapshot()[0].State == "open"
	})
	p.mu.Lock()
	trips := m.trips
	p.mu.Unlock()
	if trips != 2 {
		t.Fatalf("trips = %d, want 2 after probe failed half-open trial", trips)
	}
}

func TestProbeWithCancelledAndTickerCycles(t *testing.T) {
	p, _ := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://a:1")
	cancelledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()

	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.probeWith(cancelledCtx, time.Hour, false, func(*Member) error {
			calls.Add(1)
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("probeWith did not return immediately on cancelled ctx")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 probe checks when ctx already cancelled, got %d", calls.Load())
	}

	// Verify ticker drives multiple cycles and stops when ctx is cancelled.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	seen := make(chan struct{}, 16)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		p.probeWith(ctx, 5*time.Millisecond, false, func(*Member) error {
			seen <- struct{}{}
			return errors.New("down")
		})
	}()
	for i := 0; i < 3; i++ {
		select {
		case <-seen:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for probe cycle %d", i)
		}
	}
	cancel()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("probeWith did not exit after cancel")
	}
	if p.Down() != 1 {
		t.Fatalf("Down() = %d, want 1", p.Down())
	}
}

func TestStateStringMembersDownAndSnapshot(t *testing.T) {
	if Closed.String() != "closed" || Open.String() != "open" || HalfOpen.String() != "half-open" {
		t.Fatalf("unexpected State.String values: %q %q %q", Closed.String(), Open.String(), HalfOpen.String())
	}

	p, c := breakerPool(t, Options{Cooldown: time.Minute}, "socks5://user:secret@a:1?weight=3", "http://b:2?weight=7")
	ms := p.Members()
	if len(ms) != 2 || ms[0].Up.Addr != "a:1" || ms[1].Up.Addr != "b:2" {
		t.Fatalf("Members() did not preserve config order: %+v", ms)
	}

	rel := ms[0].Acquire()
	t.Cleanup(rel)
	p.Success(ms[0], 10*time.Millisecond)
	p.Fail(ms[1])

	if p.Down() != 1 {
		t.Fatalf("Down() = %d, want 1", p.Down())
	}
	snap := p.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("Snapshot len = %d, want 2", len(snap))
	}
	if snap[0].State != "closed" || snap[0].Active != 1 || snap[0].Latency != 10*time.Millisecond || snap[0].Weight != 3 || snap[0].OpenUntil != nil {
		t.Fatalf("unexpected snapshot[0]: %+v", snap[0])
	}
	if strings.Contains(snap[0].Upstream, "secret") {
		t.Fatalf("snapshot upstream must redact password, got %q", snap[0].Upstream)
	}
	wantOpenUntil := c.now().Add(time.Minute)
	if snap[1].State != "open" || snap[1].Active != 0 || snap[1].Weight != 7 || snap[1].OpenUntil == nil || !snap[1].OpenUntil.Equal(wantOpenUntil) {
		t.Fatalf("unexpected snapshot[1]: %+v", snap[1])
	}

	rel()
	c.advance(time.Minute)
	p.Order("")
	if p.Down() != 1 {
		t.Fatalf("Down() must count half-open member, got %d", p.Down())
	}
	snap = p.Snapshot()
	if snap[1].State != "half-open" || snap[1].OpenUntil != nil {
		t.Fatalf("half-open snapshot must have nil OpenUntil, got %+v", snap[1])
	}
	if snap[0].Active != 0 {
		t.Fatalf("active count after release = %d, want 0", snap[0].Active)
	}
}

func TestRandomAndParseStrategyEmpty(t *testing.T) {
	st, err := ParseStrategy("")
	if err != nil {
		t.Fatalf("ParseStrategy(\"\") failed: %v", err)
	}
	if _, ok := st.(*RoundRobin); !ok {
		t.Fatalf("ParseStrategy(\"\") = %T, want *RoundRobin", st)
	}

	p := New(ups(t, "socks5://a:1", "socks5://b:1", "socks5://c:1", "socks5://d:1"), Random{}, Options{})
	orig := append([]*Member(nil), p.Members()...)
	seenFirst := map[string]bool{}
	for i := 0; i < 64; i++ {
		got := p.Order("")
		if len(got) != len(orig) {
			t.Fatalf("len = %d, want %d", len(got), len(orig))
		}
		seen := make(map[*Member]bool, len(orig))
		for _, m := range got {
			if seen[m] {
				t.Fatalf("duplicate member %v in Random order", m.Up.Addr)
			}
			seen[m] = true
		}
		seenFirst[got[0].Up.Addr] = true
	}
	if len(seenFirst) < 2 {
		t.Fatalf("Random strategy returned only %v as first member across 64 draws", seenFirst)
	}
}

func TestWeightedLeastConnHashAndEdgeCases(t *testing.T) {
	// LeastConn must rank by active/weight ratio, not raw active count.
	lc := New(ups(t, "socks5://light:1?weight=1", "socks5://heavy:1?weight=4"), LeastConn{}, Options{})
	l0, l1 := lc.Members()[0], lc.Members()[1]
	r0 := l0.Acquire()
	r1a := l1.Acquire()
	r1b := l1.Acquire()
	t.Cleanup(func() { r0(); r1a(); r1b() })
	// light: 1/1 = 1.0, heavy: 2/4 = 0.5 -> heavy must come first.
	if got := lc.Order(""); got[0] != l1 || got[1] != l0 {
		t.Fatalf("LeastConn ratio order = [%s, %s], want [heavy:1, light:1]", got[0].Up.Addr, got[1].Up.Addr)
	}

	// Weighted failover candidates must be ordered by descending weight, and handle shrinking healthy sets.
	wp := New(ups(t, "socks5://w1:1?weight=1", "socks5://w5:1?weight=5", "socks5://w3:1?weight=3"), &Weighted{cur: map[*Member]int{}}, Options{Cooldown: time.Minute})
	o := wp.Order("")
	// First pick has cur = [1, 5, 3], best is w5; rest sorted descending: w3, w1.
	if o[0].Up.Addr != "w5:1" || o[1].Up.Addr != "w3:1" || o[2].Up.Addr != "w1:1" {
		t.Fatalf("Weighted first order = [%s, %s, %s], want [w5:1, w3:1, w1:1]", o[0].Up.Addr, o[1].Up.Addr, o[2].Up.Addr)
	}
	wp.Fail(wp.Members()[1]) // open w5
	o = wp.Order("")
	if len(o) != 3 || o[2].Up.Addr != "w5:1" {
		t.Fatalf("open member must be held last in Weighted order, got %s last", o[2].Up.Addr)
	}

	// Weighted Hash must prefer heavier members proportionally.
	hp := New(ups(t, "socks5://small:1?weight=1", "socks5://big:1?weight=9"), Hash{}, Options{})
	bigWins := 0
	for i := 0; i < 200; i++ {
		if hp.Order("client-" + strconv.Itoa(i))[0].Up.Addr == "big:1" {
			bigWins++
		}
	}
	if bigWins <= 120 {
		t.Fatalf("weighted Hash gave big:1 only %d/200 keys", bigWins)
	}

	// Empty pool and single-member pool edge cases.
	empty := New(nil, &RoundRobin{}, Options{})
	if len(empty.Members()) != 0 || len(empty.Snapshot()) != 0 || empty.Down() != 0 {
		t.Fatal("empty pool must report 0 members, snapshots, and down")
	}
	if ord, trial := empty.OrderTrial(""); len(ord) != 0 || trial != nil {
		t.Fatalf("empty OrderTrial = (%v, %v), want empty/nil", ord, trial)
	}

	// Zero-value Options get defaults (Threshold=1, Cooldown=30s, MaxBackoff=10m); Cooldown > MaxBackoff caps at MaxBackoff.
	defPool, defClock := breakerPool(t, Options{}, "socks5://only:1")
	only := defPool.Members()[0]
	defPool.Fail(only)
	if only.state != Open || only.openUntil.Sub(defClock.now()) != 30*time.Second {
		t.Fatalf("default Options: state=%v openFor=%v, want open/30s", only.state, only.openUntil.Sub(defClock.now()))
	}

	// When all members are open, OrderTrial returns nil trial and holds all members.
	if ord, trial := defPool.OrderTrial(""); trial != nil || len(ord) != 1 || ord[0] != only {
		t.Fatalf("OrderTrial while open = (%v, %v), want ([only], nil)", ord, trial)
	}

	capPool, capClock := breakerPool(t, Options{Cooldown: 2 * time.Minute, MaxBackoff: 30 * time.Second}, "socks5://cap:1")
	capPool.Fail(capPool.Members()[0])
	if got := capPool.Members()[0].openUntil.Sub(capClock.now()); got != 30*time.Second {
		t.Fatalf("Cooldown > MaxBackoff openFor = %v, want 30s", got)
	}
}

func TestLatencyTiePreservesConfigOrder(t *testing.T) {
	p := New(ups(t, "socks5://first:1", "socks5://second:1", "socks5://third:1"), Latency{}, Options{})
	for _, m := range p.Members() {
		p.Success(m, 5*time.Millisecond)
	}
	o := p.Order("")
	if o[0].Up.Addr != "first:1" || o[1].Up.Addr != "second:1" || o[2].Up.Addr != "third:1" {
		t.Fatalf("Latency tie order = [%s, %s, %s], want config order", o[0].Up.Addr, o[1].Up.Addr, o[2].Up.Addr)
	}
}

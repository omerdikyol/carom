package main

import (
	"context"
	"io"
	"log"
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) string {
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
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func startHopper(t *testing.T, pool *Pool) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Pool: pool, Log: log.New(io.Discard, "", 0)}
	go s.Serve(ln)
	return ln.Addr().String()
}

func mustUp(t *testing.T, s string) *Upstream {
	u, err := ParseUpstream(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func roundTrip(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo got %q err %v", buf, err)
	}
}

func TestSocks5AndConnectDirect(t *testing.T) {
	echo := echoServer(t)
	h := startHopper(t, NewPool([]*Upstream{mustUp(t, "direct")}, false, time.Second))
	for _, scheme := range []string{"socks5", "http"} {
		c, err := mustUp(t, scheme+"://"+h).Dial(context.Background(), echo)
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		roundTrip(t, c)
		c.Close()
	}
}

func TestChainedUpstreams(t *testing.T) {
	echo := echoServer(t)
	edge := startHopper(t, NewPool([]*Upstream{mustUp(t, "direct")}, false, time.Second))
	// middle forwards through edge via SOCKS5, front via middle's HTTP CONNECT
	mid := startHopper(t, NewPool([]*Upstream{mustUp(t, "socks5://"+edge)}, false, time.Second))
	front := startHopper(t, NewPool([]*Upstream{mustUp(t, "http://"+mid)}, false, time.Second))
	c, err := mustUp(t, "socks5://"+front).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
}

func TestFailoverAndCooldown(t *testing.T) {
	echo := echoServer(t)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	good := startHopper(t, NewPool([]*Upstream{mustUp(t, "direct")}, false, time.Second))
	d, g := mustUp(t, "socks5://"+deadAddr), mustUp(t, "socks5://"+good)
	pool := NewPool([]*Upstream{d, g}, false, time.Hour)
	h := startHopper(t, pool)
	for i := 0; i < 4; i++ { // every request succeeds despite the dead upstream
		c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c)
		c.Close()
	}
	if o := pool.Order(); o[0] != g || o[1] != d {
		t.Fatal("dead upstream should be sidelined behind the healthy one")
	}
}

func TestRoundRobinOrder(t *testing.T) {
	a, b, c := mustUp(t, "direct"), mustUp(t, "socks5://127.0.0.1:1"), mustUp(t, "http://127.0.0.1:2")
	p := NewPool([]*Upstream{a, b, c}, false, time.Second)
	want := []*Upstream{a, b, c, a}
	for i, w := range want {
		if got := p.Order()[0]; got != w {
			t.Fatalf("step %d: got %s want %s", i, got.Raw, w.Raw)
		}
	}
	now := time.Now()
	p.now = func() time.Time { return now }
	p.Fail(b)
	p.now = func() time.Time { return now.Add(2 * time.Second) } // cooldown over
	p.mu.Lock()
	defer p.mu.Unlock()
	if t0 := p.downUntil[b]; !p.now().After(t0) {
		t.Fatal("cooldown should have expired")
	}
}

func TestParseUpstreamRejects(t *testing.T) {
	for _, s := range []string{"ftp://x:1", "socks5://nohost", "garbage", "socks5://"} {
		if _, err := ParseUpstream(s); err == nil {
			t.Errorf("%q should be rejected", s)
		}
	}
}

func TestTargetFailureDoesNotSidelineUpstreams(t *testing.T) {
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	inner := startHopper(t, NewPool([]*Upstream{mustUp(t, "direct")}, false, time.Hour))
	a, b := mustUp(t, "socks5://"+inner), mustUp(t, "direct")
	pool := NewPool([]*Upstream{a, b}, false, time.Hour)
	h := startHopper(t, pool)
	start := time.Now()
	if _, err := mustUp(t, "socks5://"+h).Dial(context.Background(), closedAddr); err == nil {
		t.Fatal("dial to closed port should fail")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("target failure should return fast, not walk the whole pool")
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.downUntil) != 0 {
		t.Fatalf("no upstream should be sidelined, got %d", len(pool.downUntil))
	}
}

func TestRejectsBadTargets(t *testing.T) {
	h := startHopper(t, NewPool([]*Upstream{mustUp(t, "direct")}, false, time.Second))
	for _, tgt := range []string{"host with space:80", "x:0", ":443", "a\r\nb:80"} {
		if c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), tgt); err == nil {
			c.Close()
			t.Errorf("socks5 target %q should be rejected", tgt)
		}
	}
	c, _ := net.Dial("tcp", h) // path-form CONNECT must not fall back to the Host header
	io.WriteString(c, "CONNECT /x HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 12)
	io.ReadFull(c, buf)
	if string(buf[9:12]) != "400" {
		t.Fatalf("want 400, got %q", buf)
	}
}

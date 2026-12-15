package proxy

import (
	"context"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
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

func startHopper(t *testing.T, pool *pool.Pool) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Pool: pool, Log: log.New(io.Discard, "", 0)}
	go s.Serve(ln)
	return ln.Addr().String()
}

func mustUp(t *testing.T, s string) *upstream.Upstream {
	u, err := upstream.Parse(s)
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
	h := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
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
	edge := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
	// middle forwards through edge via SOCKS5, front via middle's HTTP CONNECT
	mid := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "socks5://"+edge)}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
	front := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "http://"+mid)}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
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
	good := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
	d, g := mustUp(t, "socks5://"+deadAddr), mustUp(t, "socks5://"+good)
	pl := pool.New([]*upstream.Upstream{d, g}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Hour})
	h := startHopper(t, pl)
	for i := 0; i < 4; i++ { // every request succeeds despite the dead upstream
		c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c)
		c.Close()
	}
	if o := pl.Order(""); o[0].Up != g || o[1].Up != d {
		t.Fatal("dead upstream should be sidelined behind the healthy one")
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{"ftp://x:1", "socks5://nohost", "garbage", "socks5://"} {
		if _, err := upstream.Parse(s); err == nil {
			t.Errorf("%q should be rejected", s)
		}
	}
}

func TestTargetFailureDoesNotSidelineUpstreams(t *testing.T) {
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	inner := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Hour}))
	a, b := mustUp(t, "socks5://"+inner), mustUp(t, "direct")
	pl := pool.New([]*upstream.Upstream{a, b}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Hour})
	h := startHopper(t, pl)
	start := time.Now()
	if _, err := mustUp(t, "socks5://"+h).Dial(context.Background(), closedAddr); err == nil {
		t.Fatal("dial to closed port should fail")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("target failure should return fast, not walk the whole pool")
	}
	if n := pl.Down(); n != 0 {
		t.Fatalf("no upstream should be sidelined, got %d", n)
	}
}

func TestRejectsBadTargets(t *testing.T) {
	h := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{Cooldown: time.Second}))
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

package proxy

import (
	"context"
	"errors"
	"github.com/omerdikyol/hopper/internal/acl"
	"github.com/omerdikyol/hopper/internal/metrics"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func echoServer(t testing.TB) string {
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

func startHopper(t testing.TB, pl *pool.Pool) string {
	return startServer(t, &Server{Pool: pl})
}

func startServer(t testing.TB, s *Server) string {
	s.Log = log.New(io.Discard, "", 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.Serve(ln)
	return ln.Addr().String()
}

func mustUp(t testing.TB, s string) *upstream.Upstream {
	u, err := upstream.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func roundTrip(t testing.TB, c net.Conn) {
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

func directPool(t testing.TB) *pool.Pool {
	return pool.New([]*upstream.Upstream{mustUp(t, "direct")}, &pool.RoundRobin{}, pool.Options{})
}

func TestListenerAuth(t *testing.T) {
	echo := echoServer(t)
	h := startServer(t, &Server{Pool: directPool(t), Auth: NewCredentials("alice", "s3cret")})
	for _, scheme := range []string{"socks5", "http"} {
		for _, bad := range []string{"", "alice:wrong", "bob:s3cret", "alice:"} {
			up := scheme + "://" + h
			if bad != "" {
				up = scheme + "://" + bad + "@" + h
			}
			if c, err := mustUp(t, up).Dial(context.Background(), echo); err == nil {
				c.Close()
				t.Errorf("%s with creds %q must be rejected", scheme, bad)
			}
		}
		c, err := mustUp(t, scheme+"://alice:s3cret@"+h).Dial(context.Background(), echo)
		if err != nil {
			t.Fatalf("%s with good creds: %v", scheme, err)
		}
		roundTrip(t, c)
		c.Close()
	}
}

func TestACLDeniesWithProperReplies(t *testing.T) {
	echo := echoServer(t) // 127.0.0.1:port
	a, err := acl.Parse(strings.NewReader("deny private\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := startServer(t, &Server{Pool: directPool(t), ACL: a})
	if _, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo); err == nil || !strings.Contains(err.Error(), "reply code 2") {
		t.Fatalf("socks5 want reply code 2 (not allowed), got %v", err)
	}
	if _, err := mustUp(t, "http://"+h).Dial(context.Background(), echo); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("http want 403, got %v", err)
	}
	// an allow-list in front lets the same target through
	a2, _ := acl.Parse(strings.NewReader("allow 127.0.0.1\ndeny private\n"))
	h2 := startServer(t, &Server{Pool: directPool(t), ACL: a2})
	c, err := mustUp(t, "socks5://"+h2).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
}

type fixedRouter map[string]*pool.Pool

func (r fixedRouter) Pool(host string) *pool.Pool {
	for pat, p := range r {
		if pat == host {
			return p
		}
	}
	return r["*"]
}

func TestRouterByDestinationAndHotSwap(t *testing.T) {
	echo := echoServer(t)
	s := &Server{}
	s.SetRouter(fixedRouter{"*": directPool(t)})
	h := startServer(t, s)
	c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	// swap to a router whose only pool is a dead upstream: new connections must fail
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	s.SetRouter(fixedRouter{"*": pool.New([]*upstream.Upstream{mustUp(t, "socks5://"+deadAddr)}, &pool.RoundRobin{}, pool.Options{})})
	if c2, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo); err == nil {
		c2.Close()
		t.Fatal("new connections must use the new router")
	}
	roundTrip(t, c) // the connection opened before the swap keeps working
	c.Close()
}

func TestShutdownDrainsThenForces(t *testing.T) {
	echo := echoServer(t)
	s := &Server{Pool: directPool(t)}
	h := startServer(t, s)

	c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	// graceful: client hangs up shortly after shutdown starts, so Shutdown returns nil
	go func() { time.Sleep(100 * time.Millisecond); c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("drain should succeed, got %v", err)
	}
	if c2, err := net.DialTimeout("tcp", h, time.Second); err == nil {
		c2.Close()
		t.Fatal("listener must be closed after Shutdown")
	}

	// forced: an idle tunnel that never closes is cut at the deadline
	s2 := &Server{Pool: directPool(t)}
	h2 := startServer(t, s2)
	c3, err := mustUp(t, "socks5://"+h2).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if err := s2.Shutdown(ctx2); err != context.DeadlineExceeded {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("tunnel should have been closed by the forced shutdown")
	}
}

func TestMetricsRecordOutcomes(t *testing.T) {
	echo := echoServer(t)
	m := metrics.New()
	a, _ := acl.Parse(strings.NewReader("deny 203.0.113.0/24\n"))
	h := startServer(t, &Server{Pool: directPool(t), Auth: NewCredentials("u", "p"), ACL: a, Metrics: m})
	dial := func(up, target string) { // result is ignored; the metrics are what we check
		if c, err := mustUp(t, up).Dial(context.Background(), target); err == nil {
			roundTrip(t, c)
			c.Close()
		}
	}
	dial("socks5://u:p@"+h, echo)           // ok, with bytes
	dial("socks5://u:wrong@"+h, echo)       // auth_failed
	dial("socks5://"+h, echo)               // no credentials offered: also auth_failed
	dial("http://u:p@"+h, "203.0.113.9:80") // denied
	dial("socks5://u:p@"+h, "127.0.0.1:1")  // dial_failed (closed port)
	var b strings.Builder
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		b.Reset()
		m.WriteTo(&b) // wait until every handler has run its deferred Done()
		if strings.Contains(b.String(), "hopper_connections_active 0\n") && strings.Contains(b.String(), `result="dial_failed"`) {
			break
		}
	}
	out := b.String()
	for _, want := range []string{
		`hopper_connections_finished_total{result="ok"} 1`,
		`hopper_connections_finished_total{result="auth_failed"} 2`,
		`hopper_connections_finished_total{result="denied"} 1`,
		`hopper_connections_finished_total{result="dial_failed"} 1`,
		"hopper_connections_active 0\n",
		`hopper_bytes_total{direction="to_upstream"} 4`,
		`hopper_bytes_total{direction="to_client"} 4`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestIdleTimeoutClosesSilentTunnelsButNotActiveOnes(t *testing.T) {
	echo := echoServer(t)
	h := startServer(t, &Server{Pool: directPool(t), IdleTimeout: 300 * time.Millisecond})

	active, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	silent, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	for i := 0; i < 8; i++ { // 800ms of traffic, well past the idle period
		roundTrip(t, active)
		time.Sleep(100 * time.Millisecond)
	}
	silent.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent tunnel should have been closed after the idle timeout")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("silent tunnel was still open after 2s")
	}
}

func TestConnectionLimits(t *testing.T) {
	echo := echoServer(t)
	dialN := func(h string) (net.Conn, error) {
		c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
		if err == nil {
			c.SetDeadline(time.Now().Add(2 * time.Second))
			c.Write([]byte("x"))
			_, err = io.ReadFull(c, make([]byte, 1)) // a rejected conn is closed before it can echo
		}
		return c, err
	}
	m := metrics.New()
	h := startServer(t, &Server{Pool: directPool(t), MaxConns: 2, Metrics: m})
	c1, err1 := dialN(h)
	c2, err2 := dialN(h)
	if err1 != nil || err2 != nil {
		t.Fatalf("first two must be admitted: %v %v", err1, err2)
	}
	if c3, err := dialN(h); err == nil {
		c3.Close()
		t.Fatal("third connection must be rejected at MaxConns=2")
	}
	c1.Close()
	var c4 net.Conn
	var err error
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c4, err = dialN(h); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("a slot must free up after a client leaves: %v", err)
	}
	c4.Close()
	c2.Close()
	var b strings.Builder
	m.WriteTo(&b)
	if !strings.Contains(b.String(), `result="rejected_max_conns"`) {
		t.Fatalf("rejection not counted:\n%s", b.String())
	}

	// per-client: every test client is 127.0.0.1, so a limit of 1 admits one at a time
	h2 := startServer(t, &Server{Pool: directPool(t), MaxPerClient: 1})
	a, err := dialN(h2)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if b2, err := dialN(h2); err == nil {
		b2.Close()
		t.Fatal("second connection from the same IP must be rejected")
	}
}

func TestDialBudgetBoundsTheWholeRequest(t *testing.T) {
	// three upstreams that accept the TCP connection but never answer the handshake
	var ups []*upstream.Upstream
	for i := 0; i < 3; i++ {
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
				t.Cleanup(func() { c.Close() })
			}
		}()
		ups = append(ups, mustUp(t, "socks5://"+ln.Addr().String()))
	}
	pl := pool.New(ups, &pool.RoundRobin{}, pool.Options{})
	h := startServer(t, &Server{Pool: pl, DialBudget: 600 * time.Millisecond})
	start := time.Now()
	c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), "127.0.0.1:9")
	if err == nil {
		c.Close()
		t.Fatal("request must fail when no upstream answers")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v: budget must cap the whole walk, not each upstream", d)
	}
}

func TestOversizedHandshakeIsCut(t *testing.T) {
	m := metrics.New()
	h := startServer(t, &Server{Pool: directPool(t), Metrics: m})
	c, err := net.Dial("tcp", h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT a:80 HTTP/1.1\r\nX-Pad: ")
	chunk := []byte(strings.Repeat("a", 8<<10))
	for sent := 0; sent < 1<<20; sent += len(chunk) { // 1 MiB of header with no end
		if _, err := c.Write(chunk); err != nil {
			break // server hung up: that is the point
		}
	}
	if _, err := io.Copy(io.Discard, c); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server kept the connection open instead of cutting it")
		}
	}
}

func TestBytesSentRightAfterConnectSurviveTheHandshakeCap(t *testing.T) {
	echo := echoServer(t)
	h := startServer(t, &Server{Pool: directPool(t)})
	c, err := net.Dial("tcp", h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT "+echo+" HTTP/1.1\r\n\r\nping") // tunnel data in the same segment
	buf := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n")+4)
	if _, err := io.ReadFull(c, buf); err != nil || !strings.HasSuffix(string(buf), "ping") {
		t.Fatalf("early tunnel bytes lost: %q %v", buf, err)
	}
}

func TestOneWayStreamSurvivesIdleTimeout(t *testing.T) {
	// an origin that streams 8 chunks 100ms apart and hangs up if the client half-closes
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
			go func() {
				defer c.Close()
				go func() { io.Copy(io.Discard, c); c.Close() }() // EOF from the client ends the stream
				for i := 0; i < 8; i++ {
					if _, err := c.Write([]byte{'x'}); err != nil {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
	}()
	h := startServer(t, &Server{Pool: directPool(t), IdleTimeout: 300 * time.Millisecond})
	c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(c) // the client sends nothing for the whole 800ms, well past the idle period
	if len(got) != 8 {
		t.Fatalf("one-way download cut short: got %d of 8 bytes", len(got))
	}
}

func TestShutdownCancelsDialsInProgress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers the SOCKS5 handshake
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
			t.Cleanup(func() { c.Close() })
		}
	}()
	pl := pool.New([]*upstream.Upstream{mustUp(t, "socks5://"+ln.Addr().String())}, &pool.RoundRobin{}, pool.Options{})
	s := &Server{Pool: pl, DialBudget: time.Minute}
	h := startServer(t, s)
	go func() {
		c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), "127.0.0.1:9")
		if err == nil {
			c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond) // the request is now stuck in its upstream handshake
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := s.Shutdown(ctx); err != context.DeadlineExceeded {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Shutdown took %v: a dial in progress must be cancelled, not waited out", d)
	}
}

func TestPolicySwapAppliesACLAndRouterTogether(t *testing.T) {
	echo := echoServer(t)
	s := &Server{}
	h := startServer(t, s)
	deny, _ := acl.Parse(strings.NewReader("deny *\n"))
	s.SetPolicy(fixedRouter{"*": directPool(t)}, deny)
	if c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo); err == nil {
		c.Close()
		t.Fatal("deny-all ACL must apply")
	}
	s.SetPolicy(fixedRouter{"*": directPool(t)}, nil)
	c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	s.SetACL(deny) // SetACL keeps the router
	if c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), echo); err == nil {
		c.Close()
		t.Fatal("SetACL must replace only the ACL")
	}
}

func TestApplicationLevelProbeCatchesBrokenUpstream(t *testing.T) {
	echo := echoServer(t)
	good := startServer(t, &Server{Pool: directPool(t)})
	junk, err := net.Listen("tcp", "127.0.0.1:0") // accepts TCP, answers nonsense
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { junk.Close() })
	go func() {
		for {
			c, err := junk.Accept()
			if err != nil {
				return
			}
			go func() { io.WriteString(c, "HTTP/1.1 500 nope\r\n\r\n"); c.Close() }()
		}
	}()
	state := func(target string) (goodState, junkState string) {
		pl := pool.New([]*upstream.Upstream{mustUp(t, "socks5://"+good), mustUp(t, "socks5://"+junk.Addr().String())},
			&pool.RoundRobin{}, pool.Options{Cooldown: time.Hour})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go pl.Probe(ctx, 50*time.Millisecond, time.Second, target)
		time.Sleep(600 * time.Millisecond)
		s := pl.Snapshot()
		return s[0].State, s[1].State
	}
	if g, j := state(""); g != "closed" || j != "closed" {
		t.Fatalf("TCP-only probe can't tell the junk upstream is broken: good=%s junk=%s", g, j)
	}
	if g, j := state(echo); g != "closed" || j != "open" {
		t.Fatalf("handshake probe must open only the broken one: good=%s junk=%s", g, j)
	}
	// a target that refuses is the destination's fault, not the upstream's
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := closed.Addr().String()
	closed.Close()
	if g, _ := state(dead); g != "closed" {
		t.Fatalf("a refusing probe target must not open a healthy upstream, got %s", g)
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range f[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	if out == nil {
		return nil, errors.New("no such host")
	}
	return out, nil
}

func TestResolveACLChecksResolvedAddressesAndPinsDirect(t *testing.T) {
	echo := echoServer(t) // 127.0.0.1:port
	_, port, _ := net.SplitHostPort(echo)
	rules, _ := acl.Parse(strings.NewReader("deny 10.0.0.0/8\n"))
	res := fakeResolver{
		"evil.test": {"93.184.216.34", "10.1.2.3"}, // one bad address is enough to deny
		"fine.test": {"127.0.0.1"},                 // not in the deny list, and only reachable by pinning
		"gone.test": nil,
	}
	dial := func(s *Server, name string) error {
		h := startServer(t, s)
		c, err := mustUp(t, "socks5://"+h).Dial(context.Background(), name+":"+port)
		if err == nil {
			roundTrip(t, c)
			c.Close()
		}
		return err
	}
	// without resolution the name slips past the IP rule (then fails to resolve in the OS, which is the gap)
	off := &Server{Pool: directPool(t), ACL: rules, Resolver: res}
	if err := dial(off, "evil.test"); err == nil || strings.Contains(err.Error(), "reply code 2") {
		t.Fatalf("without -acl-resolve the name is not ACL-checked, got %v", err)
	}
	on := &Server{Pool: directPool(t), ACL: rules, Resolver: res, ResolveACL: true}
	if err := dial(on, "evil.test"); err == nil || !strings.Contains(err.Error(), "reply code 2") {
		t.Fatalf("a name resolving to a denied address must get SOCKS5 'not allowed', got %v", err)
	}
	if err := dial(on, "fine.test"); err != nil {
		t.Fatalf("allowed name must connect through the pinned address: %v", err)
	}
	if err := dial(on, "gone.test"); err == nil {
		t.Fatal("unresolvable name must fail")
	}
}

func TestPlainHTTPForwarding(t *testing.T) {
	var gotAuth, gotConn, gotProxyConn, gotBody, gotHost, gotURI string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotConn, gotProxyConn = r.Header.Get("Proxy-Authorization"), r.Header.Get("Proxy-Connection"), r.Header.Get("Proxy-Connection")
		b, _ := io.ReadAll(r.Body)
		gotBody, gotHost, gotURI = string(b), r.Host, r.RequestURI
		w.Header().Set("X-Origin", "yes")
		w.WriteHeader(201)
		io.WriteString(w, "hello from origin")
	}))
	defer origin.Close()
	h := startServer(t, &Server{Pool: directPool(t), Auth: NewCredentials("u", "p")})
	proxyURL, _ := url.Parse("http://u:p@" + h)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	resp, err := client.Post(origin.URL+"/path?q=1", "text/plain", strings.NewReader("body-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != "hello from origin" || resp.Header.Get("X-Origin") != "yes" {
		t.Fatalf("response not relayed: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if gotBody != "body-bytes" || gotURI != "/path?q=1" || gotHost != strings.TrimPrefix(origin.URL, "http://") {
		t.Fatalf("origin saw body=%q uri=%q host=%q", gotBody, gotURI, gotHost)
	}
	if gotAuth != "" || gotProxyConn != "" {
		t.Fatalf("proxy-only headers leaked to the origin: auth=%q proxy-connection=%q conn=%q", gotAuth, gotProxyConn, gotConn)
	}

	// without credentials the proxy answers 407, even for plain HTTP
	bare := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: h})}, Timeout: 5 * time.Second}
	resp, err = bare.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 407 {
		t.Fatalf("want 407, got %d", resp.StatusCode)
	}
}

func TestPlainHTTPForwardingRespectsACLAndOriginForm(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer origin.Close()
	rules, _ := acl.Parse(strings.NewReader("deny private\n"))
	h := startServer(t, &Server{Pool: directPool(t), ACL: rules})
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: h})}, Timeout: 5 * time.Second}
	resp, err := client.Get(origin.URL) // origin is on 127.0.0.1: private
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("ACL must apply to forwarded requests: got %d", resp.StatusCode)
	}
	// an origin-form request (not a proxy request) is refused, not served
	c, _ := net.Dial("tcp", h)
	defer c.Close()
	io.WriteString(c, "GET /index HTTP/1.1\r\nHost: example.com\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 12)
	io.ReadFull(c, buf)
	if string(buf[9:12]) != "405" {
		t.Fatalf("want 405, got %q", buf)
	}
}

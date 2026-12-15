// Package proxy serves SOCKS5 and HTTP CONNECT clients and relays them through a pool.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/omerdikyol/hopper/internal/acl"
	"github.com/omerdikyol/hopper/internal/metrics"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Server accepts SOCKS5 and HTTP CONNECT on one port (first byte 0x05 = SOCKS5).
type Server struct {
	Pool    *pool.Pool // used when no Router is set
	Log     *log.Logger
	Auth    *Credentials     // nil = open listener (keep it on loopback)
	Metrics *metrics.Metrics // nil = no instrumentation
	ACL     *acl.ACL         // nil = every destination allowed

	// ResolveACL makes the proxy resolve hostname targets itself and apply the
	// ACL to every address they resolve to (deny if any is denied). Direct
	// upstreams then connect to the checked address instead of resolving the
	// name again, closing the DNS-rebinding gap; proxy upstreams still resolve
	// the name themselves, so the check is advisory for them.
	ResolveACL bool
	Resolver   Resolver // nil = net.DefaultResolver

	// Limits; zero values mean "no limit" except DialBudget (default 30s).
	IdleTimeout  time.Duration // close a tunnel after this long without data in either direction
	MaxConns     int           // concurrent client connections
	MaxPerClient int           // concurrent client connections per client IP
	DialBudget   time.Duration // total time to find a working upstream for one request

	policy atomic.Pointer[policy]
	polMu  sync.Mutex // serialises SetRouter/SetACL read-modify-write

	mu      sync.Mutex
	closing bool // no new client connections
	forced  bool // drain deadline passed: no new upstream connections either
	force   context.Context
	cancel  context.CancelFunc
	lns     []net.Listener
	conns   map[net.Conn]struct{}
	nconn   int
	perIP   map[string]int
	wg      sync.WaitGroup
}

// Resolver is the part of *net.Resolver the proxy needs; tests substitute a fake.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Router picks the pool that serves a destination host. It is consulted for
// every connection, so an atomically swapped Router gives hot reload: new
// connections see the new pools, running ones finish on the old.
type Router interface{ Pool(host string) *pool.Pool }

// policy is what a connection is checked and routed with. The router and the
// ACL are swapped together and loaded once per connection, so a reload can
// never be seen half applied (new ACL with old routes, or the reverse).
type policy struct {
	router Router
	acl    *acl.ACL
}

func (s *Server) loadPolicy() policy {
	if p := s.policy.Load(); p != nil {
		return *p
	}
	return policy{}
}

// SetPolicy installs a router and ACL atomically; safe while serving. A nil
// ACL allows everything.
func (s *Server) SetPolicy(r Router, a *acl.ACL) {
	if a == nil {
		a = &acl.ACL{}
	}
	s.policy.Store(&policy{r, a})
}

// SetRouter replaces only the router, keeping the current ACL.
func (s *Server) SetRouter(r Router) {
	s.polMu.Lock()
	defer s.polMu.Unlock()
	s.SetPolicy(r, s.loadPolicy().acl)
}

// SetACL replaces only the ACL, keeping the current router.
func (s *Server) SetACL(a *acl.ACL) {
	s.polMu.Lock()
	defer s.polMu.Unlock()
	s.SetPolicy(s.loadPolicy().router, a)
}

func (p policy) rules(fallback *acl.ACL) *acl.ACL {
	if p.acl != nil {
		return p.acl
	}
	return fallback
}

func (p policy) poolFor(host string, fallback *pool.Pool) *pool.Pool {
	if p.router != nil {
		return p.router.Pool(host)
	}
	return fallback
}

// ErrServerClosed is returned by Serve after Shutdown.
var ErrServerClosed = errors.New("proxy: server closed")

var (
	errDenied   = errors.New("destination denied by ACL")
	errAuth     = errors.New("authentication failed")
	errShutdown = errors.New("server is shutting down")
)

func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		ln.Close()
		return ErrServerClosed
	}
	s.lns = append(s.lns, ln)
	s.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if closing {
				return ErrServerClosed
			}
			return err
		}
		if !s.trackConn(c) {
			c.Close()
			continue
		}
		key := clientKey(c)
		if reason := s.admit(key); reason != "" {
			s.Metrics.Rejected(reason)
			s.Log.Printf("%s rejected: %s", c.RemoteAddr(), reason)
			s.untrack(c)
			s.wg.Done()
			continue
		}
		go func() {
			defer s.wg.Done()
			defer s.release(key)
			defer s.untrack(c)
			s.handle(c)
		}()
	}
}

// admit enforces MaxConns and MaxPerClient; "" means admitted.
func (s *Server) admit(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.MaxConns > 0 && s.nconn >= s.MaxConns {
		return "rejected_max_conns"
	}
	if s.MaxPerClient > 0 && s.perIP[key] >= s.MaxPerClient {
		return "rejected_per_client"
	}
	if s.perIP == nil {
		s.perIP = map[string]int{}
	}
	s.nconn++
	s.perIP[key]++
	return ""
}

func (s *Server) release(key string) {
	s.mu.Lock()
	s.nconn--
	if s.perIP[key]--; s.perIP[key] <= 0 {
		delete(s.perIP, key)
	}
	s.mu.Unlock()
}

// trackConn is track plus wg.Add in the same critical section that saw
// closing == false, so Shutdown's wg.Wait can never miss a handler that is
// about to start. The caller must call wg.Done when the connection ends.
func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

// forceContext is cancelled when a drain deadline passes, so dials in
// progress stop instead of outliving Shutdown.
func (s *Server) forceContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.force == nil {
		s.force, s.cancel = context.WithCancel(context.Background())
	}
	return s.force
}

// trackUpstream registers an upstream connection so a forced shutdown can
// close it. Unlike trackConn it still succeeds while draining: a request
// that was already past accept must be allowed to finish.
func (s *Server) trackUpstream(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forced {
		return false
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	c.Close()
}

// Shutdown stops accepting, then waits for in-flight connections to finish.
// If ctx ends first, the remaining connections are closed and ctx.Err() returned.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	for _, ln := range s.lns {
		ln.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.forceContext() // make sure it exists, then cancel it
		s.mu.Lock()
		s.forced = true
		s.cancel()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	// Cap what an unauthenticated client can make us buffer: http.ReadRequest
	// has no header limit of its own. Lifted once the handshake is done, so
	// tunnel bytes already buffered in br are not affected.
	lim := &limitedReader{r: c, n: maxHandshake}
	br := bufio.NewReader(lim)
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	b, err := br.Peek(1)
	if err != nil {
		return
	}
	proto := "http"
	if b[0] == 5 {
		proto = "socks5"
	}
	s.Metrics.Accepted(proto)
	result := "ok"
	defer func() { s.Metrics.Done(result) }()

	var target string
	var reply func(ok bool, err error)
	var fwd *http.Request
	var udp bool
	if proto == "socks5" {
		target, reply, udp, err = socks5Accept(br, c, s.Auth)
	} else {
		target, reply, fwd, err = connectAccept(br, c, s.Auth)
	}
	if err != nil {
		result = "bad_request"
		if errors.Is(err, errAuth) {
			result = "auth_failed"
		}
		s.Log.Printf("handshake from %s: %v", c.RemoteAddr(), err)
		return
	}
	c.SetReadDeadline(time.Time{})
	lim.n = -1
	pol := s.loadPolicy()
	if udp {
		result = s.handleUDP(c, br, pol, reply)
		return
	}
	h, p, err := acl.SplitHostPort(target)
	if err != nil {
		result = "bad_request"
		reply(false, err)
		return
	}
	if ok, rule := pol.rules(s.ACL).Allowed(h, p); !ok {
		result = "denied"
		s.Log.Printf("%s -> %s denied by %q", c.RemoteAddr(), target, rule)
		reply(false, errDenied)
		return
	}
	pinned := ""
	if s.ResolveACL && net.ParseIP(h) == nil {
		ip, rule, err := s.resolveAllowed(pol.rules(s.ACL), h, p)
		if err != nil {
			result = "denied"
			if !errors.Is(err, errDenied) {
				result = "dial_failed"
			}
			s.Log.Printf("%s -> %s refused: %v %s", c.RemoteAddr(), target, err, rule)
			reply(false, err)
			return
		}
		pinned = net.JoinHostPort(ip.String(), strconv.Itoa(p))
	}
	m, rc, err := s.dial(pol.poolFor(h, s.Pool), clientKey(c), target, pinned)
	if err == nil && !s.trackUpstream(rc) { // checked before replying OK, so the client is never told yes and then dropped
		rc.Close()
		err = errShutdown
	}
	reply(err == nil, err)
	if err != nil {
		result = "dial_failed"
		if errors.Is(err, errShutdown) {
			result = "shutdown"
		}
		s.Log.Printf("%s -> %s failed: %v", c.RemoteAddr(), target, err)
		return
	}
	defer s.untrack(rc)
	defer m.Acquire()()
	s.Log.Printf("%s -> %s via %s", c.RemoteAddr(), target, m.Up.Raw)
	if fwd != nil {
		up, down := forward(c, rc, fwd, s.IdleTimeout)
		s.Metrics.Bytes(up, down)
		return
	}
	up, down := relay(c, br, rc, s.IdleTimeout)
	s.Metrics.Bytes(up, down)
}

// forward sends one plain-HTTP request through rc and streams the response
// back until the origin closes (the request carries Connection: close). The
// request body is streamed from the client, not buffered.
func forward(c, rc net.Conn, req *http.Request, idle time.Duration) (up, down int64) {
	cw := &countWriter{w: rc}
	if err := req.Write(cw); err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return cw.n, 0
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	down, _ = copyIdle(c, rc, rc, idle, &last)
	return cw.n, down
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

const maxHandshake = 64 << 10

// limitedReader fails reads once n bytes have been consumed; n < 0 disables the cap.
type limitedReader struct {
	r io.Reader
	n int
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return l.r.Read(p)
	}
	if l.n == 0 {
		return 0, errors.New("handshake larger than 64 KiB")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= n
	return n, err
}

func clientKey(c net.Conn) string {
	if h, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		return h
	}
	return c.RemoteAddr().String()
}

// resolveAllowed resolves host and applies the ACL to every address; it
// returns the first address for pinning direct dials.
func (s *Server) resolveAllowed(rules *acl.ACL, host string, port int) (netip.Addr, string, error) {
	r := s.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(s.forceContext(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, "", fmt.Errorf("resolve %s: %v", host, err)
	}
	for _, ip := range ips {
		if ok, rule := rules.Allowed(ip.String(), port); !ok {
			return netip.Addr{}, rule, fmt.Errorf("%w: %s resolves to %s", errDenied, host, ip)
		}
	}
	return ips[0], "", nil
}

// dial tries each upstream once, in the pool's order, until one connects.
// pinned, if set, is the already-checked ip:port that direct upstreams use.
func (s *Server) dial(pl *pool.Pool, key, target, pinned string) (*pool.Member, net.Conn, error) {
	var errs []string
	budget := s.DialBudget
	if budget <= 0 {
		budget = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(s.forceContext(), budget)
	defer cancel() // the budget covers every upstream tried for this request
	ordered, trial := pl.OrderTrial(key)
	for _, m := range ordered {
		if ctx.Err() != nil {
			errs = append(errs, "dial budget exhausted")
			break
		}
		start := time.Now()
		dst := target
		if pinned != "" && m.Up.Scheme == "direct" {
			dst = pinned
		}
		rc, err := m.Up.Dial(ctx, dst)
		var te upstream.TargetError
		if !errors.As(err, &te) {
			s.Metrics.Dial(m.Up.Raw, time.Since(start), err)
		}
		if err == nil {
			pl.Success(m, time.Since(start))
			return m, rc, nil
		}
		if errors.As(err, &te) {
			return nil, nil, err // destination problem: keep the hop healthy, don't retry others
		}
		if m == trial {
			pl.FailTrial(m)
		} else {
			pl.Fail(m)
		}
		errs = append(errs, m.Up.Raw+": "+err.Error())
	}
	return nil, nil, errors.New(strings.Join(errs, "; "))
}

// relay copies both directions until each side finishes. With idle > 0 a
// tunnel is closed after that long with no data in EITHER direction (a long
// one-way download keeps it alive), which also frees the two goroutines when
// a peer goes silent without a FIN. A copy error (reset, write timeout) closes
// both sides so the other goroutine cannot linger on a dead pair.
func relay(c net.Conn, br *bufio.Reader, rc net.Conn, idle time.Duration) (up, down int64) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst, srcConn net.Conn, src io.Reader, n *int64) {
		defer wg.Done()
		var err error
		*n, err = copyIdle(dst, srcConn, src, idle, &last)
		if err != nil {
			c.Close()
			rc.Close()
			return
		}
		if t, ok := dst.(interface{ CloseWrite() error }); ok { // *net.TCPConn and *tls.Conn
			t.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go half(rc, c, br, &up) // br may hold bytes the client sent right after the handshake
	go half(c, rc, rc, &down)
	wg.Wait()
	return up, down
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func copyIdle(dst, srcConn net.Conn, src io.Reader, idle time.Duration, last *atomic.Int64) (n int64, err error) {
	if idle <= 0 {
		return io.Copy(dst, src)
	}
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		srcConn.SetReadDeadline(time.Now().Add(idle))
		nr, rerr := src.Read(buf)
		if nr > 0 {
			last.Store(time.Now().UnixNano())
			dst.SetWriteDeadline(time.Now().Add(idle))
			nw, werr := dst.Write(buf[:nr])
			n += int64(nw)
			if werr != nil {
				return n, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return n, nil
			}
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < idle {
				continue // this direction was quiet, the other one is not
			}
			return n, rerr
		}
	}
}

func socks5Accept(br *bufio.Reader, c net.Conn, auth *Credentials) (target string, reply func(bool, error), udp bool, err error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return "", nil, false, err
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", nil, false, err
	}
	want := byte(0) // no authentication
	if auth != nil {
		want = 2 // username/password, RFC 1929
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == want
	}
	if !offered {
		c.Write([]byte{5, 0xff})
		if auth != nil {
			return "", nil, false, fmt.Errorf("socks5: client offered no credentials: %w", errAuth)
		}
		return "", nil, false, fmt.Errorf("socks5: client did not offer method %d", want)
	}
	c.Write([]byte{5, want})
	if auth != nil {
		if err := socks5Login(br, c, auth); err != nil {
			return "", nil, false, err
		}
	}
	var r [4]byte
	if _, err := io.ReadFull(br, r[:]); err != nil {
		return "", nil, false, err
	}
	if r[0] != 5 || r[2] != 0 {
		return "", nil, false, errors.New("socks5: malformed request")
	}
	if r[1] != 1 && r[1] != 3 { // CONNECT, UDP ASSOCIATE
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, false, fmt.Errorf("socks5: command %d unsupported", r[1])
	}
	var host string
	switch r[3] {
	case 1, 4:
		ip := make([]byte, map[byte]int{1: 4, 4: 16}[r[3]])
		if _, err := io.ReadFull(br, ip); err != nil {
			return "", nil, false, err
		}
		host = net.IP(ip).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return "", nil, false, err
		}
		d := make([]byte, l)
		if _, err := io.ReadFull(br, d); err != nil {
			return "", nil, false, err
		}
		host = string(d)
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, false, errors.New("socks5: bad address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(br, p[:]); err != nil {
		return "", nil, false, err
	}
	port := int(p[0])<<8 | int(p[1])
	if r[1] == 3 {
		// UDP ASSOCIATE: the address is where the client will send datagrams
		// from (often 0.0.0.0:0 = unknown); it is a hint, not a destination.
		return "", func(ok bool, err error) { c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) }, true, nil
	}
	if port == 0 || !upstream.ValidHost(host) {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, false, fmt.Errorf("socks5: bad target %q:%d", host, port)
	}
	target = net.JoinHostPort(host, strconv.Itoa(port))
	return target, func(ok bool, err error) {
		code := byte(0)
		switch {
		case ok:
		case errors.Is(err, errDenied):
			code = 2 // connection not allowed by ruleset
		default:
			code = 5 // connection refused
		}
		c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	}, false, nil
}

func socks5Login(br *bufio.Reader, c net.Conn, auth *Credentials) error {
	ver, err := br.ReadByte()
	if err != nil || ver != 1 {
		return errors.New("socks5: bad auth version")
	}
	read := func() (string, error) {
		n, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		b := make([]byte, n)
		_, err = io.ReadFull(br, b)
		return string(b), err
	}
	user, err := read()
	if err != nil {
		return err
	}
	pass, err := read()
	if err != nil {
		return err
	}
	if !auth.Check(user, pass) {
		c.Write([]byte{1, 1})
		return fmt.Errorf("socks5: %w", errAuth)
	}
	_, err = c.Write([]byte{1, 0})
	return err
}

// connectAccept parses an HTTP proxy request. CONNECT returns a tunnel
// target; a plain "GET http://host/..." style request returns the same plus
// the request to forward (fwd != nil), which the caller sends through the
// chosen upstream instead of tunnelling.
func connectAccept(br *bufio.Reader, c net.Conn, auth *Credentials) (target string, reply func(bool, error), fwd *http.Request, err error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", nil, nil, err
	}
	if auth != nil && !auth.checkBasic(req.Header.Get("Proxy-Authorization")) {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"hopper\"\r\nContent-Length: 0\r\n\r\n")
		return "", nil, nil, fmt.Errorf("http: %w", errAuth)
	}
	bad := func(format string, a ...any) (string, func(bool, error), *http.Request, error) {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return "", nil, nil, fmt.Errorf(format, a...)
	}
	failure := func(ok bool, err error) {
		if errors.Is(err, errDenied) {
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		} else {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		}
	}
	if req.Method == http.MethodConnect {
		h, ps, err := net.SplitHostPort(req.RequestURI) // authority-form only: host:port
		port, perr := strconv.ParseUint(ps, 10, 16)
		if err != nil || perr != nil || port == 0 || !upstream.ValidHost(h) {
			return bad("http: bad CONNECT target %q", req.RequestURI)
		}
		return net.JoinHostPort(h, ps), func(ok bool, err error) {
			if ok {
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				return
			}
			failure(ok, err)
		}, nil, nil
	}
	// plain HTTP forwarding: absolute-form request line, http scheme only
	if !req.URL.IsAbs() || req.URL.Scheme != "http" {
		io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n")
		return "", nil, nil, fmt.Errorf("http: %s %q is neither CONNECT nor an absolute http:// request", req.Method, req.RequestURI)
	}
	h, ps := req.URL.Hostname(), req.URL.Port()
	if ps == "" {
		ps = "80"
	}
	if port, perr := strconv.ParseUint(ps, 10, 16); perr != nil || port == 0 || !upstream.ValidHost(h) {
		return bad("http: bad request target %q", req.RequestURI)
	}
	// Hop-by-hop and proxy-only headers must not reach the origin; one request
	// per upstream connection keeps framing simple (Connection: close).
	for _, k := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		req.Header.Del(k)
	}
	req.RequestURI, req.Close, req.Host = "", true, req.URL.Host
	return net.JoinHostPort(h, ps), func(ok bool, err error) {
		if !ok {
			failure(ok, err)
		}
	}, req, nil
}

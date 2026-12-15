// Command loadtest runs end-to-end load, strategy, chaos, and memory benchmarks
// against a compiled hopper binary using in-process fake SOCKS5 upstreams and
// local TCP echo targets.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultClients    = 64
	defaultDuration   = 10 * time.Second
	throughputPayload = 2 << 20   // 2 MiB written and echoed per connection
	strategyPayload   = 256 << 10 // 256 KiB per connection
	strategyRate      = 200       // max connections/sec in strategy comparison (avoids loopback TIME_WAIT exhaustion)
	chaosPayload      = 128 << 10 // 128 KiB per connection
	chaosRate         = 200       // max connections/sec in chaos scenario
	memoryTunnels     = 2000
)

func main() {
	duration := flag.Duration("duration", defaultDuration, "duration for throughput and per-strategy/chaos phases")
	clients := flag.Int("clients", defaultClients, "number of concurrent client goroutines")
	hopperBin := flag.String("hopper", "hopper", "path to the compiled hopper binary")
	outPath := flag.String("out", "", "path to write markdown report (default stdout)")
	flag.Parse()

	if *clients < 1 {
		fatalf("-clients must be >= 1")
	}
	if *duration <= 0 {
		fatalf("-duration must be > 0")
	}

	binPath, err := resolveBinary(*hopperBin)
	if err != nil {
		fatalf("hopper binary: %v", err)
	}

	raiseNofile(16384)

	echo, err := startEchoPool(4)
	if err != nil {
		fatalf("start echo targets: %v", err)
	}
	defer echo.Close()

	var report strings.Builder
	fmt.Fprintf(&report, "## Load & Chaos Test Report\n\n")
	fmt.Fprintf(&report, "- **Binary:** `%s`\n", binPath)
	fmt.Fprintf(&report, "- **Clients:** `%d`\n", *clients)
	fmt.Fprintf(&report, "- **Duration:** `%s`\n\n", *duration)

	// Run memory first so 2000 concurrent tunnels are measured on a clean loopback port table.
	fmt.Fprintf(os.Stderr, "[1/4] running memory scenario (%d idle tunnels)...\n", memoryTunnels)
	mem, err := runMemory(binPath, echo, memoryTunnels)
	if err != nil {
		fatalf("memory scenario: %v", err)
	}

	fmt.Fprintf(os.Stderr, "[2/4] running throughput scenario (%d clients, %s)...\n", *clients, *duration)
	tp, err := runThroughput(binPath, echo, *clients, *duration)
	if err != nil {
		fatalf("throughput scenario: %v", err)
	}

	fmt.Fprintf(os.Stderr, "[3/4] running strategy comparison (%s per strategy)...\n", *duration)
	strats, err := runStrategies(binPath, echo, *clients, *duration)
	if err != nil {
		fatalf("strategy scenario: %v", err)
	}

	fmt.Fprintf(os.Stderr, "[4/4] running chaos scenario...\n")
	ch, err := runChaos(binPath, echo, *clients, *duration)
	if err != nil {
		fatalf("chaos scenario: %v", err)
	}

	writeThroughputSection(&report, tp, *clients, *duration)
	writeStrategySection(&report, strats, *duration)
	writeChaosSection(&report, ch)
	writeMemorySection(&report, mem)

	output := report.String()
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fatalf("mkdir for output: %v", err)
		}
		if err := os.WriteFile(*outPath, []byte(output), 0o644); err != nil {
			fatalf("write %s: %v", *outPath, err)
		}
		fmt.Fprintf(os.Stderr, "wrote report to %s\n", *outPath)
		return
	}
	fmt.Print(output)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "loadtest: "+format+"\n", args...)
	os.Exit(1)
}

func resolveBinary(p string) (string, error) {
	if strings.ContainsRune(p, os.PathSeparator) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		st, err := os.Stat(abs)
		if err != nil {
			return "", err
		}
		if st.IsDir() {
			return "", fmt.Errorf("%s is a directory", abs)
		}
		return abs, nil
	}
	return exec.LookPath(p)
}

func raiseNofile(target uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return
	}
	if rl.Cur >= target {
		return
	}
	if rl.Max < target {
		rl.Cur = rl.Max
	} else {
		rl.Cur = target
	}
	_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
}

// --- Local TCP echo pool ---

type echoPool struct {
	lns   []net.Listener
	addrs []string
	next  atomic.Uint64
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func startEchoPool(n int) (*echoPool, error) {
	ep := &echoPool{conns: map[net.Conn]struct{}{}}
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			ep.Close()
			return nil, err
		}
		ep.lns = append(ep.lns, ln)
		ep.addrs = append(ep.addrs, ln.Addr().String())
		go ep.serve(ln)
	}
	return ep, nil
}

func (ep *echoPool) Addr() string {
	idx := ep.next.Add(1) - 1
	return ep.addrs[idx%uint64(len(ep.addrs))]
}

func (ep *echoPool) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ep.mu.Lock()
		ep.conns[c] = struct{}{}
		ep.mu.Unlock()
		go func(conn net.Conn) {
			defer func() {
				ep.mu.Lock()
				delete(ep.conns, conn)
				ep.mu.Unlock()
				conn.Close()
			}()
			_, _ = io.Copy(conn, conn)
		}(c)
	}
}

func (ep *echoPool) Close() {
	for _, ln := range ep.lns {
		ln.Close()
	}
	ep.mu.Lock()
	for c := range ep.conns {
		c.Close()
	}
	ep.conns = map[net.Conn]struct{}{}
	ep.mu.Unlock()
}

// --- In-process minimal SOCKS5 CONNECT upstream ---

type fakeUpstream struct {
	addr  string
	delay time.Duration

	mu         sync.Mutex
	ln         net.Listener
	closed     bool
	stopCh     chan struct{}
	conns      map[net.Conn]struct{}
	handshakes atomic.Int64
}

func newFakeUpstream(delay time.Duration) (*fakeUpstream, error) {
	u := &fakeUpstream{
		delay: delay,
		conns: map[net.Conn]struct{}{},
	}
	if err := u.Start(); err != nil {
		return nil, err
	}
	return u, nil
}

func (u *fakeUpstream) Addr() string { return u.addr }

func (u *fakeUpstream) URL(weight int) string {
	if weight > 0 {
		return fmt.Sprintf("socks5://%s?weight=%d", u.addr, weight)
	}
	return fmt.Sprintf("socks5://%s", u.addr)
}

func (u *fakeUpstream) BaseURL() string {
	return fmt.Sprintf("socks5://%s", u.addr)
}

func (u *fakeUpstream) Start() error {
	listenAddr := u.addr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	u.mu.Lock()
	u.addr = ln.Addr().String()
	u.ln = ln
	u.closed = false
	u.stopCh = make(chan struct{})
	u.mu.Unlock()

	go u.acceptLoop(ln)
	return nil
}

func (u *fakeUpstream) Kill() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	if u.stopCh != nil {
		close(u.stopCh)
	}
	if u.ln != nil {
		u.ln.Close()
	}
	for c := range u.conns {
		c.Close()
	}
	u.conns = map[net.Conn]struct{}{}
	u.mu.Unlock()
}

func (u *fakeUpstream) Count() int64 { return u.handshakes.Load() }

func (u *fakeUpstream) track(c net.Conn) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		c.Close()
		return false
	}
	u.conns[c] = struct{}{}
	return true
}

func (u *fakeUpstream) untrack(c net.Conn) {
	u.mu.Lock()
	delete(u.conns, c)
	u.mu.Unlock()
	c.Close()
}

func closeReset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	c.Close()
}

func (u *fakeUpstream) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if !u.track(c) {
			continue
		}
		go u.handleConn(c)
	}
}

func (u *fakeUpstream) handleConn(c net.Conn) {
	defer u.untrack(c)

	u.mu.Lock()
	stopCh := u.stopCh
	u.mu.Unlock()

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0}) {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 {
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])

	if u.delay > 0 {
		t := time.NewTimer(u.delay)
		select {
		case <-t.C:
		case <-stopCh:
			t.Stop()
			return
		}
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	rc, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if !u.track(rc) {
		return
	}
	defer func() {
		u.mu.Lock()
		delete(u.conns, rc)
		u.mu.Unlock()
		closeReset(rc)
	}()

	u.handshakes.Add(1)
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	relayOne := func(dst, src net.Conn, isTargetDst bool) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if isTargetDst {
			// Never CloseWrite on targetConn: client already read the full echo before
			// closing, so resetting avoids putting upstream->echo in TIME_WAIT.
			closeReset(dst)
			if err != nil {
				src.Close()
			}
			return
		}
		if err != nil {
			dst.Close()
			closeReset(src)
			return
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go relayOne(rc, c, true)
	go relayOne(c, rc, false)
	wg.Wait()
}

// --- Client-side SOCKS5 CONNECT helper ---

func dialSOCKS5(ctx context.Context, proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, time.Duration, error) {
	t0 := time.Now()
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, 0, err
	}
	dl := time.Now().Add(timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = c.SetDeadline(dl)

	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		c.Close()
		return nil, 0, err
	}
	var authRep [2]byte
	if _, err := io.ReadFull(c, authRep[:]); err != nil {
		c.Close()
		return nil, 0, err
	}
	if authRep[0] != 5 || authRep[1] != 0 {
		c.Close()
		return nil, 0, fmt.Errorf("socks5 auth reply %v", authRep)
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		c.Close()
		return nil, 0, err
	}

	req := make([]byte, 0, 32)
	req = append(req, 5, 1, 0)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 1)
			req = append(req, ip4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, 0, err
	}

	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		c.Close()
		return nil, 0, err
	}
	if rep[0] != 5 {
		c.Close()
		return nil, 0, fmt.Errorf("socks5 bad reply version %d", rep[0])
	}
	switch rep[3] {
	case 1:
		if _, err := io.CopyN(io.Discard, c, 6); err != nil {
			c.Close()
			return nil, 0, err
		}
	case 4:
		if _, err := io.CopyN(io.Discard, c, 18); err != nil {
			c.Close()
			return nil, 0, err
		}
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			c.Close()
			return nil, 0, err
		}
		if _, err := io.CopyN(io.Discard, c, int64(l[0])+2); err != nil {
			c.Close()
			return nil, 0, err
		}
	default:
		c.Close()
		return nil, 0, fmt.Errorf("socks5 bad reply atyp %d", rep[3])
	}
	if rep[1] != 0 {
		c.Close()
		return nil, 0, fmt.Errorf("socks5 connect failed code %d", rep[1])
	}
	_ = c.SetDeadline(time.Time{})
	return c, time.Since(t0), nil
}

// --- Hopper subprocess & admin scraper ---

type hopperConfig struct {
	Listen       string                 `json:"listen"`
	Admin        string                 `json:"admin"`
	DrainTimeout string                 `json:"drain_timeout,omitempty"`
	DefaultGroup string                 `json:"default_group"`
	Limits       hopperLimits           `json:"limits"`
	Groups       map[string]hopperGroup `json:"groups"`
}

type hopperLimits struct {
	IdleTimeout  string `json:"idle_timeout,omitempty"`
	DialBudget   string `json:"dial_budget,omitempty"`
	MaxConns     int    `json:"max_conns"`
	MaxPerClient int    `json:"max_conns_per_client"`
}

type hopperGroup struct {
	Upstreams     []string `json:"upstreams"`
	Strategy      string   `json:"strategy"`
	Cooldown      string   `json:"cooldown,omitempty"`
	Threshold     int      `json:"threshold,omitempty"`
	ProbeInterval string   `json:"probe_interval,omitempty"`
}

type hopperProc struct {
	cmd       *exec.Cmd
	listen    string
	admin     string
	cfgFile   string
	http      *http.Client
	stderrBuf *ringBuffer
}

type ringBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > r.max {
		r.buf = append([]byte(nil), r.buf[len(r.buf)-r.max:]...)
	}
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.buf)
}

func freeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr, nil
}

func startHopper(binPath string, cfg hopperConfig) (*hopperProc, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		listenAddr, err := freeLoopbackAddr()
		if err != nil {
			return nil, err
		}
		adminAddr, err := freeLoopbackAddr()
		if err != nil {
			return nil, err
		}
		cfg.Listen = listenAddr
		cfg.Admin = adminAddr

		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return nil, err
		}
		f, err := os.CreateTemp("", "hopper-loadtest-*.json")
		if err != nil {
			return nil, err
		}
		cfgPath := f.Name()
		if _, err := f.Write(raw); err != nil {
			f.Close()
			os.Remove(cfgPath)
			return nil, err
		}
		f.Close()

		rb := &ringBuffer{max: 16 << 10}
		cmd := exec.Command(binPath, "-config", cfgPath)
		cmd.Stdout = io.Discard
		cmd.Stderr = rb
		if err := cmd.Start(); err != nil {
			os.Remove(cfgPath)
			return nil, err
		}

		hp := &hopperProc{
			cmd:       cmd,
			listen:    listenAddr,
			admin:     adminAddr,
			cfgFile:   cfgPath,
			http:      &http.Client{Timeout: 2 * time.Second},
			stderrBuf: rb,
		}
		if err := hp.waitReady(5 * time.Second); err != nil {
			lastErr = fmt.Errorf("%v (stderr: %s)", err, strings.TrimSpace(rb.String()))
			hp.Stop()
			continue
		}
		return hp, nil
	}
	return nil, lastErr
}

func (h *hopperProc) waitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	healthURL := fmt.Sprintf("http://%s/healthz", h.admin)
	for time.Now().Before(deadline) {
		resp, err := h.http.Get(healthURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				c, derr := net.DialTimeout("tcp", h.listen, 200*time.Millisecond)
				if derr == nil {
					c.Close()
					return nil
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("hopper not ready within %s", timeout)
}

func (h *hopperProc) Stop() {
	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- h.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = h.cmd.Process.Kill()
			<-done
		}
	}
	if h.cfgFile != "" {
		_ = os.Remove(h.cfgFile)
	}
}

func (h *hopperProc) PID() int {
	if h.cmd == nil || h.cmd.Process == nil {
		return 0
	}
	return h.cmd.Process.Pid
}

type poolSnapshot struct {
	Upstream  string     `json:"upstream"`
	State     string     `json:"state"`
	Active    int64      `json:"active"`
	LatencyNS int64      `json:"latency_ns"`
	Weight    int        `json:"weight"`
	OpenUntil *time.Time `json:"open_until,omitempty"`
}

func (h *hopperProc) Pools() (map[string][]poolSnapshot, error) {
	resp, err := h.http.Get(fmt.Sprintf("http://%s/pools", h.admin))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("/pools status %d", resp.StatusCode)
	}
	var out map[string][]poolSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func (h *hopperProc) Metrics() (string, error) {
	resp, err := h.http.Get(fmt.Sprintf("http://%s/metrics", h.admin))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// parseMetricSeries parses metric lines matching name and extracts label->value or full label string->value.
func parsePromCounter(metricsText, metricName, labelKey string) map[string]uint64 {
	res := map[string]uint64{}
	prefix := metricName + "{"
	for _, line := range strings.Split(metricsText, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		braceEnd := strings.IndexByte(line, '}')
		if braceEnd < 0 {
			continue
		}
		labels := line[len(prefix):braceEnd]
		valStr := strings.TrimSpace(line[braceEnd+1:])
		v, err := strconv.ParseUint(valStr, 10, 64)
		if err != nil {
			continue
		}
		k := extractLabel(labels, labelKey)
		if k != "" {
			res[k] = v
		}
	}
	return res
}

func parsePromGaugeInt(metricsText, metricName string) (int64, bool) {
	prefix := metricName + " "
	for _, line := range strings.Split(metricsText, "\n") {
		if strings.HasPrefix(line, prefix) {
			v, err := strconv.ParseInt(strings.TrimSpace(line[len(prefix):]), 10, 64)
			if err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func extractLabel(labels, key string) string {
	needle := key + `="`
	idx := strings.Index(labels, needle)
	if idx < 0 {
		return ""
	}
	rest := labels[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// --- Scenario (a): Throughput ---

type throughputResult struct {
	ConnsOK      int64
	ConnsFailed  int64
	PayloadBytes int64
	RelayedBytes int64
	Elapsed      time.Duration
	ConnsPerSec  float64
	PayloadMBps  float64
	RelayedMBps  float64
	P50          time.Duration
	P95          time.Duration
	P99          time.Duration
	HopperBytes  uint64
}

func runThroughput(binPath string, echo *echoPool, clients int, dur time.Duration) (*throughputResult, error) {
	const numUpstreams = 4
	ups := make([]*fakeUpstream, numUpstreams)
	upURLs := make([]string, numUpstreams)
	for i := 0; i < numUpstreams; i++ {
		u, err := newFakeUpstream(0)
		if err != nil {
			for j := 0; j < i; j++ {
				ups[j].Kill()
			}
			return nil, err
		}
		ups[i] = u
		upURLs[i] = u.URL(0)
	}
	defer func() {
		for _, u := range ups {
			u.Kill()
		}
	}()

	hp, err := startHopper(binPath, hopperConfig{
		DrainTimeout: "2s",
		DefaultGroup: "default",
		Limits:       hopperLimits{DialBudget: "10s"},
		Groups: map[string]hopperGroup{
			"default": {Upstreams: upURLs, Strategy: "roundrobin"},
		},
	})
	if err != nil {
		return nil, err
	}
	defer hp.Stop()

	payload := bytes.Repeat([]byte("hopper-bench-0123456789abcdef"), throughputPayload/29+1)[:throughputPayload]

	var okCount, failCount, sentBytes, recvBytes atomic.Int64
	latPerWorker := make([][]time.Duration, clients)
	var errMu sync.Mutex
	errSamples := map[string]int64{}
	recordErr := func(err error) {
		errMu.Lock()
		errSamples[err.Error()]++
		errMu.Unlock()
	}

	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()
	deadline, _ := ctx.Deadline()

	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(clients)
	for w := 0; w < clients; w++ {
		go func(id int) {
			defer wg.Done()
			buf := make([]byte, len(payload))
			lats := make([]time.Duration, 0, 1024)
			for ctx.Err() == nil {
				target := echo.Addr()
				c, connLat, err := dialSOCKS5(ctx, hp.listen, target, 5*time.Second)
				if err != nil {
					if ctx.Err() == nil && time.Now().Before(deadline) {
						failCount.Add(1)
						recordErr(err)
					}
					continue
				}
				dl := time.Now().Add(5 * time.Second)
				if deadline.Before(dl) {
					dl = deadline
				}
				_ = c.SetDeadline(dl)
				writeErrC := make(chan error, 1)
				go func() {
					_, werr := c.Write(payload)
					writeErrC <- werr
				}()
				_, rerr := io.ReadFull(c, buf)
				werr := <-writeErrC
				closeReset(c)

				if werr != nil || rerr != nil {
					if ctx.Err() == nil && time.Now().Before(deadline) {
						failCount.Add(1)
						if werr != nil {
							recordErr(werr)
						} else {
							recordErr(rerr)
						}
					}
					continue
				}
				okCount.Add(1)
				sentBytes.Add(int64(len(payload)))
				recvBytes.Add(int64(len(buf)))
				lats = append(lats, connLat)
			}
			latPerWorker[id] = lats
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if failCount.Load() > 0 {
		fmt.Fprintf(os.Stderr, "  throughput errors (%d): %v\n", failCount.Load(), errSamples)
		fmt.Fprintf(os.Stderr, "  hopper stderr tail:\n%s\n", hp.stderrBuf.String())
	}

	allLats := make([]time.Duration, 0, okCount.Load())
	for _, s := range latPerWorker {
		allLats = append(allLats, s...)
	}
	sort.Slice(allLats, func(i, j int) bool { return allLats[i] < allLats[j] })

	var hopperRelayed uint64
	if mText, err := hp.Metrics(); err == nil {
		byDir := parsePromCounter(mText, "hopper_bytes_total", "direction")
		hopperRelayed = byDir["to_upstream"] + byDir["to_client"]
	}

	ok := okCount.Load()
	totalPayload := sentBytes.Load()
	totalRelayed := sentBytes.Load() + recvBytes.Load()
	secs := elapsed.Seconds()

	return &throughputResult{
		ConnsOK:      ok,
		ConnsFailed:  failCount.Load(),
		PayloadBytes: totalPayload,
		RelayedBytes: totalRelayed,
		Elapsed:      elapsed,
		ConnsPerSec:  float64(ok) / secs,
		PayloadMBps:  float64(totalPayload) / (1024 * 1024) / secs,
		RelayedMBps:  float64(totalRelayed) / (1024 * 1024) / secs,
		P50:          percentile(allLats, 0.50),
		P95:          percentile(allLats, 0.95),
		P99:          percentile(allLats, 0.99),
		HopperBytes:  hopperRelayed,
	}, nil
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func writeThroughputSection(b *strings.Builder, r *throughputResult, clients int, dur time.Duration) {
	fmt.Fprintf(b, "### (a) Throughput\n\n")
	fmt.Fprintf(b, "Config: `%d` concurrent SOCKS5 clients, `4` local SOCKS5 upstreams (`roundrobin`), `%d KiB` echo payload per connection, target duration `%s`.\n\n",
		clients, throughputPayload>>10, dur)
	fmt.Fprintf(b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(b, "| Elapsed | %s |\n", r.Elapsed.Round(time.Millisecond))
	fmt.Fprintf(b, "| Completed connections | %d (failed: %d) |\n", r.ConnsOK, r.ConnsFailed)
	fmt.Fprintf(b, "| Connection rate | %.1f conns/s |\n", r.ConnsPerSec)
	fmt.Fprintf(b, "| Payload throughput (one-way) | %.2f MB/s |\n", r.PayloadMBps)
	fmt.Fprintf(b, "| Relayed throughput (client + echo) | %.2f MB/s |\n", r.RelayedMBps)
	fmt.Fprintf(b, "| Connect latency p50 | %s |\n", r.P50.Round(time.Microsecond))
	fmt.Fprintf(b, "| Connect latency p95 | %s |\n", r.P95.Round(time.Microsecond))
	fmt.Fprintf(b, "| Connect latency p99 | %s |\n", r.P99.Round(time.Microsecond))
	fmt.Fprintf(b, "| Hopper `/metrics` `hopper_bytes_total` | %d bytes |\n\n", r.HopperBytes)
}

// --- Scenario (b): Strategy comparison ---

type strategyResult struct {
	Strategy    string
	Labels      []string
	Counts      []uint64
	FakeCounts  []int64
	Total       uint64
	ConnsFailed int64
}

func runStrategies(binPath string, echo *echoPool, clients int, dur time.Duration) ([]strategyResult, error) {
	strategies := []string{"roundrobin", "weighted", "leastconn", "latency"}
	results := make([]strategyResult, 0, len(strategies))

	for _, strat := range strategies {
		ups := make([]*fakeUpstream, 4)
		for i := 0; i < 4; i++ {
			var delay time.Duration
			if i == 3 {
				delay = 50 * time.Millisecond
			}
			u, err := newFakeUpstream(delay)
			if err != nil {
				for j := 0; j < i; j++ {
					ups[j].Kill()
				}
				return nil, err
			}
			ups[i] = u
		}

		weights := []int{1, 1, 1, 1}
		if strat == "weighted" {
			weights = []int{4, 2, 1, 1}
		}
		upURLs := make([]string, 4)
		labels := make([]string, 4)
		for i, u := range ups {
			upURLs[i] = u.URL(weights[i])
			if strat == "weighted" {
				labels[i] = fmt.Sprintf("up-%d (w=%d)", i, weights[i])
			} else {
				labels[i] = fmt.Sprintf("up-%d", i)
			}
			if i == 3 {
				labels[i] += " [+50ms]"
			}
		}

		hp, err := startHopper(binPath, hopperConfig{
			DrainTimeout: "2s",
			DefaultGroup: "default",
			Limits:       hopperLimits{DialBudget: "10s"},
			Groups: map[string]hopperGroup{
				"default": {Upstreams: upURLs, Strategy: strat},
			},
		})
		if err != nil {
			for _, u := range ups {
				u.Kill()
			}
			return nil, err
		}

		payload := bytes.Repeat([]byte("s"), strategyPayload)
		var failed atomic.Int64
		var errMu sync.Mutex
		errSamples := map[string]int64{}
		recordErr := func(err error) {
			errMu.Lock()
			errSamples[err.Error()]++
			errMu.Unlock()
		}
		workers := min(clients, 16)
		ctx, cancel := context.WithTimeout(context.Background(), dur)
		deadline, _ := ctx.Deadline()
		tick := time.NewTicker(time.Second / strategyRate)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				buf := make([]byte, len(payload))
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
					}
					c, _, err := dialSOCKS5(ctx, hp.listen, echo.Addr(), 5*time.Second)
					if err != nil {
						if ctx.Err() == nil && time.Now().Before(deadline) {
							failed.Add(1)
							recordErr(err)
						}
						continue
					}
					dl := time.Now().Add(5 * time.Second)
					if deadline.Before(dl) {
						dl = deadline
					}
					_ = c.SetDeadline(dl)
					writeErrC := make(chan error, 1)
					go func() {
						_, werr := c.Write(payload)
						writeErrC <- werr
					}()
					_, rerr := io.ReadFull(c, buf)
					werr := <-writeErrC
					closeReset(c)
					if werr != nil || rerr != nil {
						if ctx.Err() == nil && time.Now().Before(deadline) {
							failed.Add(1)
							if werr != nil {
								recordErr(werr)
							} else {
								recordErr(rerr)
							}
						}
					}
				}
			}()
		}
		wg.Wait()
		tick.Stop()
		cancel()
		if failed.Load() > 0 {
			fmt.Fprintf(os.Stderr, "  strategy %s errors (%d): %v\n", strat, failed.Load(), errSamples)
		}

		mText, merr := hp.Metrics()
		hp.Stop()

		counts := make([]uint64, 4)
		fakeCounts := make([]int64, 4)
		var total uint64
		if merr == nil {
			dialCounts := parsePromCounter(mText, "hopper_upstream_dial_seconds_count", "upstream")
			for i, u := range ups {
				counts[i] = dialCounts[u.BaseURL()]
				total += counts[i]
			}
		}
		for i, u := range ups {
			fakeCounts[i] = u.Count()
			u.Kill()
		}

		results = append(results, strategyResult{
			Strategy:    strat,
			Labels:      labels,
			Counts:      counts,
			FakeCounts:  fakeCounts,
			Total:       total,
			ConnsFailed: failed.Load(),
		})
	}
	return results, nil
}

func writeStrategySection(b *strings.Builder, results []strategyResult, dur time.Duration) {
	fmt.Fprintf(b, "### (b) Strategy Comparison\n\n")
	fmt.Fprintf(b, "Config: `4` local SOCKS5 upstreams (`up-0..up-2` fast, `up-3` with `+50ms` handshake delay), `%s` per strategy. For `weighted`, weights are `4, 2, 1, 1`. Counts are read from `/metrics` (`hopper_upstream_dial_seconds_count`).\n\n", dur)
	fmt.Fprintf(b, "| Strategy | up-0 | up-1 | up-2 | up-3 (+50ms) | Total Dials | Failed |\n")
	fmt.Fprintf(b, "|---|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range results {
		cols := make([]string, 4)
		for i := 0; i < 4; i++ {
			pct := 0.0
			if r.Total > 0 {
				pct = 100 * float64(r.Counts[i]) / float64(r.Total)
			}
			extra := ""
			if r.Strategy == "weighted" {
				w := []int{4, 2, 1, 1}[i]
				extra = fmt.Sprintf(" (w=%d)", w)
			}
			cols[i] = fmt.Sprintf("%d (%.1f%%)%s", r.Counts[i], pct, extra)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %d | %d |\n",
			r.Strategy, cols[0], cols[1], cols[2], cols[3], r.Total, r.ConnsFailed)
	}
	fmt.Fprintln(b)
}

// --- Scenario (c): Chaos ---

type chaosResult struct {
	BeforeOK          int64
	BeforeFail        int64
	DuringOK          int64
	DuringFail        int64
	AfterOK           int64
	AfterFail         int64
	TimeToOpen        time.Duration
	OpenObserved      bool
	TimeTrafficStop   time.Duration
	DialFailsOnKilled uint64
	RecoveryTime      time.Duration
	Recovered         bool
	RevivedHitsAfter  int64
	Cooldown          string
	ProbeInterval     string
	Threshold         int
}

func runChaos(binPath string, echo *echoPool, clients int, dur time.Duration) (*chaosResult, error) {
	ups := make([]*fakeUpstream, 4)
	upURLs := make([]string, 4)
	for i := 0; i < 4; i++ {
		u, err := newFakeUpstream(0)
		if err != nil {
			for j := 0; j < i; j++ {
				ups[j].Kill()
			}
			return nil, err
		}
		ups[i] = u
		upURLs[i] = u.URL(0)
	}
	defer func() {
		for _, u := range ups {
			u.Kill()
		}
	}()

	const (
		threshold     = 2
		cooldown      = "10s"
		probeInterval = "500ms"
	)

	hp, err := startHopper(binPath, hopperConfig{
		DrainTimeout: "2s",
		DefaultGroup: "default",
		Limits:       hopperLimits{DialBudget: "5s"},
		Groups: map[string]hopperGroup{
			"default": {
				Upstreams:     upURLs,
				Strategy:      "roundrobin",
				Threshold:     threshold,
				Cooldown:      cooldown,
				ProbeInterval: probeInterval,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	defer hp.Stop()

	beforeDur := max(dur/3, 2*time.Second)
	duringDur := max(dur/2, 3*time.Second)
	afterDur := max(dur/3, 2*time.Second)

	workers := min(clients, 16)
	var phase atomic.Int32 // 0=before, 1=during, 2=recovering, 3=after
	var counts [4][2]atomic.Int64

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tick := time.NewTicker(time.Second / chaosRate)
	defer tick.Stop()

	payload := bytes.Repeat([]byte("c"), chaosPayload)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			buf := make([]byte, len(payload))
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				p := phase.Load()
				c, _, err := dialSOCKS5(ctx, hp.listen, echo.Addr(), 3*time.Second)
				if err != nil {
					if ctx.Err() == nil {
						counts[p][1].Add(1)
					}
					continue
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				writeErrC := make(chan error, 1)
				go func() {
					_, werr := c.Write(payload)
					writeErrC <- werr
				}()
				_, rerr := io.ReadFull(c, buf)
				werr := <-writeErrC
				closeReset(c)
				if werr != nil || rerr != nil {
					if ctx.Err() == nil {
						counts[p][1].Add(1)
					}
				} else {
					counts[p][0].Add(1)
				}
			}
		}()
	}

	// Phase 0: baseline before kill.
	time.Sleep(beforeDur)

	killed := ups[0]
	killedURL := killed.BaseURL()
	failsBeforeKill := uint64(0)
	if mText, err := hp.Metrics(); err == nil {
		failsBeforeKill = parsePromCounter(mText, "hopper_upstream_dial_failures_total", "upstream")[killedURL]
	}

	// Phase 1: kill upstream 0 mid-run.
	phase.Store(1)
	killTime := time.Now()
	killed.Kill()

	var (
		openObserved    bool
		timeToOpen      time.Duration
		lastFailVal     = failsBeforeKill
		lastFailChanged time.Time
	)
	pollDeadline := killTime.Add(duringDur)
	for time.Now().Before(pollDeadline) {
		if !openObserved {
			if pools, err := hp.Pools(); err == nil {
				for _, s := range pools["default"] {
					if s.Upstream == killedURL && s.State == "open" {
						openObserved = true
						timeToOpen = time.Since(killTime)
						break
					}
				}
			}
		}
		if mText, err := hp.Metrics(); err == nil {
			f := parsePromCounter(mText, "hopper_upstream_dial_failures_total", "upstream")[killedURL]
			if f > lastFailVal {
				lastFailVal = f
				lastFailChanged = time.Now()
			}
		}
		time.Sleep(15 * time.Millisecond)
	}

	var timeTrafficStop time.Duration
	if !lastFailChanged.IsZero() {
		timeTrafficStop = lastFailChanged.Sub(killTime)
	}

	// Phase 2: revive upstream 0 on the exact same port and wait for closed state.
	phase.Store(2)
	reviveTime := time.Now()
	if err := killed.Start(); err != nil {
		return nil, fmt.Errorf("revive upstream: %w", err)
	}

	var (
		recovered    bool
		recoveryTime time.Duration
	)
	recDeadline := reviveTime.Add(15 * time.Second)
	for time.Now().Before(recDeadline) {
		if pools, err := hp.Pools(); err == nil {
			for _, s := range pools["default"] {
				if s.Upstream == killedURL && s.State == "closed" {
					recovered = true
					recoveryTime = time.Since(reviveTime)
					break
				}
			}
		}
		if recovered {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Phase 3: post-recovery steady state.
	hitsAtAfterStart := killed.Count()
	phase.Store(3)
	time.Sleep(afterDur)
	hitsAfter := killed.Count() - hitsAtAfterStart

	cancel()
	wg.Wait()

	return &chaosResult{
		BeforeOK:          counts[0][0].Load(),
		BeforeFail:        counts[0][1].Load(),
		DuringOK:          counts[1][0].Load(),
		DuringFail:        counts[1][1].Load(),
		AfterOK:           counts[3][0].Load(),
		AfterFail:         counts[3][1].Load(),
		TimeToOpen:        timeToOpen,
		OpenObserved:      openObserved,
		TimeTrafficStop:   timeTrafficStop,
		DialFailsOnKilled: lastFailVal - failsBeforeKill,
		RecoveryTime:      recoveryTime,
		Recovered:         recovered,
		RevivedHitsAfter:  hitsAfter,
		Cooldown:          cooldown,
		ProbeInterval:     probeInterval,
		Threshold:         threshold,
	}, nil
}

func successPct(ok, fail int64) string {
	total := ok + fail
	if total == 0 {
		return "n/a (0 requests)"
	}
	return fmt.Sprintf("%.2f%% (%d/%d)", 100*float64(ok)/float64(total), ok, total)
}

func writeChaosSection(b *strings.Builder, r *chaosResult) {
	fmt.Fprintf(b, "### (c) Chaos (Upstream Kill & Revival)\n\n")
	fmt.Fprintf(b, "Config: `4` local SOCKS5 upstreams (`roundrobin`), `threshold=%d`, `cooldown=%s`, `probe_interval=%s`, `dial_budget=5s`.\n\n",
		r.Threshold, r.Cooldown, r.ProbeInterval)
	fmt.Fprintf(b, "| Metric | Measured |\n|---|---|\n")
	fmt.Fprintf(b, "| Success rate before kill | %s |\n", successPct(r.BeforeOK, r.BeforeFail))
	fmt.Fprintf(b, "| Success rate during outage | %s |\n", successPct(r.DuringOK, r.DuringFail))
	fmt.Fprintf(b, "| Success rate after recovery | %s |\n", successPct(r.AfterOK, r.AfterFail))
	if r.OpenObserved {
		fmt.Fprintf(b, "| Time to breaker `open` in `/pools` | %s |\n", r.TimeToOpen.Round(time.Millisecond))
	} else {
		fmt.Fprintf(b, "| Time to breaker `open` in `/pools` | not observed |\n")
	}
	fmt.Fprintf(b, "| Time until traffic stopped hitting killed upstream | %s (%d dial failures observed) |\n",
		r.TimeTrafficStop.Round(time.Millisecond), r.DialFailsOnKilled)
	if r.Recovered {
		fmt.Fprintf(b, "| Time from revive to breaker `closed` | %s (%d connections routed after recovery) |\n\n",
			r.RecoveryTime.Round(time.Millisecond), r.RevivedHitsAfter)
	} else {
		fmt.Fprintf(b, "| Time from revive to breaker `closed` | did not recover within 15s |\n\n")
	}
}

// --- Scenario (d): Memory ---

type memoryResult struct {
	TargetTunnels int
	OpenedTunnels int
	ActiveMetric  int64
	RSSBeforeKB   int64
	RSSAfterKB    int64
	RSSPostClose  int64
	DeltaKB       int64
	PerTunnelKB   float64
}

func runMemory(binPath string, echo *echoPool, targetTunnels int) (*memoryResult, error) {
	u, err := newFakeUpstream(0)
	if err != nil {
		return nil, err
	}
	defer u.Kill()

	hp, err := startHopper(binPath, hopperConfig{
		DrainTimeout: "2s",
		DefaultGroup: "default",
		Limits: hopperLimits{
			IdleTimeout:  "5m",
			DialBudget:   "10s",
			MaxConns:     0,
			MaxPerClient: 0,
		},
		Groups: map[string]hopperGroup{
			"default": {Upstreams: []string{u.URL(0)}, Strategy: "roundrobin"},
		},
	})
	if err != nil {
		return nil, err
	}
	defer hp.Stop()

	pid := hp.PID()
	rssBefore, err := sampleRSSKB(pid)
	if err != nil {
		return nil, err
	}

	conns := make([]net.Conn, targetTunnels)
	var mu sync.Mutex
	var openFailed atomic.Int64

	const dialWorkers = 32
	jobs := make(chan int, targetTunnels)
	for i := 0; i < targetTunnels; i++ {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(dialWorkers)
	for w := 0; w < dialWorkers; w++ {
		go func() {
			defer wg.Done()
			var one [1]byte
			for idx := range jobs {
				c, _, err := dialSOCKS5(context.Background(), hp.listen, echo.Addr(), 5*time.Second)
				if err != nil {
					openFailed.Add(1)
					continue
				}
				// Send 1 byte and read its echo so relay goroutines are fully active.
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write([]byte{'x'}); err != nil {
					c.Close()
					openFailed.Add(1)
					continue
				}
				if _, err := io.ReadFull(c, one[:]); err != nil {
					c.Close()
					openFailed.Add(1)
					continue
				}
				_ = c.SetDeadline(time.Time{})
				mu.Lock()
				conns[idx] = c
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	opened := 0
	for _, c := range conns {
		if c != nil {
			opened++
		}
	}
	if opened == 0 {
		return nil, errors.New("failed to open any tunnels")
	}

	time.Sleep(300 * time.Millisecond)

	var activeMetric int64
	if mText, err := hp.Metrics(); err == nil {
		if v, ok := parsePromGaugeInt(mText, "hopper_connections_active"); ok {
			activeMetric = v
		}
	}

	rssAfter, err := sampleRSSKB(pid)
	if err != nil {
		return nil, err
	}

	for _, c := range conns {
		if c != nil {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			c.Close()
		}
	}
	time.Sleep(300 * time.Millisecond)
	rssPostClose, _ := sampleRSSKB(pid)

	delta := rssAfter - rssBefore
	perTunnel := float64(delta) / float64(opened)

	return &memoryResult{
		TargetTunnels: targetTunnels,
		OpenedTunnels: opened,
		ActiveMetric:  activeMetric,
		RSSBeforeKB:   rssBefore,
		RSSAfterKB:    rssAfter,
		RSSPostClose:  rssPostClose,
		DeltaKB:       delta,
		PerTunnelKB:   perTunnel,
	}, nil
}

func sampleRSSKB(pid int) (int64, error) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, fmt.Errorf("ps rss for pid %d: %w", pid, err)
	}
	s := strings.TrimSpace(string(out))
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse ps rss %q: %w", s, err)
	}
	return v, nil
}

func writeMemorySection(b *strings.Builder, r *memoryResult) {
	fmt.Fprintf(b, "### (d) Memory (%d Idle Tunnels)\n\n", r.TargetTunnels)
	fmt.Fprintf(b, "Measured via `ps -o rss= -p <PID>` on the `hopper` process (`idle_timeout=5m`, `max_conns=0`).\n\n")
	fmt.Fprintf(b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(b, "| Idle tunnels held open | %d / %d (`hopper_connections_active=%d`) |\n",
		r.OpenedTunnels, r.TargetTunnels, r.ActiveMetric)
	fmt.Fprintf(b, "| RSS before | %d KiB (%.2f MiB) |\n", r.RSSBeforeKB, float64(r.RSSBeforeKB)/1024)
	fmt.Fprintf(b, "| RSS after %d tunnels | %d KiB (%.2f MiB) |\n",
		r.OpenedTunnels, r.RSSAfterKB, float64(r.RSSAfterKB)/1024)
	fmt.Fprintf(b, "| RSS delta | +%d KiB (+%.2f MiB) |\n", r.DeltaKB, float64(r.DeltaKB)/1024)
	fmt.Fprintf(b, "| Estimated RSS per idle tunnel | %.2f KiB |\n", r.PerTunnelKB)
	fmt.Fprintf(b, "| RSS after closing tunnels | %d KiB (%.2f MiB) |\n\n",
		r.RSSPostClose, float64(r.RSSPostClose)/1024)
}

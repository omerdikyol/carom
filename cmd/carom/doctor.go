package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/omerdikyol/carom/internal/config"
	"github.com/omerdikyol/carom/internal/upstream"
)

// doctor checks a configuration without starting the proxy: it validates the
// config and ACL, loads the TLS pair, and reaches every upstream. It prints one
// line per check (ok / warn / FAIL) and exits 1 if anything failed.
func doctor(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(w)
	cfgFile := fs.String("config", "", "config file to check")
	upFlag := fs.String("upstream", "", "comma-separated upstreams to check when there is no config file")
	aclFile := fs.String("acl", "", "ACL rules file to check (also read from the config's acl_file)")
	target := fs.String("probe-target", "", "host:port to reach through each upstream (full handshake); default: the config's probe_target, else a TCP connect")
	timeout := fs.Duration("timeout", 5*time.Second, "per-upstream timeout")
	tlsCert := fs.String("tls-cert", "", "certificate to check")
	tlsKey := fs.String("tls-key", "", "key for -tls-cert")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r := &report{w: w}

	var cfg *config.Config
	var err error
	switch {
	case *cfgFile != "":
		cfg, err = config.Load(*cfgFile)
	case *upFlag != "":
		cfg, err = flagConfig(*upFlag, "", "roundrobin", 0, 0, 0, *target)
	default:
		fmt.Fprintln(w, "carom doctor: give -config FILE or -upstream LIST")
		return 2
	}
	if err != nil {
		r.fail("config", "%v", err)
		return r.done()
	}
	names := make([]string, 0, len(cfg.Groups))
	for n := range cfg.Groups {
		names = append(names, n)
	}
	sort.Strings(names)
	r.ok("config", "%d group(s): %s; default %q; %d route(s)", len(names), strings.Join(names, ", "), cfg.DefaultGroup, len(cfg.Routes))
	for i, rt := range cfg.Routes {
		if rt.Match == "*" && i < len(cfg.Routes)-1 {
			r.warn("routes", "route %d matches everything, so the %d route(s) after it never apply", i, len(cfg.Routes)-1-i)
		}
	}

	if path := cmpOr(*aclFile, cfg.ACLFile); path != "" {
		if _, err := loadACL(path); err != nil {
			r.fail("acl", "%v", err)
		} else {
			r.ok("acl", "%s parses", path)
		}
	}

	cert, key := cmpOr(*tlsCert, cfg.TLS.Cert), cmpOr(*tlsKey, cfg.TLS.Key)
	if cert != "" || key != "" {
		checkTLS(r, cert, key)
	}
	if cfg.Admin != "" && os.Getenv("CAROM_ADMIN_TOKEN") == "" {
		r.warn("admin", "%s is served without a token (set CAROM_ADMIN_TOKEN or -admin-token); /metrics and /pools are readable by anyone who can reach it", cfg.Admin)
	}
	if cfg.Listen != "" && !isLoopbackHost(cfg.Listen) && os.Getenv("CAROM_AUTH") == "" {
		r.warn("listen", "%s is not loopback and CAROM_AUTH is not set here; carom refuses to start that way unless -allow-open is given", cfg.Listen)
	}

	// reach every upstream, in parallel, report in config order
	type job struct {
		group, spec string
		probe       string
	}
	var jobs []job
	for _, n := range names {
		g := cfg.Groups[n]
		for _, s := range g.Upstreams {
			jobs = append(jobs, job{n, s, cmpOr(*target, g.ProbeTarget)})
		}
	}
	lines := make([]func(), len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lines[i] = checkUpstream(r, j.group, j.spec, j.probe, *timeout)
		}()
	}
	wg.Wait()
	for _, emit := range lines {
		emit()
	}
	return r.done()
}

func checkUpstream(r *report, group, spec, probe string, timeout time.Duration) func() {
	label := "group " + group
	up, err := upstream.Parse(spec)
	if err != nil {
		return func() { r.fail(label, "%v", err) }
	}
	if up.Scheme == "direct" {
		return func() { r.ok(label, "direct: nothing to check") }
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	if probe == "" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", up.Addr)
		if err != nil {
			return func() { r.fail(label, "%s: %v", up.Raw, err) }
		}
		c.Close()
		d := time.Since(start).Round(time.Millisecond)
		return func() { r.ok(label, "%s accepts TCP in %v (set probe_target to test the handshake too)", up.Raw, d) }
	}
	c, err := up.Dial(ctx, probe)
	d := time.Since(start).Round(time.Millisecond)
	if err == nil {
		c.Close()
		return func() { r.ok(label, "%s reached %s in %v", up.Raw, probe, d) }
	}
	var te upstream.TargetError
	if errors.As(err, &te) {
		return func() { r.warn(label, "%s works, but it could not reach %s: %v", up.Raw, probe, err) }
	}
	return func() { r.fail(label, "%s: %v", up.Raw, err) }
}

func checkTLS(r *report, cert, key string) {
	if cert == "" || key == "" {
		r.fail("tls", "needs both a certificate and a key")
		return
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		r.fail("tls", "%v", err)
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		r.fail("tls", "%v", err)
		return
	}
	left := time.Until(leaf.NotAfter)
	switch {
	case left < 0:
		r.fail("tls", "certificate expired %s ago", (-left).Round(time.Hour))
	case left < 14*24*time.Hour:
		r.warn("tls", "certificate expires in %s", left.Round(time.Hour))
	default:
		r.ok("tls", "certificate valid until %s", leaf.NotAfter.Format("2006-01-02"))
	}
}

type report struct {
	mu           sync.Mutex
	w            io.Writer
	fails, warns int
}

func (r *report) line(level, what, f string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(r.w, "%-5s %-12s %s\n", level, what, fmt.Sprintf(f, a...))
}
func (r *report) ok(what, f string, a ...any) { r.line("ok", what, f, a...) }
func (r *report) warn(what, f string, a ...any) {
	r.mu.Lock()
	r.warns++
	r.mu.Unlock()
	r.line("warn", what, f, a...)
}
func (r *report) fail(what, f string, a ...any) {
	r.mu.Lock()
	r.fails++
	r.mu.Unlock()
	r.line("FAIL", what, f, a...)
}
func (r *report) done() int {
	fmt.Fprintf(r.w, "\n%d failure(s), %d warning(s)\n", r.fails, r.warns)
	if r.fails > 0 {
		return 1
	}
	return 0
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isLoopbackHost(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

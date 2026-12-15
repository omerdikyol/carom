package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/omerdikyol/carom/internal/admin"
	"github.com/omerdikyol/carom/internal/metrics"
	"github.com/omerdikyol/carom/internal/pool"
	"github.com/omerdikyol/carom/internal/proxy"
	"github.com/omerdikyol/carom/internal/upstream"
)

func echo(t *testing.T) string {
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

func directProxy(t *testing.T) string {
	u, _ := upstream.Parse("direct")
	s := &proxy.Server{Pool: pool.New([]*upstream.Upstream{u}, &pool.RoundRobin{}, pool.Options{}), Log: log.New(io.Discard, "", 0)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.Serve(ln)
	return ln.Addr().String()
}

func TestDoctorReportsGoodBadAndRefusedTargets(t *testing.T) {
	target := echo(t)
	good := directProxy(t)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	refused := closed.Addr().String()
	closed.Close()

	cfg := fmt.Sprintf(`{"groups":{"main":{"upstreams":["socks5://%s","socks5://%s","direct"],"probe_target":%q}}}`, good, deadAddr, target)
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, []byte(cfg), 0o600)

	var out bytes.Buffer
	if code := doctor([]string{"-config", path, "-timeout", "2s"}, &out); code != 1 {
		t.Fatalf("a dead upstream must fail the check, got exit %d\n%s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"ok    config", "ok    group main   socks5://" + good + " reached " + target,
		"FAIL  group main   socks5://" + deadAddr, "ok    group main   direct: nothing to check", "1 failure(s)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}

	// a probe target that refuses is the target's fault: warn, not fail
	out.Reset()
	code := doctor([]string{"-upstream", "socks5://" + good, "-probe-target", refused, "-timeout", "2s"}, &out)
	if code != 0 || !strings.Contains(out.String(), "warn  group default") {
		t.Fatalf("refused probe target must warn, not fail: exit %d\n%s", code, out.String())
	}

	// bad config fails fast
	os.WriteFile(path, []byte(`{"groups":{"a":{"upstreams":["ftp://x:1"]}}}`), 0o600)
	out.Reset()
	if code := doctor([]string{"-config", path}, &out); code != 1 || !strings.Contains(out.String(), "FAIL  config") {
		t.Fatalf("invalid config: exit %d\n%s", code, out.String())
	}
}

func TestTopRendersAdminPools(t *testing.T) {
	var ups []*upstream.Upstream
	for _, s := range []string{"socks5://a:1?weight=3", "http://b:2"} {
		u, _ := upstream.Parse(s)
		ups = append(ups, u)
	}
	p := pool.New(ups, &pool.RoundRobin{}, pool.Options{Cooldown: time.Minute})
	p.Fail(p.Members()[1])
	m := metrics.New()
	m.Accepted("socks5")
	srv := httptest.NewServer(admin.Handler(m, func() map[string]*pool.Pool { return map[string]*pool.Pool{"main": p} }, "tok"))
	defer srv.Close()

	var out bytes.Buffer
	if code := top([]string{"-admin", srv.URL, "-token", "tok", "-once"}, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, want := range []string{"1 active connections", "group main", "socks5://a:1", "closed", "http://b:2", "open", "retry in"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := top([]string{"-admin", srv.URL, "-token", "wrong", "-once"}, &out); code != 1 || !strings.Contains(out.String(), "401") {
		t.Fatalf("a wrong token must be reported: exit %d %q", code, out.String())
	}
}

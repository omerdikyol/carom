package metrics

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func render(m *Metrics) string {
	var b strings.Builder
	m.WriteTo(&b)
	return b.String()
}

func TestExposition(t *testing.T) {
	m := New()
	m.Accepted("socks5")
	m.Accepted("http")
	m.Done("ok")
	m.Dial(`socks5://a:1"x`, 30*time.Millisecond, nil)
	m.Dial(`socks5://a:1"x`, 30*time.Second, nil) // lands in +Inf
	m.Dial("socks5://a:1", 0, errors.New("refused"))
	m.Bytes(10, 20)
	out := render(m)
	for _, want := range []string{
		"hopper_connections_active 1\n",
		`hopper_connections_accepted_total{protocol="socks5"} 1`,
		`hopper_connections_finished_total{result="ok"} 1`,
		`hopper_upstream_dial_failures_total{upstream="socks5://a:1"} 1`,
		`hopper_upstream_dial_seconds_bucket{upstream="socks5://a:1\"x",le="0.025"} 0`,
		`hopper_upstream_dial_seconds_bucket{upstream="socks5://a:1\"x",le="0.05"} 1`, // cumulative, label escaped
		`hopper_upstream_dial_seconds_bucket{upstream="socks5://a:1\"x",le="+Inf"} 2`,
		`hopper_upstream_dial_seconds_count{upstream="socks5://a:1\"x"} 2`,
		`hopper_bytes_total{direction="to_client"} 20`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestNilIsNoop(t *testing.T) {
	var m *Metrics
	m.Accepted("x")
	m.Done("ok")
	m.Dial("u", time.Second, nil)
	m.Bytes(1, 1)
}

func TestConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.Accepted("socks5")
				m.Dial("u", time.Millisecond, nil)
				m.Done("ok")
				render(m)
			}
		}()
	}
	wg.Wait()
	if !strings.Contains(render(m), `hopper_connections_accepted_total{protocol="socks5"} 5000`) || !strings.Contains(render(m), "hopper_connections_active 0\n") {
		t.Fatal("lost updates under concurrency")
	}
}

package pool

import (
	"testing"
	"time"

	"github.com/omerdikyol/hopper/internal/upstream"
)

func mustUp(t *testing.T, s string) *upstream.Upstream {
	t.Helper()
	u, err := upstream.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRoundRobinOrder(t *testing.T) {
	a, b, c := mustUp(t, "direct"), mustUp(t, "socks5://127.0.0.1:1"), mustUp(t, "http://127.0.0.1:2")
	p := New([]*upstream.Upstream{a, b, c}, false, time.Second)
	want := []*upstream.Upstream{a, b, c, a}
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

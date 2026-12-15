package pool

import (
	"strconv"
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

func ups(t *testing.T, specs ...string) []*upstream.Upstream {
	var out []*upstream.Upstream
	for _, s := range specs {
		out = append(out, mustUp(t, s))
	}
	return out
}

func firsts(p *Pool, n int, key string) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, p.Order(key)[0].Up.Addr)
	}
	return out
}

func TestRoundRobinRotates(t *testing.T) {
	p := New(ups(t, "socks5://a:1", "socks5://b:1", "socks5://c:1"), &RoundRobin{}, time.Second)
	got := firsts(p, 4, "")
	want := []string{"a:1", "b:1", "c:1", "a:1"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestCooldownSidelinesThenExpires(t *testing.T) {
	p := New(ups(t, "socks5://a:1", "socks5://b:1"), &RoundRobin{}, time.Minute)
	now := time.Now()
	p.now = func() time.Time { return now }
	p.Fail(p.members[0])
	for i := 0; i < 3; i++ {
		if o := p.Order(""); o[0].Up.Addr != "b:1" || o[1].Up.Addr != "a:1" {
			t.Fatalf("down member must sort last, got %s,%s", o[0].Up.Addr, o[1].Up.Addr)
		}
	}
	if p.Down() != 1 {
		t.Fatal("want 1 down")
	}
	p.now = func() time.Time { return now.Add(2 * time.Minute) }
	if p.Down() != 0 {
		t.Fatal("cooldown should have expired")
	}
}

func TestWeightedIsSmoothAndProportional(t *testing.T) {
	p := New(ups(t, "socks5://a:1?weight=5", "socks5://b:1?weight=1", "socks5://c:1?weight=1"), &Weighted{cur: map[*Member]int{}}, time.Second)
	got := firsts(p, 7, "")
	count := map[string]int{}
	for _, a := range got {
		count[a]++
	}
	if count["a:1"] != 5 || count["b:1"] != 1 || count["c:1"] != 1 {
		t.Fatalf("one full cycle must match the weights, got %v", count)
	}
	// smooth: the heavy member must not take 5 picks in a row
	run, max := 0, 0
	for _, a := range got {
		if a == "a:1" {
			run++
		} else {
			run = 0
		}
		if run > max {
			max = run
		}
	}
	if max > 3 {
		t.Fatalf("picks are bursty: %v", got)
	}
}

func TestLeastConnPrefersIdle(t *testing.T) {
	p := New(ups(t, "socks5://a:1", "socks5://b:1"), LeastConn{}, time.Second)
	rel := p.members[0].Acquire()
	if p.Order("")[0].Up.Addr != "b:1" {
		t.Fatal("busy member should rank second")
	}
	rel()
	p.members[1].Acquire()
	if p.Order("")[0].Up.Addr != "a:1" {
		t.Fatal("after release, a is idle and b busy")
	}
}

func TestLatencyPrefersFastAndSamplesUnknown(t *testing.T) {
	p := New(ups(t, "socks5://slow:1", "socks5://fast:1", "socks5://new:1"), Latency{}, time.Second)
	p.Success(p.members[0], 200*time.Millisecond)
	p.Success(p.members[1], 5*time.Millisecond)
	o := p.Order("")
	if o[0].Up.Addr != "new:1" || o[1].Up.Addr != "fast:1" || o[2].Up.Addr != "slow:1" {
		t.Fatalf("got %s,%s,%s", o[0].Up.Addr, o[1].Up.Addr, o[2].Up.Addr)
	}
	for i := 0; i < 20; i++ { // EWMA converges toward new samples
		p.Success(p.members[0], time.Millisecond)
	}
	if p.members[0].Latency() > 10*time.Millisecond {
		t.Fatalf("ewma did not converge: %v", p.members[0].Latency())
	}
}

func TestHashIsStickyAndMinimallyDisruptive(t *testing.T) {
	all := ups(t, "socks5://a:1", "socks5://b:1", "socks5://c:1", "socks5://d:1")
	full := New(all, Hash{}, time.Second)
	without := New(all[:3], Hash{}, time.Second) // d removed
	moved, onD := 0, 0
	for i := 0; i < 500; i++ {
		key := "10.0.0." + strconv.Itoa(i)
		a, b := full.Order(key)[0].Up.Addr, full.Order(key)[0].Up.Addr
		if a != b {
			t.Fatal("same key must map to the same member")
		}
		if a == "d:1" {
			onD++
		} else if without.Order(key)[0].Up.Addr != a {
			moved++
		}
	}
	if moved != 0 {
		t.Fatalf("%d clients not on d moved when d left", moved)
	}
	if onD < 60 || onD > 200 {
		t.Fatalf("hash spread looks skewed: %d/500 on one of four", onD)
	}
}

func TestParseStrategy(t *testing.T) {
	for _, n := range []string{"roundrobin", "random", "weighted", "leastconn", "latency", "hash"} {
		if _, err := ParseStrategy(n); err != nil {
			t.Error(n, err)
		}
	}
	if _, err := ParseStrategy("nope"); err == nil {
		t.Error("unknown strategy should fail")
	}
}

func BenchmarkOrder(b *testing.B) {
	for _, name := range []string{"roundrobin", "weighted", "leastconn", "hash"} {
		b.Run(name, func(b *testing.B) {
			var specs []*upstream.Upstream
			for i := 0; i < 32; i++ {
				u, _ := upstream.Parse("socks5://h" + strconv.Itoa(i) + ":1")
				specs = append(specs, u)
			}
			st, _ := ParseStrategy(name)
			p := New(specs, st, time.Second)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				p.Order("10.1.2.3")
			}
		})
	}
}

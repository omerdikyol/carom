package pool

import (
	"fmt"
	"hash/fnv"
	"math"
	"math/rand"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Strategy orders the healthy members for one connection. The first element
// is tried first, the rest are failover candidates. Rank gets a slice it may
// reorder in place and must be safe for concurrent use.
type Strategy interface {
	Rank(healthy []*Member, key string) []*Member
}

// ParseStrategy maps a flag value to a Strategy.
func ParseStrategy(name string) (Strategy, error) {
	switch name {
	case "roundrobin", "":
		return &RoundRobin{}, nil
	case "random":
		return Random{}, nil
	case "weighted":
		return &Weighted{cur: map[*Member]int{}}, nil
	case "leastconn":
		return LeastConn{}, nil
	case "latency":
		return Latency{}, nil
	case "hash":
		return Hash{}, nil
	}
	return nil, fmt.Errorf("unknown strategy %q (roundrobin, random, weighted, leastconn, latency, hash)", name)
}

// RoundRobin rotates the starting member on every call.
type RoundRobin struct{ next atomic.Uint64 }

func (r *RoundRobin) Rank(ms []*Member, _ string) []*Member {
	n := len(ms)
	start := int(r.next.Add(1)-1) % n
	out := make([]*Member, n)
	for i := range ms {
		out[i] = ms[(start+i)%n]
	}
	return out
}

// Random shuffles the members.
type Random struct{}

func (Random) Rank(ms []*Member, _ string) []*Member {
	out := append([]*Member(nil), ms...)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// Weighted is smooth weighted round-robin (the nginx algorithm): picks are
// interleaved rather than bursty, and over a full cycle each member is first
// choice exactly Weight times. Failover candidates follow by descending weight.
type Weighted struct {
	mu  sync.Mutex
	cur map[*Member]int
}

func (w *Weighted) Rank(ms []*Member, _ string) []*Member {
	w.mu.Lock()
	total := 0
	var best *Member
	for _, m := range ms {
		w.cur[m] += m.Up.Weight
		total += m.Up.Weight
		if best == nil || w.cur[m] > w.cur[best] {
			best = m
		}
	}
	w.cur[best] -= total
	w.mu.Unlock()
	rest := make([]*Member, 0, len(ms)-1)
	for _, m := range ms {
		if m != best {
			rest = append(rest, m)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].Up.Weight > rest[j].Up.Weight })
	return append([]*Member{best}, rest...)
}

// LeastConn prefers the member with the fewest in-flight connections per
// unit of weight.
type LeastConn struct{}

func (LeastConn) Rank(ms []*Member, _ string) []*Member {
	out := append([]*Member(nil), ms...)
	// snapshot first: the counters move while sorting, which would break the
	// strict weak ordering sort relies on
	load := make(map[*Member]float64, len(out))
	for _, m := range out {
		load[m] = float64(m.Active()) / float64(m.Up.Weight)
	}
	sort.SliceStable(out, func(i, j int) bool { return load[out[i]] < load[out[j]] })
	return out
}

// Latency prefers the member with the lowest smoothed handshake latency.
// Members never measured sort first so every member gets sampled; ties keep
// configuration order. Limit: no exploration after warm-up, so a member that
// was once slow is only retried when it is the last healthy one.
type Latency struct{}

func (Latency) Rank(ms []*Member, _ string) []*Member {
	out := append([]*Member(nil), ms...)
	lat := make(map[*Member]time.Duration, len(out)) // snapshot, see LeastConn
	for _, m := range out {
		lat[m] = m.Latency()
	}
	sort.SliceStable(out, func(i, j int) bool { return lat[out[i]] < lat[out[j]] })
	return out
}

// Hash is weighted rendezvous hashing on the client key: the same client
// keeps landing on the same upstream, and when a member leaves only the
// clients that used it move.
type Hash struct{}

func (Hash) Rank(ms []*Member, key string) []*Member {
	score := func(m *Member) float64 {
		h := fnv.New64a()
		h.Write([]byte(key))
		h.Write([]byte{0})
		h.Write([]byte(m.Up.Addr + m.Up.Scheme))
		u := (float64(h.Sum64()>>11) + 1) / (1 << 53) // (0,1]
		return -math.Log(u) / float64(m.Up.Weight)
	}
	out := append([]*Member(nil), ms...)
	sc := make(map[*Member]float64, len(out))
	for _, m := range out {
		sc[m] = score(m)
	}
	sort.SliceStable(out, func(i, j int) bool { return sc[out[i]] < sc[out[j]] })
	return out
}

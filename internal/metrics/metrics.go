// Package metrics is a small, dependency-free metrics registry that renders
// the Prometheus text exposition format. It covers exactly what hopper
// needs: counters, labelled counters, a gauge and labelled histograms.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DialBuckets are the upper bounds (seconds) of the dial-latency histogram.
var DialBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 20}

type hist struct {
	counts []atomic.Uint64 // per bucket, non-cumulative; last is +Inf
	sum    atomic.Uint64   // float64 bits
	n      atomic.Uint64
}

func (h *hist) observe(v float64) {
	i := sort.SearchFloat64s(DialBuckets, v) // first bucket with bound >= v
	h.counts[i].Add(1)
	h.n.Add(1)
	for {
		old := h.sum.Load()
		if h.sum.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			return
		}
	}
}

// Metrics holds every series hopper exports. All methods are safe for
// concurrent use and are no-ops on a nil receiver, so callers need no checks.
type Metrics struct {
	active atomic.Int64

	mu       sync.Mutex
	accepted map[string]uint64 // by protocol
	results  map[string]uint64 // by result: ok, denied, auth_failed, dial_failed, bad_request
	dialFail map[string]uint64 // by upstream
	dial     map[string]*hist  // by upstream
	bytes    [2]atomic.Uint64  // client->upstream, upstream->client
}

func New() *Metrics {
	return &Metrics{accepted: map[string]uint64{}, results: map[string]uint64{},
		dialFail: map[string]uint64{}, dial: map[string]*hist{}}
}

func (m *Metrics) Accepted(protocol string) {
	if m == nil {
		return
	}
	m.active.Add(1)
	m.mu.Lock()
	m.accepted[protocol]++
	m.mu.Unlock()
}

// Done ends a connection: result is one of ok, denied, auth_failed, dial_failed, bad_request.
func (m *Metrics) Done(result string) {
	if m == nil {
		return
	}
	m.active.Add(-1)
	m.mu.Lock()
	m.results[result]++
	m.mu.Unlock()
}

// Rejected counts a connection refused before any handshake (over a limit).
func (m *Metrics) Rejected(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.results[reason]++
	m.mu.Unlock()
}

// Dial records one upstream handshake attempt.
func (m *Metrics) Dial(upstream string, d time.Duration, err error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.dialFail[upstream]++
		return
	}
	h := m.dial[upstream]
	if h == nil {
		h = &hist{counts: make([]atomic.Uint64, len(DialBuckets)+1)}
		m.dial[upstream] = h
	}
	h.observe(d.Seconds())
}

func (m *Metrics) Bytes(up, down int64) {
	if m == nil {
		return
	}
	m.bytes[0].Add(uint64(up))
	m.bytes[1].Add(uint64(down))
}

// EscapeLabel escapes a label value for the exposition format.
func EscapeLabel(s string) string { return esc(s) }

func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// WriteTo renders the exposition text.
func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	if m == nil {
		return 0, nil
	}
	var b strings.Builder
	m.mu.Lock()
	b.WriteString("# HELP hopper_connections_active Client connections currently open.\n# TYPE hopper_connections_active gauge\n")
	fmt.Fprintf(&b, "hopper_connections_active %d\n", m.active.Load())
	b.WriteString("# HELP hopper_connections_accepted_total Client connections accepted, by protocol.\n# TYPE hopper_connections_accepted_total counter\n")
	for _, k := range sorted(m.accepted) {
		fmt.Fprintf(&b, "hopper_connections_accepted_total{protocol=\"%s\"} %d\n", esc(k), m.accepted[k])
	}
	b.WriteString("# HELP hopper_connections_finished_total Finished client connections, by result.\n# TYPE hopper_connections_finished_total counter\n")
	for _, k := range sorted(m.results) {
		fmt.Fprintf(&b, "hopper_connections_finished_total{result=\"%s\"} %d\n", esc(k), m.results[k])
	}
	b.WriteString("# HELP hopper_upstream_dial_failures_total Failed upstream handshakes (destination errors excluded).\n# TYPE hopper_upstream_dial_failures_total counter\n")
	for _, k := range sorted(m.dialFail) {
		fmt.Fprintf(&b, "hopper_upstream_dial_failures_total{upstream=\"%s\"} %d\n", esc(k), m.dialFail[k])
	}
	b.WriteString("# HELP hopper_upstream_dial_seconds Successful upstream handshake time.\n# TYPE hopper_upstream_dial_seconds histogram\n")
	for _, k := range sorted(m.dial) {
		h, cum := m.dial[k], uint64(0)
		for i, le := range DialBuckets {
			cum += h.counts[i].Load()
			fmt.Fprintf(&b, "hopper_upstream_dial_seconds_bucket{upstream=\"%s\",le=\"%g\"} %d\n", esc(k), le, cum)
		}
		cum += h.counts[len(DialBuckets)].Load()
		fmt.Fprintf(&b, "hopper_upstream_dial_seconds_bucket{upstream=\"%s\",le=\"+Inf\"} %d\n", esc(k), cum)
		fmt.Fprintf(&b, "hopper_upstream_dial_seconds_sum{upstream=\"%s\"} %g\n", esc(k), math.Float64frombits(h.sum.Load()))
		fmt.Fprintf(&b, "hopper_upstream_dial_seconds_count{upstream=\"%s\"} %d\n", esc(k), h.n.Load())
	}
	m.mu.Unlock()
	b.WriteString("# HELP hopper_bytes_total Bytes relayed, by direction.\n# TYPE hopper_bytes_total counter\n")
	fmt.Fprintf(&b, "hopper_bytes_total{direction=\"to_upstream\"} %d\nhopper_bytes_total{direction=\"to_client\"} %d\n", m.bytes[0].Load(), m.bytes[1].Load())
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

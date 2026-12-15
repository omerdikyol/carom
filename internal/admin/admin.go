// Package admin serves hopper's operational endpoints: /metrics (Prometheus),
// /pools (JSON snapshot of every group) and /healthz.
//
// There is no authentication: bind it to loopback or a management network.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/omerdikyol/hopper/internal/metrics"
	"github.com/omerdikyol/hopper/internal/pool"
)

// Pools returns the live groups; it is called per request so reloads show up.
type Pools func() map[string]*pool.Pool

// Handler serves the endpoints. With a non-empty token, everything except
// /healthz requires "Authorization: Bearer <token>" (compared in constant
// time); /healthz stays open so load balancers and orchestrators can probe it.
func Handler(m *metrics.Metrics, pools Pools, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.WriteTo(w)
		writeUpstreamGauges(w, pools())
	})
	mux.HandleFunc("/pools", func(w http.ResponseWriter, r *http.Request) {
		out := map[string][]pool.Snapshot{}
		for name, p := range pools() {
			out[name] = p.Snapshot()
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(out)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		// healthy while at least one group still has an upstream that is not held back
		for _, p := range pools() {
			if p.Down() < len(p.Members()) {
				fmt.Fprintln(w, "ok")
				return
			}
		}
		http.Error(w, "every upstream is down", http.StatusServiceUnavailable)
	})
	if token == "" {
		return mux
	}
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			got := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="hopper"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func writeUpstreamGauges(w http.ResponseWriter, pools map[string]*pool.Pool) {
	names := make([]string, 0, len(pools))
	for n := range pools {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# HELP hopper_upstream_up 1 when the upstream's circuit breaker is closed.\n# TYPE hopper_upstream_up gauge\n")
	var active, lat strings.Builder
	active.WriteString("# HELP hopper_upstream_active_connections Connections in flight through the upstream.\n# TYPE hopper_upstream_active_connections gauge\n")
	lat.WriteString("# HELP hopper_upstream_latency_seconds Smoothed (EWMA) handshake latency.\n# TYPE hopper_upstream_latency_seconds gauge\n")
	for _, n := range names {
		for _, s := range pools[n].Snapshot() {
			l := fmt.Sprintf(`{group="%s",upstream="%s"}`, metrics.EscapeLabel(n), metrics.EscapeLabel(s.Upstream))
			up := 0
			if s.State == "closed" {
				up = 1
			}
			fmt.Fprintf(&b, "hopper_upstream_up%s %d\n", l, up)
			fmt.Fprintf(&active, "hopper_upstream_active_connections%s %d\n", l, s.Active)
			fmt.Fprintf(&lat, "hopper_upstream_latency_seconds%s %g\n", l, (time.Duration(s.Latency)).Seconds())
		}
	}
	fmt.Fprint(w, b.String(), active.String(), lat.String())
}

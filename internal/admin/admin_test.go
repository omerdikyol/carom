package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/omerdikyol/hopper/internal/metrics"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
)

func testPool(t *testing.T) *pool.Pool {
	var ups []*upstream.Upstream
	for _, s := range []string{"socks5://a:1?weight=2", "http://b:2"} {
		u, err := upstream.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, u)
	}
	return pool.New(ups, &pool.RoundRobin{}, pool.Options{Cooldown: time.Hour})
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b)
}

func TestEndpoints(t *testing.T) {
	p := testPool(t)
	p.Fail(p.Members()[1]) // b opens
	h := Handler(metrics.New(), func() map[string]*pool.Pool { return map[string]*pool.Pool{"main": p} }, "")

	code, body := get(t, h, "/metrics")
	if code != 200 || !strings.Contains(body, `hopper_upstream_up{group="main",upstream="socks5://a:1"} 1`) ||
		!strings.Contains(body, `hopper_upstream_up{group="main",upstream="http://b:2"} 0`) {
		t.Fatalf("metrics: %d\n%s", code, body)
	}

	code, body = get(t, h, "/pools")
	var got map[string][]pool.Snapshot
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != 200 {
		t.Fatalf("pools: %v %d %s", err, code, body)
	}
	if got["main"][0].State != "closed" || got["main"][1].State != "open" || got["main"][0].Weight != 2 || got["main"][1].OpenUntil == nil {
		t.Fatalf("snapshot wrong: %+v", got["main"])
	}

	if code, _ := get(t, h, "/healthz"); code != 200 {
		t.Fatalf("healthz with one usable upstream: %d", code)
	}
	p.Fail(p.Members()[0])
	if code, _ := get(t, h, "/healthz"); code != 503 {
		t.Fatalf("healthz with every upstream down: %d", code)
	}
}

func TestAdminToken(t *testing.T) {
	p := testPool(t)
	h := Handler(metrics.New(), func() map[string]*pool.Pool { return map[string]*pool.Pool{"main": p} }, "s3cret")
	req := func(path, auth string) int {
		r := httptest.NewRequest("GET", path, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	for _, c := range []struct {
		path, auth string
		want       int
	}{
		{"/metrics", "", 401}, {"/pools", "Bearer wrong", 401}, {"/metrics", "Basic s3cret", 401},
		{"/metrics", "Bearer s3cret", 200}, {"/pools", "Bearer s3cret", 200},
		{"/healthz", "", 200}, // probes stay open
	} {
		if got := req(c.path, c.auth); got != c.want {
			t.Errorf("%s %q: got %d want %d", c.path, c.auth, got, c.want)
		}
	}
}

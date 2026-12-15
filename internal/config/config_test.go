package config

import (
	"strings"
	"testing"
	"time"
)

const good = `{
  "listen": "127.0.0.1:1080",
  "default_group": "main",
  "drain_timeout": "10s",
  "groups": {
    "main": {"upstreams": ["socks5://a:1?weight=3", "http://b:2"], "strategy": "weighted", "cooldown": "20s", "threshold": 2},
    "eu":   {"upstreams": ["socks5://eu:1"], "strategy": "latency", "probe_interval": "5s"},
    "lan":  {"upstreams": ["direct"]}
  },
  "routes": [
    {"match": "*.eu.example.com", "group": "eu"},
    {"match": "10.0.0.0/8", "group": "lan"},
    {"match": "private", "group": "lan"}
  ]
}`

func TestParseAndRoute(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for host, want := range map[string]string{
		"shop.eu.example.com": "eu", "eu.example.com": "eu",
		"10.1.2.3": "lan", "192.168.0.9": "lan", // second rule: private
		"example.org": "main", "8.8.8.8": "main",
	} {
		if r.Pool(host) != r.Pools()[want] {
			t.Errorf("%s routed to the wrong group, want %s", host, want)
		}
	}
	if time.Duration(c.DrainTimeout) != 10*time.Second {
		t.Errorf("drain_timeout = %v", time.Duration(c.DrainTimeout))
	}
}

func TestSingleGroupBecomesDefault(t *testing.T) {
	c, err := Parse([]byte(`{"groups":{"only":{"upstreams":["direct"]}}}`))
	if err != nil || c.DefaultGroup != "only" {
		t.Fatalf("err=%v default=%q", err, c.DefaultGroup)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		`{}`:                                "at least one group",
		`{"groups":{"a":{"upstreams":[]}}}`: "no upstreams",
		`{"groups":{"a":{"upstreams":["ftp://x:1"]}}}`:                                     "scheme",
		`{"groups":{"a":{"upstreams":["direct"],"strategy":"nope"}}}`:                      "unknown strategy",
		`{"groups":{"a":{"upstreams":["direct"]},"b":{"upstreams":["direct"]}}}`:           "default_group",
		`{"default_group":"x","groups":{"a":{"upstreams":["direct"]}}}`:                    "not defined",
		`{"groups":{"a":{"upstreams":["direct"]}},"routes":[{"match":"x","group":"zzz"}]}`: "not defined",
		`{"limits":{"max_conns":-1},"groups":{"a":{"upstreams":["direct"]}}}`:              "negative",
		`{"groups":{"a":{"upstreams":["direct"],"stratgey":"random"}}}`:                    "unknown field",
		`{"groups":{"a":{"upstreams":["direct"],"cooldown":30}}}`:                          "duration",
		`{"groups":{"a":{"upstreams":["direct"]}},"routes":[{"match":"a b","group":"a"}]}`: "bad destination",
	}
	for in, want := range cases {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want error containing %q, got %v", in, want, err)
		}
	}
}

func TestProbeTargetValidation(t *testing.T) {
	for _, bad := range []string{`"nohost"`, `"h:0"`, `"h:99999"`, `"a b:80"`, `"2130706433:80"`} {
		in := `{"groups":{"a":{"upstreams":["direct"],"probe_target":` + bad + `}}}`
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), "probe_target") {
			t.Errorf("%s: want probe_target error, got %v", bad, err)
		}
	}
	if _, err := Parse([]byte(`{"groups":{"a":{"upstreams":["direct"],"probe_target":"example.com:80"}}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestTLSNeedsBoth(t *testing.T) {
	if _, err := Parse([]byte(`{"tls":{"cert":"c.pem"},"groups":{"a":{"upstreams":["direct"]}}}`)); err == nil || !strings.Contains(err.Error(), "both") {
		t.Fatalf("got %v", err)
	}
}

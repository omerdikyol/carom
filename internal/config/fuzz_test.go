package config

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(`{"groups":{"a":{"upstreams":["direct"]}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		r, err := Build(c) // anything Parse accepts must build and route without panicking
		if err != nil {
			t.Fatalf("validated config failed to build: %v", err)
		}
		defer r.Close()
		for _, h := range []string{"example.com", "10.0.0.1", "::1", ""} {
			if r.Pool(h) == nil {
				t.Fatalf("no pool for %q", h)
			}
		}
	})
}

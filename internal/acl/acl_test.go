package acl

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) *ACL {
	a, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestFirstMatchWinsAndDefaultAllow(t *testing.T) {
	a := mustParse(t, `
		allow 10.1.2.3          # exception before the broader deny
		deny  private
		deny  *:25
		allow *.example.com 443
		deny  *.example.com
	`)
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"10.1.2.3", 80, true}, // earlier allow wins
		{"10.1.2.4", 80, false},
		{"127.0.0.1", 22, false},
		{"::1", 80, false},
		{"::ffff:192.168.1.1", 80, false}, // v4-mapped must not bypass
		{"169.254.169.254", 80, false},
		{"8.8.8.8", 80, true},
		{"mail.test", 25, false},
		{"a.example.com", 443, true},
		{"a.example.com", 80, false},
		{"EXAMPLE.com.", 80, false}, // case and trailing dot
		{"example.org", 80, true},
	}
	for _, c := range cases {
		if got, _ := a.Allowed(c.host, c.port); got != c.want {
			t.Errorf("%s:%d allowed=%v want %v", c.host, c.port, got, c.want)
		}
	}
}

func TestNilAndEmptyAllowAll(t *testing.T) {
	var a *ACL
	if ok, _ := a.Allowed("10.0.0.1", 1); !ok {
		t.Fatal("nil ACL must allow")
	}
	if ok, _ := mustParse(t, "# nothing").Allowed("10.0.0.1", 1); !ok {
		t.Fatal("empty ACL must allow")
	}
}

func TestPortRangesAndLists(t *testing.T) {
	a := mustParse(t, "deny * 20-25,8080")
	for port, want := range map[int]bool{19: true, 20: false, 25: false, 26: true, 8080: false, 8081: true} {
		if got, _ := a.Allowed("x.com", port); got != want {
			t.Errorf("port %d allowed=%v want %v", port, got, want)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pat, s string
		want   bool
	}{
		{"*.a.com", "a.com", true}, {"*.a.com", "x.a.com", true}, {"*.a.com", "xa.com", false},
		{"a*b*c", "aXXbYYc", true}, {"a*b*c", "aXXbYY", false}, {"*", "anything", true},
		{"a**", "a", true}, {"*x*", "abc", false},
	} {
		if got := globMatch(c.pat, c.s); got != c.want {
			t.Errorf("globMatch(%q,%q)=%v want %v", c.pat, c.s, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{"permit *", "deny", "deny a b c d", "deny * 0", "deny * 70000", "deny * 9-3", "deny a/b"} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("%q should fail", s)
		}
	}
}

func FuzzGlobMatch(f *testing.F) {
	f.Add("*.a.com", "x.a.com")
	f.Fuzz(func(t *testing.T, pat, s string) { _ = globMatch(pat, s) }) // must not panic or hang
}

func TestRulesAreNormalizedLikeTargets(t *testing.T) {
	a := mustParse(t, "deny ::ffff:10.0.0.1\ndeny ::ffff:192.168.0.0/112\ndeny evil.com.\ndeny *.bad.org.\n")
	for _, host := range []string{"10.0.0.1", "::ffff:10.0.0.1", "192.168.5.5", "evil.com", "evil.com.", "x.bad.org", "bad.org."} {
		if ok, _ := a.Allowed(host, 80); ok {
			t.Errorf("%s should be denied", host)
		}
	}
	if ok, _ := a.Allowed("10.0.0.2", 80); !ok {
		t.Error("10.0.0.2 should be allowed")
	}
}

package upstream

import "testing"

func TestValidHost(t *testing.T) {
	for h, want := range map[string]bool{
		"example.com": true, "a-b_c.example.org": true, "1.2.3.4": true, "::1": true, "2001:db8::1": true,
		"xn--bcher-kva.example": true,
		"":                      false, "a b": false, "a\r\nb": false, "000]0000000": false, "[::1]": false,
		"2130706433": false, "0x7f000001": false, "0177.0.0.1": false, "127.1": false, "2852039166": false,
		"host.0x1f": false, "a.123": false, "123abc.example": true, "0xyz.example": true,
		"a/b": false, "u@h": false, "h?x": false, "h#x": false, "h:80": false, "a%41": false,
	} {
		if got := ValidHost(h); got != want {
			t.Errorf("ValidHost(%q)=%v want %v", h, got, want)
		}
	}
}

func TestParseWeight(t *testing.T) {
	u, err := Parse("socks5://u:p@h:1?weight=7")
	if err != nil || u.Weight != 7 || u.Addr != "h:1" {
		t.Fatalf("%+v %v", u, err)
	}
	if u.Raw != "socks5://u:xxxxx@h:1" {
		t.Fatalf("password must be redacted in Raw, got %s", u.Raw)
	}
	for _, bad := range []string{"socks5://h:1?weight=0", "socks5://h:1?weight=x", "socks5://h:1?weight=5000"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

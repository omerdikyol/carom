package upstream

import (
	"net"
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{"direct", "socks5://u:p@h:1?weight=3", "http://h:80", "socks5://[::1]:1080", "ftp://x:1", "socks5://h", "http://h:1?weight=0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := Parse(s)
		if err != nil {
			return
		}
		if u.Weight < 1 || u.Weight > 1000 {
			t.Fatalf("weight out of range: %d", u.Weight)
		}
		if u.Scheme != "direct" && u.Addr == "" {
			t.Fatalf("%q parsed without an address", s)
		}
	})
}

func FuzzValidHost(f *testing.F) {
	for _, s := range []string{"example.com", "1.2.3.4", "::1", "a b", "a\r\nb", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if !ValidHost(h) {
			return
		}
		if net.ParseIP(h) == nil && numericLabel(h[strings.LastIndexByte(h, '.')+1:]) {
			t.Fatalf("ValidHost(%q) allowed a non-canonical numeric host", h)
		}
		for i := 0; i < len(h); i++ {
			if h[i] <= 0x20 || h[i] == 0x7f { // nothing that could end a request line may pass
				t.Fatalf("ValidHost(%q) allowed control or space byte at %d", h, i)
			}
		}
	})
}

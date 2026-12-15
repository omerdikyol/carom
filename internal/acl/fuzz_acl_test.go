package acl

import (
	"strings"
	"testing"
)

func FuzzParseAndMatch(f *testing.F) {
	f.Add("deny private\nallow *.example.com 443\ndeny *:25\n", "a.example.com", 443)
	f.Add("deny 10.0.0.0/8 1-1024", "10.1.1.1", 80)
	f.Fuzz(func(t *testing.T, rules, host string, port int) {
		a, err := Parse(strings.NewReader(rules))
		if err != nil {
			return
		}
		a.Allowed(host, port) // must not panic, whatever the rules and host
	})
}

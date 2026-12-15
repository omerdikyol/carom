// Package acl decides which destinations a proxy client may reach.
//
// Rules, one per line, first match wins, default allow:
//
//	deny  private            # loopback, RFC 1918, link-local, ULA, CGNAT
//	deny  10.1.0.0/16 22,25  # CIDR with ports
//	allow *.example.com 443  # host glob (a leading "*." also matches the bare domain)
//	deny  *:25               # any host, port 25
//	deny  *                  # everything else
//
// Limit: CIDR and `private` rules match literal IP targets only. A hostname
// is not resolved here, so `deny private` does not stop a name that resolves
// to a private address when the chosen upstream resolves it. Upgrade path:
// resolve in the proxy and check the addresses before dialling.
package acl

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type portRange struct{ lo, hi int }

// Pattern matches a destination host: "*", "private", a CIDR or IP, or a host glob.
type Pattern struct {
	any  bool           // "*": every destination
	nets []netip.Prefix // CIDR / IP / private
	glob string         // lower-case host glob
}

type rule struct {
	allow bool
	Pattern
	ports []portRange // empty = any port
	src   string
}

// ACL is an ordered rule list. The zero value allows everything.
type ACL struct{ rules []rule }

var privateNets = mustPrefixes(
	"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
	"::1/128", "fc00::/7", "fe80::/10", "::/128",
)

func mustPrefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// Parse reads rules from r.
func Parse(r io.Reader) (*ACL, error) {
	a := &ACL{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		ru, err := parseRule(f)
		if err != nil {
			return nil, fmt.Errorf("acl line %d: %w", n, err)
		}
		a.rules = append(a.rules, ru)
	}
	return a, sc.Err()
}

func parseRule(f []string) (rule, error) {
	ru := rule{src: strings.Join(f, " ")}
	switch f[0] {
	case "allow":
		ru.allow = true
	case "deny":
	default:
		return ru, fmt.Errorf("want allow or deny, got %q", f[0])
	}
	if len(f) < 2 || len(f) > 3 {
		return ru, fmt.Errorf("want: %s <destination> [ports]", f[0])
	}
	dest, ports := f[1], ""
	if len(f) == 3 {
		ports = f[2]
	} else if h, p, ok := cutLastColon(dest); ok { // "*:25" shorthand
		dest, ports = h, p
	}
	pat, err := ParsePattern(dest)
	if err != nil {
		return ru, err
	}
	ru.Pattern = pat
	for _, p := range strings.Split(ports, ",") {
		if p == "" {
			continue
		}
		lo, hi, _ := strings.Cut(p, "-")
		l, err1 := strconv.Atoi(lo)
		h := l
		var err2 error
		if hi != "" {
			h, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
			return ru, fmt.Errorf("bad port %q", p)
		}
		ru.ports = append(ru.ports, portRange{l, h})
	}
	return ru, nil
}

// ParsePattern parses a destination pattern (see Pattern).
func ParsePattern(dest string) (Pattern, error) {
	var pt Pattern
	switch {
	case dest == "*":
		pt.any = true
	case dest == "private":
		pt.nets = privateNets
	default:
		if p, err := netip.ParsePrefix(dest); err == nil {
			pt.nets = []netip.Prefix{normalizePrefix(p)}
		} else if ip, err := netip.ParseAddr(dest); err == nil {
			ip = ip.Unmap() // targets are unmapped before matching, so rules must be too
			pt.nets = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
		} else if dest == "" || strings.ContainsAny(dest, " /\\") {
			return pt, fmt.Errorf("bad destination %q", dest)
		} else {
			pt.glob = strings.TrimSuffix(strings.ToLower(dest), ".") // targets lose their trailing dot too
		}
	}
	return pt, nil
}

// Match reports whether host (a name or an IP literal) matches the pattern.
func (pt Pattern) Match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip, err := netip.ParseAddr(host)
	if err == nil {
		ip = ip.Unmap()
	}
	return pt.match(host, ip, err == nil)
}

func cutLastColon(s string) (string, string, bool) {
	if strings.Count(s, ":") != 1 { // leave bare IPv6 alone
		return s, "", false
	}
	h, p, _ := strings.Cut(s, ":")
	return h, p, true
}

// Allowed reports whether host:port may be reached and which rule decided
// (empty when the default applied).
func (a *ACL) Allowed(host string, port int) (bool, string) {
	if a == nil {
		return true, ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip, ipErr := netip.ParseAddr(host)
	if ipErr == nil {
		ip = ip.Unmap()
	}
	for _, r := range a.rules {
		if r.matches(host, ip, ipErr == nil, port) {
			return r.allow, r.src
		}
	}
	return true, ""
}

func (r rule) matches(host string, ip netip.Addr, isIP bool, port int) bool {
	if len(r.ports) > 0 {
		ok := false
		for _, p := range r.ports {
			ok = ok || (port >= p.lo && port <= p.hi)
		}
		if !ok {
			return false
		}
	}
	return r.match(host, ip, isIP)
}

func (pt Pattern) match(host string, ip netip.Addr, isIP bool) bool {
	switch {
	case pt.any:
		return true
	case pt.nets != nil:
		if !isIP {
			return false
		}
		for _, n := range pt.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	default:
		if isIP {
			return false
		}
		return globMatch(pt.glob, host)
	}
}

// globMatch supports "*" as any run of characters; "*.x.com" also matches "x.com".
func globMatch(pat, s string) bool {
	if strings.HasPrefix(pat, "*.") && s == pat[2:] {
		return true
	}
	// iterative wildcard match, no regexp, linear-ish
	px, sx, star, mark := 0, 0, -1, 0
	for sx < len(s) {
		switch {
		case px < len(pat) && pat[px] == '*':
			star, mark = px, sx
			px++
		case px < len(pat) && pat[px] == s[sx]:
			px, sx = px+1, sx+1
		case star >= 0:
			mark++
			px, sx = star+1, mark
		default:
			return false
		}
	}
	for px < len(pat) && pat[px] == '*' {
		px++
	}
	return px == len(pat)
}

// SplitHostPort is a convenience for callers holding "host:port" targets.
func SplitHostPort(target string) (string, int, error) {
	h, p, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(p)
	return h, n, err
}

// normalizePrefix makes an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/N, N >= 96)
// an ordinary IPv4 prefix, matching how targets are unmapped.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

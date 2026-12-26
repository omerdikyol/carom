// Package upstream dials destinations directly or through SOCKS5 / HTTP CONNECT hops.
package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Upstream is one hop: "direct", socks5://[user:pass@]host:port or
// http://[user:pass@]host:port (HTTP CONNECT proxy).
type Upstream struct {
	Raw    string
	Scheme string // direct | socks5 | http
	Addr   string
	User   *url.Userinfo
	TLS    *tls.Config // https:// upstreams only: TLS to the proxy, then CONNECT
	Weight int         // relative share for weighted strategies, from ?weight=N (default 1)
}

func Parse(s string) (*Upstream, error) {
	if s == "direct" {
		return &Upstream{Raw: s, Scheme: "direct", Weight: 1}, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad upstream %q", s)
	}
	switch u.Scheme {
	case "socks5", "http", "https":
	default:
		return nil, fmt.Errorf("bad upstream %q: scheme must be socks5, http, https or direct", s)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("bad upstream %q: need host:port", s)
	}
	weight := 1
	if w := u.Query().Get("weight"); w != "" {
		n, err := strconv.Atoi(w)
		if err != nil || n < 1 || n > 1000 {
			return nil, fmt.Errorf("bad upstream %q: weight must be 1..1000", s)
		}
		weight = n
	}
	up := &Upstream{Scheme: u.Scheme, Addr: u.Host, User: u.User, Weight: weight}
	if u.Scheme == "https" {
		host, _, _ := net.SplitHostPort(u.Host)
		up.TLS = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if ca := u.Query().Get("ca"); ca != "" { // private CA for this proxy
			pem, err := os.ReadFile(ca)
			if err != nil {
				return nil, fmt.Errorf("bad upstream %q: %w", s, err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("bad upstream %q: no certificates in %s", s, ca)
			}
			up.TLS.RootCAs = roots
		}
	}
	u.RawQuery = ""
	up.Raw = u.Redacted()
	return up, nil
}

// TargetError marks a failure of the destination, not of the upstream: the hop
// itself worked, so it must not be sidelined and other hops won't do better.
type TargetError struct{ error }

func (u *Upstream) Dial(ctx context.Context, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	if u.Scheme == "direct" {
		c, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, TargetError{err}
		}
		return c, nil
	}
	tc, err := d.DialContext(ctx, "tcp", u.Addr)
	if err != nil {
		return nil, err
	}
	var c net.Conn = tc
	dl := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	c.SetDeadline(dl)
	// cancel = abort the handshake now; on tc, because c is reassigned below
	stop := context.AfterFunc(ctx, func() { tc.SetDeadline(time.Now()) })
	switch u.Scheme {
	case "socks5":
		err = socks5Connect(c, u.User, target)
	case "https":
		tlsConn := tls.Client(c, u.TLS)
		c = tlsConn // closing c now closes the TLS layer and the socket
		if err = tlsConn.HandshakeContext(ctx); err == nil {
			err = httpConnect(c, u.User, target)
		}
	default:
		err = httpConnect(c, u.User, target)
	}
	if !stop() { // the cancel callback already ran or is running: the conn's deadline is poisoned
		c.Close()
		return nil, context.Cause(ctx)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// ValidHost rejects empty names and anything that could break out of a
// request line (spaces, control chars, colons in a non-IP name).
// ValidHost reports whether h is safe to put in a request line.
func ValidHost(h string) bool {
	if h == "" || len(h) > 255 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	// A name whose last label is numeric ("2130706433", "0x7f000001", "127.1",
	// "0177.0.0.1") is an IPv4 literal in the legacy inet_aton forms that
	// libc resolvers and many proxies accept. It would slip past IP/CIDR ACL
	// rules, which only see canonical dotted quads, so only the canonical form
	// (handled above) is allowed. No real TLD is numeric.
	last := h[strings.LastIndexByte(h, '.')+1:]
	if numericLabel(last) {
		return false
	}
	for i := 0; i < len(h); i++ {
		// controls, space and DEL end a request line; the rest are URL/authority
		// delimiters that would make "host:port" ambiguous when re-split
		if h[i] <= 0x20 || h[i] == 0x7f || strings.IndexByte(":[]/\\@?#%", h[i]) >= 0 {
			return false
		}
	}
	return true
}

func socks5Connect(c net.Conn, user *url.Userinfo, target string) error {
	host, portS, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portS, 10, 16)
	if err != nil || port == 0 || !ValidHost(host) {
		return errors.New("bad target")
	}
	methods := []byte{0x00}
	if user != nil {
		methods = []byte{0x00, 0x02}
	}
	if _, err := c.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[0] != 5 {
		return errors.New("socks5: upstream is not a SOCKS5 server")
	}
	switch rep[1] {
	case 0x00:
	case 0x02:
		if user == nil {
			return errors.New("socks5: upstream demands auth")
		}
		pw, _ := user.Password()
		u := user.Username()
		if len(u) > 255 || len(pw) > 255 {
			return errors.New("socks5: credentials longer than 255 bytes")
		}
		msg := append([]byte{1, byte(len(u))}, u...)
		msg = append(append(msg, byte(len(pw))), pw...)
		if _, err := c.Write(msg); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[0] != 1 || rep[1] != 0 {
			return errors.New("socks5: auth rejected")
		}
	default:
		return errors.New("socks5: no acceptable auth method")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(append(req, 1), ip.To4()...)
	} else if ip != nil {
		req = append(append(req, 4), ip.To16()...)
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 5 {
		return errors.New("socks5: bad connect reply")
	}
	if h[1] != 0 {
		err := fmt.Errorf("socks5: upstream reply code %d", h[1])
		if h[1] >= 3 && h[1] <= 6 { // net/host unreachable, refused, TTL expired
			return TargetError{err}
		}
		return err
	}
	return discardAddr(c, h[3])
}

// discardAddr reads the BND.ADDR + BND.PORT tail of a SOCKS5 reply.
func discardAddr(r io.Reader, atyp byte) error {
	n := 0
	switch atyp {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		n = int(l[0])
	default:
		return errors.New("socks5: bad address type")
	}
	_, err := io.CopyN(io.Discard, r, int64(n+2))
	return err
}

func httpConnect(c net.Conn, user *url.Userinfo, target string) error {
	if h, p, err := net.SplitHostPort(target); err != nil || !ValidHost(h) || p == "" {
		return errors.New("bad target")
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if user != nil {
		pw, _ := user.Password()
		req += "Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+pw)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		return err
	}
	// Read byte-by-byte so nothing past the blank line (tunnelled data that
	// servers like SSH/SMTP send first) is swallowed by a buffer.
	var hdr []byte
	var one [1]byte
	for len(hdr) < 8192 && !bytes.HasSuffix(hdr, []byte("\r\n\r\n")) {
		if _, err := io.ReadFull(c, one[:]); err != nil {
			return err
		}
		hdr = append(hdr, one[0])
	}
	if !bytes.HasSuffix(hdr, []byte("\r\n\r\n")) {
		return errors.New("http upstream: response header too large")
	}
	line, _, _ := bytes.Cut(hdr, []byte("\r\n"))
	f := bytes.Fields(line)
	if len(f) < 2 || !bytes.HasPrefix(f[0], []byte("HTTP/")) || string(f[1]) != "200" {
		err := fmt.Errorf("http upstream: %s", line)
		if len(f) >= 2 && (string(f[1]) == "502" || string(f[1]) == "503" || string(f[1]) == "504") {
			return TargetError{err}
		}
		return err
	}
	return nil
}

// numericLabel reports whether l is all decimal digits or 0x-prefixed hex.
func numericLabel(l string) bool {
	if l == "" {
		return false
	}
	if len(l) > 2 && (l[:2] == "0x" || l[:2] == "0X") {
		l = l[2:]
		for i := 0; i < len(l); i++ {
			c := l[i] | 0x20
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return true
}

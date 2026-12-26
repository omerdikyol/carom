package upstream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type dialResult struct {
	conn net.Conn
	err  error
}

func waitDial(t *testing.T, ch <-chan dialResult) dialResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(2 * time.Second):
		t.Fatal("Dial did not return")
		return dialResult{}
	}
}

func waitServer(t *testing.T, ch <-chan error) {
	t.Helper()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatalf("fake server: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake server did not finish")
	}
}

func serveConn(t *testing.T, ln net.Listener, handle func(net.Conn) error) <-chan error {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	ch := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- err
			return
		}
		t.Cleanup(func() { c.Close() })
		defer c.Close()
		ch <- handle(c)
	}()
	return ch
}

func tcpServer(t *testing.T, handle func(net.Conn) error) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	return ln.Addr().String(), serveConn(t, ln, handle)
}

func tlsServer(t *testing.T, cert tls.Certificate, handle func(net.Conn) error) (string, <-chan error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	return ln.Addr().String(), serveConn(t, ln, handle)
}

func readExact(c net.Conn, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read %d bytes (% x): %w", len(want), want, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("got % x, want % x", got, want)
	}
	return nil
}

func writeBytes(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func echoPayload(c net.Conn, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("payload got %q, want %q", got, want)
	}
	if err := writeBytes(c, got); err != nil {
		return fmt.Errorf("write echo: %w", err)
	}
	return nil
}

func dialError(t *testing.T, up *Upstream, target string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := up.Dial(ctx, target)
	if conn != nil {
		conn.Close()
		t.Fatalf("Dial(%q) returned a connection with error %v", target, err)
	}
	if err == nil {
		t.Fatalf("Dial(%q) succeeded, want error", target)
	}
	return err
}

func assertTargetClass(t *testing.T, err error, want bool) {
	t.Helper()
	var te TargetError
	if got := errors.As(err, &te); got != want {
		t.Fatalf("errors.As(%v, *TargetError) = %v, want %v", err, got, want)
	}
}

func testTLSMaterial(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "carom test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "carom test server"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, caPEM
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestParseSchemesRedactionAndWeights(t *testing.T) {
	up, err := Parse("direct")
	if err != nil {
		t.Fatalf("Parse(direct): %v", err)
	}
	if up.Scheme != "direct" || up.Addr != "" || up.User != nil || up.TLS != nil || up.Weight != 1 || up.Raw != "direct" {
		t.Fatalf("Parse(direct) = %+v", up)
	}

	cases := []struct {
		raw, scheme, addr, user, pass, wantRaw string
		hasPass, wantsTLS                      bool
		weight                                 int
	}{
		{"http://alice:s3cr3t@example.com:8080", "http", "example.com:8080", "alice", "s3cr3t", "http://alice:xxxxx@example.com:8080", true, false, 1},
		{"socks5://bob@example.com:1080?weight=9", "socks5", "example.com:1080", "bob", "", "socks5://bob@example.com:1080", false, false, 9},
		{"https://carol:pw@example.com:8443?weight=1000", "https", "example.com:8443", "carol", "pw", "https://carol:xxxxx@example.com:8443", true, true, 1000},
	}
	for _, tc := range cases {
		up, err := Parse(tc.raw)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.raw, err)
		}
		if up.Scheme != tc.scheme || up.Addr != tc.addr || up.Weight != tc.weight || up.Raw != tc.wantRaw {
			t.Fatalf("Parse(%q) = %+v", tc.raw, up)
		}
		if up.User == nil || up.User.Username() != tc.user {
			t.Fatalf("Parse(%q).User = %v, want username %q", tc.raw, up.User, tc.user)
		}
		if pw, ok := up.User.Password(); ok != tc.hasPass || pw != tc.pass {
			t.Fatalf("Parse(%q) password = %q, %v; want %q, %v", tc.raw, pw, ok, tc.pass, tc.hasPass)
		}
		if (up.TLS != nil) != tc.wantsTLS {
			t.Fatalf("Parse(%q).TLS = %v, wantsTLS=%v", tc.raw, up.TLS, tc.wantsTLS)
		}
		if tc.wantsTLS {
			if up.TLS.ServerName != "example.com" || up.TLS.MinVersion != tls.VersionTLS12 {
				t.Fatalf("Parse(%q).TLS = ServerName %q MinVersion %x", tc.raw, up.TLS.ServerName, up.TLS.MinVersion)
			}
		}
	}

	up, err = Parse("socks5://[::1]:1080")
	if err != nil {
		t.Fatalf("Parse IPv6 host: %v", err)
	}
	if up.Addr != "[::1]:1080" || up.Raw != "socks5://[::1]:1080" || up.Weight != 1 {
		t.Fatalf("Parse IPv6 host = %+v", up)
	}

	for _, tc := range []struct {
		raw    string
		weight int
		ok     bool
	}{
		{"socks5://h:1", 1, true},
		{"socks5://h:1?weight=1", 1, true},
		{"socks5://h:1?weight=1000", 1000, true},
		{"socks5://h:1?weight=-1", 0, false},
		{"socks5://h:1?weight=1001", 0, false},
		{"socks5://h:1?weight=1.5", 0, false},
	} {
		up, err := Parse(tc.raw)
		if tc.ok {
			if err != nil || up.Weight != tc.weight {
				t.Fatalf("Parse(%q) = %+v, %v; want weight %d", tc.raw, up, err, tc.weight)
			}
		} else if err == nil || !strings.Contains(err.Error(), "weight must be 1..1000") {
			t.Fatalf("Parse(%q) error = %v, want weight error", tc.raw, err)
		}
	}
}

func TestParseCAAndErrors(t *testing.T) {
	_, caPEM := testTLSMaterial(t)
	caPath := writeTempFile(t, "ca.pem", caPEM)
	q := url.Values{}
	q.Set("ca", caPath)
	q.Set("weight", "4")
	raw := "https://u:p@127.0.0.1:8443?" + q.Encode()
	up, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse with ca: %v", err)
	}
	if up.TLS == nil || up.TLS.RootCAs == nil || up.TLS.ServerName != "127.0.0.1" || up.TLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("Parse with ca TLS = %+v", up.TLS)
	}
	if up.Weight != 4 || up.Raw != "https://u:xxxxx@127.0.0.1:8443" {
		t.Fatalf("Parse with ca = %+v", up)
	}

	missing := filepath.Join(t.TempDir(), "missing.pem")
	_, err = Parse("https://127.0.0.1:8443?ca=" + url.QueryEscape(missing))
	if err == nil || !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "bad upstream") {
		t.Fatalf("missing ca error = %v", err)
	}
	badPath := writeTempFile(t, "bad.pem", []byte("not a certificate"))
	_, err = Parse("https://127.0.0.1:8443?ca=" + url.QueryEscape(badPath))
	if err == nil || !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("invalid ca error = %v", err)
	}

	for _, raw := range []string{
		"ftp://example.com:21",
		"http://example.com",
		"http:///path",
		"socks5://",
		"://bad",
	} {
		if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), "bad upstream") {
			t.Fatalf("Parse(%q) error = %v, want bad upstream", raw, err)
		}
	}
}

func TestDialDirect(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		payload := []byte("direct tunnel payload")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srvCh := serveConn(t, ln, func(c net.Conn) error {
			return echoPayload(c, payload)
		})
		up, err := Parse("direct")
		if err != nil {
			t.Fatalf("Parse(direct): %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := up.Dial(ctx, ln.Addr().String())
		if err != nil {
			t.Fatalf("Dial direct: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := writeBytes(conn, payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		waitServer(t, srvCh)
	})

	t.Run("refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		if err := ln.Close(); err != nil {
			t.Fatalf("close listener: %v", err)
		}
		t.Cleanup(func() { ln.Close() })
		up, err := Parse("direct")
		if err != nil {
			t.Fatalf("Parse(direct): %v", err)
		}
		err = dialError(t, up, addr)
		assertTargetClass(t, err, true)
	})
}

func TestDialSOCKS5Success(t *testing.T) {
	payload := []byte("socks5 tunnel payload")
	ipv4Req := []byte{5, 1, 0, 1, 203, 0, 113, 7, 0x1f, 0x90}
	ipv6Req := []byte{
		5, 1, 0, 4,
		0x20, 0x01, 0x0d, 0xb8,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0x01,
		0x20, 0xfb,
	}
	hostReq := append(append([]byte{5, 1, 0, 3, 11}, []byte("example.com")...), 0x01, 0xbb)
	authMsg := []byte("\x01\x05alice\x06s3cr3t")

	cases := []struct {
		name                          string
		auth                          bool
		target                        string
		greeting, authReq, connectReq []byte
		connectReply                  []byte
	}{
		{
			name:         "no auth IPv4",
			target:       "203.0.113.7:8080",
			greeting:     []byte{5, 1, 0},
			connectReq:   ipv4Req,
			connectReply: []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90},
		},
		{
			name:         "no auth IPv6",
			target:       "[2001:db8::1]:8443",
			greeting:     []byte{5, 1, 0},
			connectReq:   ipv6Req,
			connectReply: []byte{5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x38},
		},
		{
			name:         "auth hostname",
			auth:         true,
			target:       "example.com:443",
			greeting:     []byte{5, 2, 0, 2},
			authReq:      authMsg,
			connectReq:   hostReq,
			connectReply: []byte{5, 0, 0, 3, 3, 'b', 'n', 'd', 0x1f, 0x90},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, srvCh := tcpServer(t, func(c net.Conn) error {
				if err := readExact(c, tc.greeting); err != nil {
					return fmt.Errorf("greeting: %w", err)
				}
				if tc.auth {
					if err := writeBytes(c, []byte{5, 2}); err != nil {
						return fmt.Errorf("method reply: %w", err)
					}
					if err := readExact(c, tc.authReq); err != nil {
						return fmt.Errorf("auth: %w", err)
					}
					if err := writeBytes(c, []byte{1, 0}); err != nil {
						return fmt.Errorf("auth reply: %w", err)
					}
				} else {
					if err := writeBytes(c, []byte{5, 0}); err != nil {
						return fmt.Errorf("method reply: %w", err)
					}
				}
				if err := readExact(c, tc.connectReq); err != nil {
					return fmt.Errorf("connect request: %w", err)
				}
				if err := writeBytes(c, tc.connectReply); err != nil {
					return fmt.Errorf("connect reply: %w", err)
				}
				return echoPayload(c, payload)
			})
			raw := "socks5://" + addr
			if tc.auth {
				raw = "socks5://alice:s3cr3t@" + addr
			}
			up, err := Parse(raw)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := up.Dial(ctx, tc.target)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			t.Cleanup(func() { conn.Close() })
			if err := writeBytes(conn, payload); err != nil {
				t.Fatalf("write payload: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
			waitServer(t, srvCh)
		})
	}
}

func TestDialSOCKS5Errors(t *testing.T) {
	greeting := []byte{5, 1, 0}
	connectReq := []byte{5, 1, 0, 1, 203, 0, 113, 7, 0x1f, 0x90}
	authGreeting := []byte{5, 2, 0, 2}
	authMsg := []byte("\x01\x05alice\x06s3cr3t")

	cases := []struct {
		name       string
		auth       bool
		serve      func(net.Conn) error
		wantErr    string
		wantTarget bool
	}{
		{
			name: "not a socks5 server",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				return writeBytes(c, []byte{4, 0})
			},
			wantErr: "not a SOCKS5 server",
		},
		{
			name: "no acceptable method",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, 1})
			},
			wantErr: "no acceptable auth method",
		},
		{
			name: "auth demanded without credentials",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, 2})
			},
			wantErr: "upstream demands auth",
		},
		{
			name: "auth rejected",
			auth: true,
			serve: func(c net.Conn) error {
				if err := readExact(c, authGreeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 2}); err != nil {
					return err
				}
				if err := readExact(c, authMsg); err != nil {
					return err
				}
				return writeBytes(c, []byte{1, 1})
			},
			wantErr: "auth rejected",
		},
		{
			name: "bad auth reply version",
			auth: true,
			serve: func(c net.Conn) error {
				if err := readExact(c, authGreeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 2}); err != nil {
					return err
				}
				if err := readExact(c, authMsg); err != nil {
					return err
				}
				return writeBytes(c, []byte{0, 0})
			},
			wantErr: "auth rejected",
		},
		{
			name: "bad connect reply version",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 0}); err != nil {
					return err
				}
				if err := readExact(c, connectReq); err != nil {
					return err
				}
				return writeBytes(c, []byte{4, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			},
			wantErr: "bad connect reply",
		},
		{
			name: "bad bound address type",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 0}); err != nil {
					return err
				}
				if err := readExact(c, connectReq); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, 0, 0, 9})
			},
			wantErr: "bad address type",
		},
		{
			name: "truncated method reply",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				return writeBytes(c, []byte{5})
			},
			wantErr: "EOF",
		},
		{
			name: "truncated connect reply header",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 0}); err != nil {
					return err
				}
				if err := readExact(c, connectReq); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, 0})
			},
			wantErr: "EOF",
		},
		{
			name: "truncated bound address",
			serve: func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 0}); err != nil {
					return err
				}
				if err := readExact(c, connectReq); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, 0, 0, 3, 4, 'a', 'b'})
			},
			wantErr: "EOF",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, srvCh := tcpServer(t, tc.serve)
			raw := "socks5://" + addr
			if tc.auth {
				raw = "socks5://alice:s3cr3t@" + addr
			}
			up, err := Parse(raw)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = dialError(t, up, "203.0.113.7:8080")
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, tc.wantErr)
			}
			assertTargetClass(t, err, tc.wantTarget)
			waitServer(t, srvCh)
		})
	}
}

func TestDialSOCKS5ReplyCodeClassification(t *testing.T) {
	greeting := []byte{5, 1, 0}
	connectReq := []byte{5, 1, 0, 1, 203, 0, 113, 7, 0x1f, 0x90}
	for _, tc := range []struct {
		code       byte
		wantTarget bool
	}{
		{3, true}, {4, true}, {5, true}, {6, true},
		{1, false}, {2, false}, {7, false}, {8, false},
	} {
		t.Run(fmt.Sprintf("code %d", tc.code), func(t *testing.T) {
			addr, srvCh := tcpServer(t, func(c net.Conn) error {
				if err := readExact(c, greeting); err != nil {
					return err
				}
				if err := writeBytes(c, []byte{5, 0}); err != nil {
					return err
				}
				if err := readExact(c, connectReq); err != nil {
					return err
				}
				return writeBytes(c, []byte{5, tc.code, 0, 1, 0, 0, 0, 0, 0, 0})
			})
			up, err := Parse("socks5://" + addr)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = dialError(t, up, "203.0.113.7:8080")
			wantErr := fmt.Sprintf("upstream reply code %d", tc.code)
			if !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("error = %q, want substring %q", err, wantErr)
			}
			assertTargetClass(t, err, tc.wantTarget)
			waitServer(t, srvCh)
		})
	}
}

func TestDialSOCKS5CredentialsTooLong(t *testing.T) {
	addr, srvCh := tcpServer(t, func(c net.Conn) error {
		if err := readExact(c, []byte{5, 2, 0, 2}); err != nil {
			return err
		}
		return writeBytes(c, []byte{5, 2})
	})
	raw := "socks5://u:" + strings.Repeat("p", 256) + "@" + addr
	up, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	err = dialError(t, up, "example.com:80")
	if !strings.Contains(err.Error(), "credentials longer than 255 bytes") {
		t.Fatalf("error = %v", err)
	}
	assertTargetClass(t, err, false)
	waitServer(t, srvCh)
}

func TestDialHTTPConnectSuccess(t *testing.T) {
	payload := []byte("http tunnel payload")
	banner := []byte("220 banner right after header\r\n")
	cases := []struct {
		name, auth, target, wantReq string
	}{
		{
			name:    "no auth IPv4",
			target:  "203.0.113.7:8080",
			wantReq: "CONNECT 203.0.113.7:8080 HTTP/1.1\r\nHost: 203.0.113.7:8080\r\n\r\n",
		},
		{
			name:    "auth hostname",
			auth:    "alice:s3cr3t",
			target:  "example.com:443",
			wantReq: "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic YWxpY2U6czNjcjN0\r\n\r\n",
		},
		{
			name:    "no auth IPv6",
			target:  "[2001:db8::1]:443",
			wantReq: "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, srvCh := tcpServer(t, func(c net.Conn) error {
				if err := readExact(c, []byte(tc.wantReq)); err != nil {
					return fmt.Errorf("request: %w", err)
				}
				resp := append([]byte("HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n"), banner...)
				if err := writeBytes(c, resp); err != nil {
					return fmt.Errorf("response: %w", err)
				}
				return echoPayload(c, payload)
			})
			raw := "http://" + addr
			if tc.auth != "" {
				raw = "http://" + tc.auth + "@" + addr
			}
			up, err := Parse(raw)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := up.Dial(ctx, tc.target)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			t.Cleanup(func() { conn.Close() })
			gotBanner := make([]byte, len(banner))
			if _, err := io.ReadFull(conn, gotBanner); err != nil {
				t.Fatalf("read banner: %v", err)
			}
			if !bytes.Equal(gotBanner, banner) {
				t.Fatalf("banner = %q, want %q", gotBanner, banner)
			}
			if err := writeBytes(conn, payload); err != nil {
				t.Fatalf("write payload: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
			waitServer(t, srvCh)
		})
	}
}

func TestDialHTTPStatusClassification(t *testing.T) {
	wantReq := "CONNECT 203.0.113.7:8080 HTTP/1.1\r\nHost: 203.0.113.7:8080\r\n\r\n"
	for _, tc := range []struct {
		status     string
		wantTarget bool
	}{
		{"502 Bad Gateway", true},
		{"503 Service Unavailable", true},
		{"504 Gateway Timeout", true},
		{"403 Forbidden", false},
		{"407 Proxy Authentication Required", false},
		{"500 Internal Server Error", false},
		{"301 Moved Permanently", false},
	} {
		t.Run(strings.Fields(tc.status)[0], func(t *testing.T) {
			addr, srvCh := tcpServer(t, func(c net.Conn) error {
				if err := readExact(c, []byte(wantReq)); err != nil {
					return err
				}
				return writeBytes(c, []byte("HTTP/1.1 "+tc.status+"\r\nContent-Length: 0\r\n\r\n"))
			})
			up, err := Parse("http://" + addr)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = dialError(t, up, "203.0.113.7:8080")
			wantErr := "http upstream: HTTP/1.1 " + tc.status
			if !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("error = %q, want substring %q", err, wantErr)
			}
			assertTargetClass(t, err, tc.wantTarget)
			waitServer(t, srvCh)
		})
	}
}

func TestDialHTTPMalformedReplies(t *testing.T) {
	wantReq := "CONNECT 203.0.113.7:8080 HTTP/1.1\r\nHost: 203.0.113.7:8080\r\n\r\n"
	for _, tc := range []struct {
		name, response, wantErr string
	}{
		{"bad protocol", "NOTHTTP/1.1 200 OK\r\n\r\n", "http upstream: NOTHTTP/1.1 200 OK"},
		{"wrong protocol prefix", "HTTPX/1.1 200 OK\r\n\r\n", "http upstream: HTTPX/1.1 200 OK"},
		{"missing status", "HTTP/1.1\r\n\r\n", "http upstream: HTTP/1.1"},
		{"truncated header", "HTTP/1.1 200 OK\r\n", "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, srvCh := tcpServer(t, func(c net.Conn) error {
				if err := readExact(c, []byte(wantReq)); err != nil {
					return err
				}
				return writeBytes(c, []byte(tc.response))
			})
			up, err := Parse("http://" + addr)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = dialError(t, up, "203.0.113.7:8080")
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, tc.wantErr)
			}
			assertTargetClass(t, err, false)
			waitServer(t, srvCh)
		})
	}
}

func TestDialHTTPOversizedHeader(t *testing.T) {
	wantReq := "CONNECT 203.0.113.7:8080 HTTP/1.1\r\nHost: 203.0.113.7:8080\r\n\r\n"
	addr, srvCh := tcpServer(t, func(c net.Conn) error {
		if err := readExact(c, []byte(wantReq)); err != nil {
			return err
		}
		huge := append([]byte("HTTP/1.1 200 OK\r\nX-Pad: "), bytes.Repeat([]byte("a"), 8192)...)
		huge = append(huge, '\r', '\n', '\r', '\n')
		return writeBytes(c, huge)
	})
	up, err := Parse("http://" + addr)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	err = dialError(t, up, "203.0.113.7:8080")
	if !strings.Contains(err.Error(), "response header too large") {
		t.Fatalf("error = %v", err)
	}
	assertTargetClass(t, err, false)
	waitServer(t, srvCh)
}

func TestDialCancelDuringSOCKS5Handshake(t *testing.T) {
	ready := make(chan struct{})
	addr, srvCh := tcpServer(t, func(c net.Conn) error {
		if err := readExact(c, []byte{5, 1, 0}); err != nil {
			return err
		}
		close(ready)
		var b [1]byte
		_, _ = c.Read(b[:])
		return nil
	})
	up, err := Parse("socks5://" + addr)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resCh := make(chan dialResult, 1)
	go func() {
		conn, err := up.Dial(ctx, "example.com:80")
		resCh <- dialResult{conn: conn, err: err}
	}()
	select {
	case <-ready:
	case r := <-resCh:
		if r.conn != nil {
			r.conn.Close()
		}
		t.Fatalf("Dial returned before server read greeting: %v", r.err)
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive greeting")
	}
	cancel()
	r := waitDial(t, resCh)
	if r.conn != nil {
		r.conn.Close()
		t.Fatalf("Dial returned a connection on cancellation")
	}
	if !errors.Is(r.err, context.Canceled) {
		t.Fatalf("Dial error = %v, want context.Canceled", r.err)
	}
	assertTargetClass(t, r.err, false)
	waitServer(t, srvCh)
}

func TestDialDeadlineDuringHTTPConnect(t *testing.T) {
	wantReq := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	addr, srvCh := tcpServer(t, func(c net.Conn) error {
		if err := readExact(c, []byte(wantReq)); err != nil {
			return err
		}
		var b [1]byte
		_, _ = c.Read(b[:])
		return nil
	})
	up, err := Parse("http://" + addr)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	conn, err := up.Dial(ctx, "example.com:443")
	if conn != nil {
		conn.Close()
		t.Fatalf("Dial returned a connection on deadline")
	}
	// The connection's own deadline and the context expire together; either may be reported first.
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Dial error = %v, want a deadline error", err)
	}
	assertTargetClass(t, err, false)
	waitServer(t, srvCh)
}

func TestDialHTTPS(t *testing.T) {
	t.Run("success with ca", func(t *testing.T) {
		cert, caPEM := testTLSMaterial(t)
		caPath := writeTempFile(t, "ca.pem", caPEM)
		payload := []byte("https tunnel payload")
		banner := []byte("TLS-BANNER")
		wantReq := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic YWxpY2U6czNjcjN0\r\n\r\n"
		addr, srvCh := tlsServer(t, cert, func(c net.Conn) error {
			if err := readExact(c, []byte(wantReq)); err != nil {
				return fmt.Errorf("request: %w", err)
			}
			resp := append([]byte("HTTP/1.1 200 OK\r\n\r\n"), banner...)
			if err := writeBytes(c, resp); err != nil {
				return fmt.Errorf("response: %w", err)
			}
			return echoPayload(c, payload)
		})
		q := url.Values{}
		q.Set("ca", caPath)
		q.Set("weight", "5")
		up, err := Parse("https://alice:s3cr3t@" + addr + "?" + q.Encode())
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if up.Weight != 5 || up.Raw != "https://alice:xxxxx@"+addr {
			t.Fatalf("Parse = %+v", up)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := up.Dial(ctx, "example.com:443")
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		gotBanner := make([]byte, len(banner))
		if _, err := io.ReadFull(conn, gotBanner); err != nil {
			t.Fatalf("read banner: %v", err)
		}
		if !bytes.Equal(gotBanner, banner) {
			t.Fatalf("banner = %q, want %q", gotBanner, banner)
		}
		if err := writeBytes(conn, payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		waitServer(t, srvCh)
	})

	t.Run("untrusted certificate", func(t *testing.T) {
		cert, _ := testTLSMaterial(t)
		addr, _ := tlsServer(t, cert, func(c net.Conn) error {
			var b [1]byte
			_, err := c.Read(b[:])
			return err
		})
		up, err := Parse("https://" + addr)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		err = dialError(t, up, "example.com:443")
		if !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("error = %v, want certificate verification error", err)
		}
		assertTargetClass(t, err, false)
	})
}

// Cancel at varying points of an https:// dial: the race detector must stay
// quiet while the cancel callback and the TLS wrapping overlap.
func TestDialHTTPSCancelRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // never answers the ClientHello
				_, _ = io.Copy(io.Discard, c)
				c.Close()
			}()
		}
	}()
	up, err := Parse("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for i := range 1000 {
		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(time.Duration(i%400)*time.Microsecond, cancel)
		conn, err := up.Dial(ctx, "example.com:443")
		timer.Stop()
		cancel()
		if conn != nil {
			conn.Close()
			t.Fatal("Dial returned a connection from a server that never answered")
		}
		if err == nil {
			t.Fatal("Dial succeeded, want error")
		}
	}
}

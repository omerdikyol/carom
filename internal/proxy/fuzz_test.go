package proxy

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/omerdikyol/hopper/internal/upstream"
)

// feed runs fn against a server-side conn that receives data from a peer,
// while the peer's replies are drained, with a hard deadline so a parser that
// blocks on missing input fails the fuzz run instead of hanging it.
func feed(data []byte, fn func(br *bufio.Reader, c net.Conn)) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	server.SetDeadline(time.Now().Add(time.Second))
	go io.Copy(io.Discard, client)
	go func() { client.Write(data); client.Close() }()
	fn(bufio.NewReader(server), server)
}

func checkTarget(t *testing.T, target string) {
	t.Helper()
	h, p, err := net.SplitHostPort(target)
	port, perr := strconv.Atoi(p)
	if err != nil || perr != nil || port < 1 || port > 65535 || !upstream.ValidHost(h) {
		t.Fatalf("accepted an unsafe target %q", target)
	}
}

func FuzzSocks5Accept(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x01, 0xbb})
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 2, 1, 1, 'a', 1, 'b', 5, 1, 0, 3, 1, 'x', 0, 80})
	f.Add([]byte{5, 255})
	f.Add([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	creds := NewCredentials("a", "b")
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, auth := range []*Credentials{nil, creds} {
			feed(data, func(br *bufio.Reader, c net.Conn) {
				if target, _, udp, err := socks5Accept(br, c, auth); err == nil && !udp {
					checkTarget(t, target)
				}
			})
		}
	})
}

func FuzzConnectAccept(f *testing.F) {
	f.Add([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	f.Add([]byte("CONNECT /x HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n"))
	f.Add([]byte("CONNECT a:80 HTTP/1.1\r\nProxy-Authorization: Basic YTpi\r\n\r\n"))
	f.Add([]byte("GET http://x/ HTTP/1.1\r\n\r\n"))
	f.Add([]byte("GET http://127.1:80/ HTTP/1.1\r\nHost: x\r\n\r\n"))
	f.Add([]byte("POST http://a:8080/p HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"))
	creds := NewCredentials("a", "b")
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, auth := range []*Credentials{nil, creds} {
			feed(data, func(br *bufio.Reader, c net.Conn) {
				if target, _, _, err := connectAccept(br, c, auth); err == nil {
					checkTarget(t, target)
				}
			})
		}
	})
}

func FuzzParseUDPHeader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'h', 'i'})
	f.Add([]byte{0, 0, 0, 3, 3, 'a', '.', 'b', 0, 53})
	f.Add([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187})
	f.Fuzz(func(t *testing.T, p []byte) {
		d, payload, err := parseUDPHeader(p)
		if err != nil {
			return
		}
		if d.port == 0 || len(payload) > len(p) {
			t.Fatalf("accepted a bad header: %+v", d)
		}
		if d.name != "" && !upstream.ValidHost(d.name) {
			t.Fatalf("accepted an unsafe host %q", d.name)
		}
	})
}

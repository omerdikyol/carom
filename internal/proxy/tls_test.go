package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned returns a TLS config for 127.0.0.1 and the path of its CA PEM.
func selfSigned(t *testing.T) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hopper-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}, ca
}

func startTLSServer(t *testing.T, s *Server, cfg *tls.Config) string {
	t.Helper()
	s.Log = log.New(io.Discard, "", 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = tls.NewListener(ln, cfg)
	t.Cleanup(func() { ln.Close() })
	go s.Serve(ln)
	return ln.Addr().String()
}

func TestHTTPSUpstreamAndTLSListener(t *testing.T) {
	echo := echoServer(t)
	cfg, ca := selfSigned(t)
	tlsHop := startTLSServer(t, &Server{Pool: directPool(t)}, cfg)

	// client -> https upstream (TLS to the proxy, CONNECT inside) -> echo
	c, err := mustUp(t, "https://"+tlsHop+"?ca="+ca).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()

	// untrusted: without the CA the handshake must fail
	if c, err := mustUp(t, "https://"+tlsHop).Dial(context.Background(), echo); err == nil {
		c.Close()
		t.Fatal("a certificate the client does not trust must be rejected")
	}

	// chain: plain hopper -> https hopper -> echo
	front := startHopper(t, pool.New([]*upstream.Upstream{mustUp(t, "https://"+tlsHop+"?ca="+ca)}, &pool.RoundRobin{}, pool.Options{}))
	c, err = mustUp(t, "socks5://"+front).Dial(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
}

func TestSocks5InsideTLSAndHalfClose(t *testing.T) {
	echo := echoServer(t)
	cfg, _ := selfSigned(t)
	h := startTLSServer(t, &Server{Pool: directPool(t)}, cfg)
	conn, err := tls.Dial("tcp", h, &tls.Config{InsecureSkipVerify: true}) // cert trust is covered above
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	host, portS, _ := net.SplitHostPort(echo)
	var port int
	for _, ch := range portS {
		port = port*10 + int(ch-'0')
	}
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, net.ParseIP(host).To4()...)
	conn.Write(append(req, byte(port>>8), byte(port)))
	rep := make([]byte, 12) // method reply (2) + connect reply (10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[3] != 0 {
		t.Fatalf("socks5 over tls failed: %v %v", rep, err)
	}
	conn.Write([]byte("ping"))
	conn.CloseWrite() // half-close: the echo must still deliver, then EOF
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping" {
		t.Fatalf("half-close over TLS broke the relay: %q %v", got, err)
	}
}

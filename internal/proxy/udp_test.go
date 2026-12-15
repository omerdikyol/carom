package proxy

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/omerdikyol/hopper/internal/acl"
)

func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// associate performs the SOCKS5 UDP ASSOCIATE handshake and returns the control
// connection, a UDP socket for the client, and the relay address.
func associate(t *testing.T, h string) (net.Conn, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	ctl, err := net.Dial("tcp", h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	ctl.SetDeadline(time.Now().Add(5 * time.Second))
	ctl.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	io.ReadFull(ctl, r)
	ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}) // client address unknown: 0.0.0.0:0
	rep := make([]byte, 10)
	if _, err := io.ReadFull(ctl, rep); err != nil || rep[1] != 0 || rep[3] != 1 {
		t.Fatalf("associate reply %v %v", rep, err)
	}
	bnd := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(rep[8])<<8 | int(rep[9])}
	cu, err := net.DialUDP("udp", nil, bnd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cu.Close() })
	return ctl, cu, bnd
}

func udpPacket(dst *net.UDPAddr, payload string) []byte {
	ip := dst.IP.To4()
	p := append([]byte{0, 0, 0, 1}, ip...)
	p = append(p, byte(dst.Port>>8), byte(dst.Port))
	return append(p, payload...)
}

func TestUDPAssociateRelaysBothWays(t *testing.T) {
	echo := udpEcho(t)
	h := startServer(t, &Server{Pool: directPool(t)})
	_, cu, _ := associate(t, h)
	cu.SetDeadline(time.Now().Add(3 * time.Second))
	for _, msg := range []string{"one", "two", strings.Repeat("x", 1200)} {
		cu.Write(udpPacket(echo, msg))
		buf := make([]byte, 2048)
		n, err := cu.Read(buf)
		if err != nil {
			t.Fatalf("no reply for %q: %v", msg[:3], err)
		}
		if buf[3] != 1 || net.IP(buf[4:8]).String() != "127.0.0.1" || int(buf[8])<<8|int(buf[9]) != echo.Port {
			t.Fatalf("reply header does not name the destination: %v", buf[:10])
		}
		if string(buf[10:n]) != msg {
			t.Fatalf("payload mangled: got %d bytes", n-10)
		}
	}
}

func TestUDPAssociateEndsWithControlConnection(t *testing.T) {
	echo := udpEcho(t)
	h := startServer(t, &Server{Pool: directPool(t)})
	ctl, cu, _ := associate(t, h)
	cu.SetDeadline(time.Now().Add(3 * time.Second))
	cu.Write(udpPacket(echo, "alive"))
	if _, err := cu.Read(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	ctl.Close()
	time.Sleep(300 * time.Millisecond) // let the server notice and close the relay sockets
	cu.SetDeadline(time.Now().Add(700 * time.Millisecond))
	cu.Write(udpPacket(echo, "dead"))
	if n, err := cu.Read(make([]byte, 64)); err == nil {
		t.Fatalf("association must end with its control connection, got %d bytes", n)
	}
}

func TestUDPAssociateAppliesACLAndDropsJunk(t *testing.T) {
	echo := udpEcho(t)
	rules, _ := acl.Parse(strings.NewReader("deny private\n"))
	h := startServer(t, &Server{Pool: directPool(t), ACL: rules})
	_, cu, _ := associate(t, h)
	cu.SetDeadline(time.Now().Add(700 * time.Millisecond))
	cu.Write(udpPacket(echo, "to loopback")) // denied: silently dropped, as UDP has no error channel
	if _, err := cu.Read(make([]byte, 64)); err == nil {
		t.Fatal("a datagram to a denied destination must not be relayed")
	}

	// fragments, bad headers and port 0 are dropped without hurting the association
	open := startServer(t, &Server{Pool: directPool(t)})
	_, cu2, _ := associate(t, open)
	cu2.Write(append([]byte{0, 0, 7, 1, 127, 0, 0, 1, 0, 9}, "frag"...)) // FRAG != 0
	cu2.Write([]byte{9, 9, 9})
	cu2.Write(udpPacket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, "port0"))
	cu2.SetDeadline(time.Now().Add(3 * time.Second))
	cu2.Write(udpPacket(echo, "still works"))
	buf := make([]byte, 128)
	n, err := cu2.Read(buf)
	if err != nil || string(buf[10:n]) != "still works" {
		t.Fatalf("association died on junk: %q %v", buf[:n], err)
	}
}

func TestUDPIgnoresUnsolicitedAndForeignSenders(t *testing.T) {
	echo := udpEcho(t)
	h := startServer(t, &Server{Pool: directPool(t)})
	_, cu, bnd := associate(t, h)
	cu.SetDeadline(time.Now().Add(3 * time.Second))
	cu.Write(udpPacket(echo, "hello"))
	cu.Read(make([]byte, 64)) // association is now established with this client port

	// another local socket (same IP, different port) tries to use the relay
	other, _ := net.DialUDP("udp", nil, bnd)
	defer other.Close()
	other.Write(udpPacket(echo, "hijack"))
	other.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	if _, err := other.Read(make([]byte, 64)); err == nil {
		t.Fatal("a second source port must not be able to use the client's association")
	}
}

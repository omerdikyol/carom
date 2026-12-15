package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/omerdikyol/hopper/internal/acl"
	"github.com/omerdikyol/hopper/internal/upstream"
)

// SOCKS5 UDP ASSOCIATE (RFC 1928 section 7).
//
// The TCP control connection owns the association: when it closes, the UDP
// sockets close. The client sends datagrams, wrapped in the SOCKS5 UDP header,
// to a relay socket; destinations reply to a second, separate socket so their
// packets can never be mistaken for the client's. Replies are only passed on
// from addresses the client has already sent to (address-restricted, like a
// NAT), and every destination goes through the ACL, with names resolved here
// and every address checked.
//
// Limits: UDP leaves this host directly; it is not carried through upstream
// pools (that would need UDP ASSOCIATE support in the upstream). Fragmented
// datagrams (FRAG != 0) are dropped.

const (
	maxUDPPacket   = 64 << 10
	maxUDPPeers    = 1024 // distinct destinations per association
	udpHeaderIPv4  = 10
	udpDefaultIdle = 5 * time.Minute
)

// handleUDP serves one association and returns the metrics result.
func (s *Server) handleUDP(c net.Conn, br *bufio.Reader, pol policy, reply func(bool, error)) string {
	tcp, ok := c.RemoteAddr().(*net.TCPAddr)
	local, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok || !ok2 {
		reply(false, errors.New("udp: unsupported transport"))
		return "bad_request"
	}
	// the relay listens where the control connection arrived, so the client can reach it
	relay, err := net.ListenPacket("udp", net.JoinHostPort(local.IP.String(), "0"))
	if err != nil {
		reply(false, err)
		return "dial_failed"
	}
	defer relay.Close()
	out, err := net.ListenPacket("udp", ":0")
	if err != nil {
		reply(false, err)
		return "dial_failed"
	}
	defer out.Close()

	bnd := relay.LocalAddr().(*net.UDPAddr)
	if _, err := c.Write(socksReply(0, bnd)); err != nil {
		return "bad_request"
	}
	s.Log.Printf("%s udp associate on %s", c.RemoteAddr(), bnd)

	idle := s.IdleTimeout
	if idle <= 0 {
		idle = udpDefaultIdle
	}
	done := make(chan struct{})
	closeAll := func() {
		select {
		case <-done:
		default:
			close(done)
			relay.Close()
			out.Close()
		}
	}
	defer closeAll()
	// the association ends with the control connection
	go func() { io.Copy(io.Discard, br); closeAll() }()

	a := &udpAssoc{s: s, rules: pol.rules(s.ACL), relay: relay, out: out, clientIP: tcp.AddrPort().Addr().Unmap(), idle: idle,
		sent: map[netip.AddrPort]struct{}{}}
	go a.fromDestinations(closeAll)
	a.fromClient(closeAll)
	return "ok"
}

type udpAssoc struct {
	s        *Server
	rules    *acl.ACL
	relay    net.PacketConn // client <-> hopper
	out      net.PacketConn // hopper <-> destinations
	clientIP netip.Addr
	idle     time.Duration

	client atomic.Pointer[netip.AddrPort] // learned from the first datagram of the right IP

	mu   sync.Mutex
	sent map[netip.AddrPort]struct{} // destinations the client has sent to
}

// remember records a destination; false once an association has used too many.
func (a *udpAssoc) remember(ap netip.AddrPort) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.sent[ap]; ok {
		return true
	}
	if len(a.sent) >= maxUDPPeers {
		return false
	}
	a.sent[ap] = struct{}{}
	return true
}

func (a *udpAssoc) known(ap netip.AddrPort) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.sent[ap]
	return ok
}

func (a *udpAssoc) fromClient(stop func()) {
	buf := make([]byte, maxUDPPacket)
	for {
		a.relay.SetReadDeadline(time.Now().Add(a.idle))
		n, from, err := a.relay.ReadFrom(buf)
		if err != nil {
			stop()
			return
		}
		ap := from.(*net.UDPAddr).AddrPort()
		if ap.Addr().Unmap() != a.clientIP {
			continue // not our client: never relay for strangers
		}
		if cur := a.client.Load(); cur == nil {
			a.client.Store(&ap) // first datagram fixes the client's source port
		} else if *cur != ap {
			continue
		}
		dst, payload, err := parseUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		addr, err := a.resolve(dst)
		if err != nil {
			a.s.Log.Printf("udp %s -> %s dropped: %v", a.clientIP, dst.String(), err)
			continue
		}
		if !a.remember(addr) {
			continue
		}
		if _, err := a.out.WriteTo(payload, net.UDPAddrFromAddrPort(addr)); err == nil {
			a.s.Metrics.Bytes(int64(len(payload)), 0)
		}
	}
}

func (a *udpAssoc) fromDestinations(stop func()) {
	buf := make([]byte, maxUDPPacket)
	for {
		a.out.SetReadDeadline(time.Now().Add(a.idle))
		n, from, err := a.out.ReadFrom(buf)
		if err != nil {
			stop()
			return
		}
		src := from.(*net.UDPAddr).AddrPort()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		client := a.client.Load()
		if client == nil || !a.known(src) {
			continue // unsolicited: not from a destination the client has used
		}
		pkt := append(udpHeader(src), buf[:n]...)
		if _, err := a.relay.WriteTo(pkt, net.UDPAddrFromAddrPort(*client)); err == nil {
			a.s.Metrics.Bytes(0, int64(n))
		}
	}
}

// udpDest is a parsed destination: either an address or a name.
type udpDest struct {
	ip   netip.Addr
	name string
	port uint16
}

func (d udpDest) String() string {
	if d.name != "" {
		return net.JoinHostPort(d.name, strconv.Itoa(int(d.port)))
	}
	return netip.AddrPortFrom(d.ip, d.port).String()
}

// parseUDPHeader decodes RSV(2) FRAG ATYP DST.ADDR DST.PORT DATA.
func parseUDPHeader(p []byte) (udpDest, []byte, error) {
	var d udpDest
	if len(p) < 4 || p[0] != 0 || p[1] != 0 {
		return d, nil, errors.New("udp: bad header")
	}
	if p[2] != 0 {
		return d, nil, errors.New("udp: fragmentation not supported")
	}
	rest := p[4:]
	switch p[3] {
	case 1, 4:
		l := map[byte]int{1: 4, 4: 16}[p[3]]
		if len(rest) < l+2 {
			return d, nil, errors.New("udp: short header")
		}
		d.ip, _ = netip.AddrFromSlice(rest[:l])
		d.ip = d.ip.Unmap()
		rest = rest[l:]
	case 3:
		if len(rest) < 1 || len(rest) < 1+int(rest[0])+2 {
			return d, nil, errors.New("udp: short header")
		}
		d.name = string(rest[1 : 1+int(rest[0])])
		if !upstream.ValidHost(d.name) {
			return d, nil, errors.New("udp: bad host")
		}
		rest = rest[1+int(rest[0]):]
	default:
		return d, nil, errors.New("udp: bad address type")
	}
	d.port = uint16(rest[0])<<8 | uint16(rest[1])
	if d.port == 0 {
		return d, nil, errors.New("udp: port 0")
	}
	return d, rest[2:], nil
}

func udpHeader(src netip.AddrPort) []byte {
	h := []byte{0, 0, 0}
	if a := src.Addr(); a.Is4() {
		v := a.As4()
		h = append(append(h, 1), v[:]...)
	} else {
		v := a.As16()
		h = append(append(h, 4), v[:]...)
	}
	return append(h, byte(src.Port()>>8), byte(src.Port()))
}

func socksReply(code byte, bnd *net.UDPAddr) []byte {
	ap := bnd.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	return append([]byte{5, code, 0}, udpHeader(ap)[3:]...)
}

// resolve checks the destination against the ACL and returns the address to
// send to. Names are resolved here and every resolved address is checked.
func (a *udpAssoc) resolve(d udpDest) (netip.AddrPort, error) {
	if d.name == "" {
		if ok, rule := a.rules.Allowed(d.ip.String(), int(d.port)); !ok {
			return netip.AddrPort{}, errors.New("denied by " + rule)
		}
		return netip.AddrPortFrom(d.ip, d.port), nil
	}
	if ok, rule := a.rules.Allowed(d.name, int(d.port)); !ok {
		return netip.AddrPort{}, errors.New("denied by " + rule)
	}
	r := a.s.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(a.s.forceContext(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip", d.name)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errors.New("cannot resolve " + d.name)
	}
	for _, ip := range ips {
		if ok, rule := a.rules.Allowed(ip.Unmap().String(), int(d.port)); !ok {
			return netip.AddrPort{}, errors.New(d.name + " resolves to " + ip.String() + ", denied by " + rule)
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), d.port), nil
}

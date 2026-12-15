// Package proxy serves SOCKS5 and HTTP CONNECT clients and relays them through a pool.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server accepts SOCKS5 and HTTP CONNECT on one port (first byte 0x05 = SOCKS5).
type Server struct {
	Pool *pool.Pool
	Log  *log.Logger
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	b, err := br.Peek(1)
	if err != nil {
		return
	}
	var target string
	var reply func(ok bool, err error)
	if b[0] == 5 {
		target, reply, err = socks5Accept(br, c)
	} else {
		target, reply, err = connectAccept(br, c)
	}
	if err != nil {
		s.Log.Printf("handshake from %s: %v", c.RemoteAddr(), err)
		return
	}
	c.SetReadDeadline(time.Time{})
	m, rc, err := s.dial(clientKey(c), target)
	reply(err == nil, err)
	if err != nil {
		s.Log.Printf("%s -> %s failed: %v", c.RemoteAddr(), target, err)
		return
	}
	defer rc.Close()
	defer m.Acquire()()
	s.Log.Printf("%s -> %s via %s", c.RemoteAddr(), target, m.Up.Raw)
	relay(c, br, rc)
}

func clientKey(c net.Conn) string {
	if h, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		return h
	}
	return c.RemoteAddr().String()
}

// dial tries each upstream once, in the pool's order, until one connects.
func (s *Server) dial(key, target string) (*pool.Member, net.Conn, error) {
	var errs []string
	for _, m := range s.Pool.Order(key) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		start := time.Now()
		rc, err := m.Up.Dial(ctx, target)
		cancel()
		if err == nil {
			s.Pool.Success(m, time.Since(start))
			return m, rc, nil
		}
		var te upstream.TargetError
		if errors.As(err, &te) {
			return nil, nil, err // destination problem: keep the hop healthy, don't retry others
		}
		s.Pool.Fail(m)
		errs = append(errs, m.Up.Raw+": "+err.Error())
	}
	return nil, nil, errors.New(strings.Join(errs, "; "))
}

func relay(c net.Conn, br *bufio.Reader, rc net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst net.Conn, src io.Reader) {
		defer wg.Done()
		io.Copy(dst, src)
		if t, ok := dst.(*net.TCPConn); ok {
			t.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go half(rc, br) // br may hold bytes the client sent right after the handshake
	go half(c, rc)
	wg.Wait()
}

func socks5Accept(br *bufio.Reader, c net.Conn) (string, func(bool, error), error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return "", nil, err
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", nil, err
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		c.Write([]byte{5, 0xff})
		return "", nil, errors.New("socks5: no-auth not offered")
	}
	c.Write([]byte{5, 0})
	var r [4]byte
	if _, err := io.ReadFull(br, r[:]); err != nil {
		return "", nil, err
	}
	if r[0] != 5 || r[2] != 0 {
		return "", nil, errors.New("socks5: malformed request")
	}
	if r[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, fmt.Errorf("socks5: command %d unsupported", r[1])
	}
	var host string
	switch r[3] {
	case 1, 4:
		ip := make([]byte, map[byte]int{1: 4, 4: 16}[r[3]])
		if _, err := io.ReadFull(br, ip); err != nil {
			return "", nil, err
		}
		host = net.IP(ip).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		d := make([]byte, l)
		if _, err := io.ReadFull(br, d); err != nil {
			return "", nil, err
		}
		host = string(d)
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, errors.New("socks5: bad address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(br, p[:]); err != nil {
		return "", nil, err
	}
	port := int(p[0])<<8 | int(p[1])
	if port == 0 || !upstream.ValidHost(host) {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", nil, fmt.Errorf("socks5: bad target %q:%d", host, port)
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	return target, func(ok bool, _ error) {
		code := byte(0)
		if !ok {
			code = 5 // connection refused
		}
		c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	}, nil
}

func connectAccept(br *bufio.Reader, c net.Conn) (string, func(bool, error), error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", nil, err
	}
	if req.Method != http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n")
		return "", nil, fmt.Errorf("http: %s not supported, only CONNECT", req.Method)
	}
	h, ps, err := net.SplitHostPort(req.RequestURI) // authority-form only: host:port
	port, perr := strconv.ParseUint(ps, 10, 16)
	if err != nil || perr != nil || port == 0 || !upstream.ValidHost(h) {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return "", nil, fmt.Errorf("http: bad CONNECT target %q", req.RequestURI)
	}
	return net.JoinHostPort(h, ps), func(ok bool, _ error) {
		if ok {
			io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		} else {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		}
	}, nil
}

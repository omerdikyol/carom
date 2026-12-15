package proxy

import (
	"context"
	"io"
	"testing"
	"time"
)

// BenchmarkTunnelThroughput measures one SOCKS5 tunnel to a local echo
// server: 64 KiB written and read back per iteration.
func BenchmarkTunnelThroughput(b *testing.B) {
	echo := echoServer(b)
	h := startServer(b, &Server{Pool: directPool(b)})
	c, err := mustUp(b, "socks5://"+h).Dial(context.Background(), echo)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	out, in := make([]byte, 64<<10), make([]byte, 64<<10)
	b.SetBytes(int64(len(out)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		go c.Write(out)
		if _, err := io.ReadFull(c, in); err != nil {
			b.Fatal(err)
		}
	}
}

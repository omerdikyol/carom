// hopper: SOCKS5 + HTTP CONNECT proxy that rotates over a pool of upstreams.
package main

import (
	"bufio"
	"flag"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/proxy"
	"github.com/omerdikyol/hopper/internal/upstream"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "listen address (no auth: keep it on loopback)")
	upFlag := flag.String("upstream", "direct", "comma-separated upstreams: direct, socks5://[u:p@]host:port, http://[u:p@]host:port")
	file := flag.String("upstreams-file", "", "file with one upstream per line (# comments), added to -upstream")
	strategy := flag.String("strategy", "roundrobin", "roundrobin | random | weighted | leastconn | latency | hash (sticky per client IP)")
	cooldown := flag.Duration("cooldown", 30*time.Second, "how long a failing upstream is sidelined")
	flag.Parse()

	var specs []string
	for _, s := range strings.Split(*upFlag, ",") {
		if s = strings.TrimSpace(s); s != "" {
			specs = append(specs, s)
		}
	}
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			log.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
				specs = append(specs, l)
			}
		}
		f.Close()
	}
	var ups []*upstream.Upstream
	for _, s := range specs {
		u, err := upstream.Parse(s)
		if err != nil {
			log.Fatal(err)
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		log.Fatal("no upstreams configured")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("hopper listening on %s, %d upstream(s)", ln.Addr(), len(ups))
	strat, err := pool.ParseStrategy(*strategy)
	if err != nil {
		log.Fatal(err)
	}
	s := &proxy.Server{Pool: pool.New(ups, strat, *cooldown), Log: log.Default()}
	log.Fatal(s.Serve(ln))
}

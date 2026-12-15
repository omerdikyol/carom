// hopper: SOCKS5 + HTTP CONNECT proxy that rotates over a pool of upstreams.
package main

import (
	"bufio"
	"cmp"
	"context"
	"flag"
	"github.com/omerdikyol/hopper/internal/acl"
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
	cooldown := flag.Duration("cooldown", 30*time.Second, "first breaker open period; doubles per consecutive failure, up to 10m")
	threshold := flag.Int("threshold", 1, "consecutive failures that open an upstream's breaker")
	probe := flag.Duration("probe-interval", 0, "TCP-probe proxy upstreams this often (0 = passive health only)")
	aclFile := flag.String("acl", "", "ACL rules file (see internal/acl); default allows everything")
	authFlag := flag.String("auth", "", "require user:pass from clients (prefer env HOPPER_AUTH: flags show up in ps)")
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
	pl := pool.New(ups, strat, pool.Options{Threshold: *threshold, Cooldown: *cooldown})
	if *probe > 0 {
		go pl.Probe(context.Background(), *probe, 3*time.Second)
	}
	s := &proxy.Server{Pool: pl, Log: log.Default()}
	if cred := cmp.Or(*authFlag, os.Getenv("HOPPER_AUTH")); cred != "" {
		user, pass, ok := strings.Cut(cred, ":")
		if !ok {
			log.Fatal("auth must be user:pass")
		}
		s.Auth = proxy.NewCredentials(user, pass)
	}
	if *aclFile != "" {
		f, err := os.Open(*aclFile)
		if err != nil {
			log.Fatal(err)
		}
		if s.ACL, err = acl.Parse(f); err != nil {
			log.Fatal(err)
		}
		f.Close()
	}
	log.Fatal(s.Serve(ln))
}

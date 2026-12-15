// hopper: SOCKS5 + HTTP CONNECT proxy that routes over pools of upstreams.
package main

import (
	"bufio"
	"cmp"
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/omerdikyol/hopper/internal/acl"
	"github.com/omerdikyol/hopper/internal/config"
	"github.com/omerdikyol/hopper/internal/proxy"
)

func main() {
	cfgFile := flag.String("config", "", "JSON config file (groups, routes, ...); SIGHUP reloads it. Replaces the upstream flags below")
	listen := flag.String("listen", "127.0.0.1:1080", "listen address (no auth by default: keep it on loopback)")
	upFlag := flag.String("upstream", "direct", "comma-separated upstreams: direct, socks5://[u:p@]host:port, http://[u:p@]host:port; ?weight=N sets a weight")
	file := flag.String("upstreams-file", "", "file with one upstream per line (# comments), added to -upstream")
	strategy := flag.String("strategy", "roundrobin", "roundrobin | random | weighted | leastconn | latency | hash (sticky per client IP)")
	cooldown := flag.Duration("cooldown", 30*time.Second, "first breaker open period; doubles per consecutive failure, up to 10m")
	threshold := flag.Int("threshold", 1, "consecutive failures that open an upstream's breaker")
	probe := flag.Duration("probe-interval", 0, "TCP-probe proxy upstreams this often (0 = passive health only)")
	aclFile := flag.String("acl", "", "ACL rules file (see internal/acl); default allows everything")
	authFlag := flag.String("auth", "", "require user:pass from clients (prefer env HOPPER_AUTH: flags show up in ps)")
	flag.Parse()

	loadCfg := func() (*config.Config, error) {
		if *cfgFile != "" {
			return config.Load(*cfgFile)
		}
		return flagConfig(*upFlag, *file, *strategy, *cooldown, *threshold, *probe)
	}
	cfg, err := loadCfg()
	if err != nil {
		log.Fatal(err)
	}

	srv := &proxy.Server{Log: log.Default()}
	if cred := cmp.Or(*authFlag, os.Getenv("HOPPER_AUTH")); cred != "" {
		user, pass, ok := strings.Cut(cred, ":")
		if !ok {
			log.Fatal("auth must be user:pass")
		}
		srv.Auth = proxy.NewCredentials(user, pass)
	}

	var router *config.Router
	apply := func(c *config.Config) error {
		r, err := config.Build(c)
		if err != nil {
			return err
		}
		a, err := loadACL(cmp.Or(*aclFile, c.ACLFile))
		if err != nil {
			r.Close()
			return err
		}
		srv.SetACL(a)
		srv.SetRouter(r)
		if router != nil {
			router.Close() // stop the old pools' probes; their connections finish on their own
		}
		router = r
		return nil
	}
	if err := apply(cfg); err != nil {
		log.Fatal(err)
	}

	addr := cmp.Or(cfg.Listen, *listen)
	if cfg.Listen != "" && flagSet("listen") {
		addr = *listen
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("hopper listening on %s, %d group(s)", ln.Addr(), len(cfg.Groups))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	for {
		select {
		case err := <-errc:
			if err != proxy.ErrServerClosed {
				log.Fatal(err)
			}
			return
		case s := <-sig:
			if s == syscall.SIGHUP {
				c, err := loadCfg()
				if err == nil {
					err = apply(c)
				}
				if err != nil {
					log.Printf("reload failed, keeping the old configuration: %v", err)
				} else {
					log.Printf("configuration reloaded (%d group(s))", len(c.Groups))
				}
				continue
			}
			drain := cmp.Or(time.Duration(cfg.DrainTimeout), 15*time.Second)
			log.Printf("%v: draining connections for up to %v", s, drain)
			ctx, cancel := context.WithTimeout(context.Background(), drain)
			err := srv.Shutdown(ctx)
			cancel()
			if err != nil {
				log.Printf("shutdown: %v (remaining connections closed)", err)
			}
			return
		}
	}
}

func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func loadACL(path string) (*acl.ACL, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return acl.Parse(f)
}

// flagConfig turns the quick-start flags into a one-group config, so flag
// mode and config-file mode share the same code path.
func flagConfig(upFlag, file, strategy string, cooldown time.Duration, threshold int, probe time.Duration) (*config.Config, error) {
	var specs []string
	for _, s := range strings.Split(upFlag, ",") {
		if s = strings.TrimSpace(s); s != "" {
			specs = append(specs, s)
		}
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
				specs = append(specs, l)
			}
		}
	}
	data := config.Group{Upstreams: specs, Strategy: strategy, Cooldown: config.Duration(cooldown),
		Threshold: threshold, ProbeInterval: config.Duration(probe)}
	return config.FromGroup("default", data)
}

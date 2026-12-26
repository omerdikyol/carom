// carom: SOCKS5 + HTTP CONNECT proxy that routes over pools of upstreams.
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"github.com/omerdikyol/carom/internal/admin"
	"github.com/omerdikyol/carom/internal/metrics"
	"github.com/omerdikyol/carom/internal/pool"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/omerdikyol/carom/internal/acl"
	"github.com/omerdikyol/carom/internal/config"
	"github.com/omerdikyol/carom/internal/proxy"
)

// version is set at release time: -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "doctor":
			os.Exit(doctor(os.Args[2:], os.Stdout))
		case "top":
			os.Exit(top(os.Args[2:], os.Stdout))
		}
	}
	cfgFile := flag.String("config", "", "JSON config file (groups, routes, ...); SIGHUP reloads it. Replaces the upstream flags below")
	listen := flag.String("listen", "127.0.0.1:1080", "listen address (no auth by default: keep it on loopback)")
	upFlag := flag.String("upstream", "direct", "comma-separated upstreams: direct, socks5://[u:p@]host:port, http://[u:p@]host:port; ?weight=N sets a weight")
	file := flag.String("upstreams-file", "", "file with one upstream per line (# comments), added to -upstream")
	strategy := flag.String("strategy", "roundrobin", "roundrobin | random | weighted | leastconn | latency | hash (sticky per client IP)")
	cooldown := flag.Duration("cooldown", 30*time.Second, "first breaker open period; doubles per consecutive failure, up to 10m")
	threshold := flag.Int("threshold", 1, "consecutive failures that open an upstream's breaker")
	probe := flag.Duration("probe-interval", 0, "TCP-probe proxy upstreams this often (0 = passive health only)")
	probeTarget := flag.String("probe-target", "", "host:port to reach through each upstream when probing (full handshake); empty = TCP-connect probe")
	aclFile := flag.String("acl", "", "ACL rules file (see internal/acl); default allows everything")
	adminAddr := flag.String("admin", "", "serve /metrics, /pools and /healthz here, e.g. 127.0.0.1:9090 (no auth: keep it private)")
	idle := flag.Duration("idle-timeout", 0, "close tunnels with no traffic for this long (0 = never)")
	maxConns := flag.Int("max-conns", 0, "max concurrent client connections (0 = unlimited)")
	maxPerClient := flag.Int("max-conns-per-client", 0, "max concurrent connections per client IP (0 = unlimited)")
	dialBudget := flag.Duration("dial-budget", 0, "total time to find a working upstream per request (default 30s)")
	aclResolve := flag.Bool("acl-resolve", false, "resolve hostname targets and apply the ACL to the addresses; direct upstreams connect to the checked address")
	tlsCert := flag.String("tls-cert", "", "serve the proxy and admin listeners over TLS with this certificate (re-read on SIGHUP)")
	tlsKey := flag.String("tls-key", "", "private key for -tls-cert")
	adminToken := flag.String("admin-token", "", "require this bearer token on /metrics and /pools (prefer env CAROM_ADMIN_TOKEN); /healthz stays open")
	allowOpen := flag.Bool("allow-open", false, "allow listening on a non-loopback address without -auth (an open proxy: anyone who can reach the port can use it)")
	authFlag := flag.String("auth", "", "require user:pass from clients (prefer env CAROM_AUTH: flags show up in ps)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("carom", buildVersion())
		return
	}

	loadCfg := func() (*config.Config, error) {
		if *cfgFile != "" {
			return config.Load(*cfgFile)
		}
		return flagConfig(*upFlag, *file, *strategy, *cooldown, *threshold, *probe, *probeTarget)
	}
	cfg, err := loadCfg()
	if err != nil {
		log.Fatal(err)
	}

	m := metrics.New()
	srv := &proxy.Server{Log: log.Default(), Metrics: m}
	if cred := cmp.Or(*authFlag, os.Getenv("CAROM_AUTH")); cred != "" {
		user, pass, ok := strings.Cut(cred, ":")
		if !ok {
			log.Fatal("auth must be user:pass")
		}
		srv.Auth = proxy.NewCredentials(user, pass)
	}

	lim := cfg.Limits // config-file limits, overridden by flags that were given
	if flagSet("idle-timeout") {
		lim.IdleTimeout = config.Duration(*idle)
	}
	if flagSet("max-conns") {
		lim.MaxConns = *maxConns
	}
	if flagSet("max-conns-per-client") {
		lim.MaxPerClient = *maxPerClient
	}
	if flagSet("dial-budget") {
		lim.DialBudget = config.Duration(*dialBudget)
	}
	srv.ResolveACL = cfg.ACLResolve || *aclResolve
	srv.IdleTimeout, srv.DialBudget = time.Duration(lim.IdleTimeout), time.Duration(lim.DialBudget)
	srv.MaxConns, srv.MaxPerClient = lim.MaxConns, lim.MaxPerClient

	var router atomic.Pointer[config.Router]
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
		srv.SetPolicy(r, a)
		if old := router.Swap(r); old != nil {
			old.Close() // stop the old pools' probes; their connections finish on their own
		}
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
	if srv.Auth == nil && !*allowOpen && !isLoopback(ln.Addr()) {
		log.Fatalf("refusing to listen on %s without authentication: that is an open proxy. Set -auth user:pass (or CAROM_AUTH), listen on 127.0.0.1, or pass -allow-open if you really mean it", ln.Addr())
	}
	var certs *certStore
	if cert, key := cmp.Or(*tlsCert, cfg.TLS.Cert), cmp.Or(*tlsKey, cfg.TLS.Key); cert != "" || key != "" {
		if cert == "" || key == "" {
			log.Fatal("tls needs both a certificate and a key")
		}
		certs = &certStore{cert: cert, key: key}
		if err := certs.reload(); err != nil {
			log.Fatal(err)
		}
		ln = tls.NewListener(ln, certs.config())
	}
	log.Printf("carom listening on %s, %d group(s)", ln.Addr(), len(cfg.Groups))

	if a := cmp.Or(*adminAddr, cfg.Admin); a != "" {
		aln, err := net.Listen("tcp", a)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("admin on %s (/metrics /pools /healthz)", aln.Addr())
		if certs != nil {
			aln = tls.NewListener(aln, certs.config())
		}
		go http.Serve(aln, admin.Handler(m, func() map[string]*pool.Pool { return router.Load().Pools() },
			cmp.Or(*adminToken, os.Getenv("CAROM_ADMIN_TOKEN"))))
	}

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
				if certs != nil {
					if err := certs.reload(); err != nil {
						log.Printf("certificate reload failed, keeping the old one: %v", err)
					} else {
						log.Printf("certificate reloaded")
					}
				}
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
			router.Load().Close()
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
func flagConfig(upFlag, file, strategy string, cooldown time.Duration, threshold int, probe time.Duration, probeTarget string) (*config.Config, error) {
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
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	data := config.Group{Upstreams: specs, Strategy: strategy, Cooldown: config.Duration(cooldown),
		Threshold: threshold, ProbeInterval: config.Duration(probe), ProbeTarget: probeTarget}
	return config.FromGroup("default", data)
}

// certStore serves the current certificate and lets SIGHUP swap it, so
// renewals (certbot, ACME) need no restart.
type certStore struct {
	cert, key string
	cur       atomic.Pointer[tls.Certificate]
}

func (c *certStore) reload() error {
	pair, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return err
	}
	c.cur.Store(&pair)
	return nil
}

func (c *certStore) config() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.cur.Load(), nil },
	}
}

// isLoopback reports whether a listener is reachable only from this host.
// Wildcard addresses (0.0.0.0, ::) are not loopback.
func isLoopback(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.IP.IsLoopback()
}

// buildVersion prefers the release's linker-set version; for `go install
// ...@vX.Y.Z` builds, which have none, it falls back to the module version.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}

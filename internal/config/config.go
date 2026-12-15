// Package config loads hopper's JSON configuration and builds the routing
// table (named upstream groups plus destination-based routes) from it.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/omerdikyol/hopper/internal/acl"
	"github.com/omerdikyol/hopper/internal/pool"
	"github.com/omerdikyol/hopper/internal/upstream"
)

// Duration is a time.Duration that reads as "30s" / "5m" in JSON.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

type Config struct {
	Listen       string           `json:"listen"`
	Admin        string           `json:"admin"` // admin/metrics listen address, empty = off
	ACLFile      string           `json:"acl_file"`
	ACLResolve   bool             `json:"acl_resolve"` // resolve hostnames and ACL-check the addresses (startup only)
	DrainTimeout Duration         `json:"drain_timeout"`
	DefaultGroup string           `json:"default_group"`
	TLS          TLS              `json:"tls"`
	Limits       Limits           `json:"limits"`
	Groups       map[string]Group `json:"groups"`
	Routes       []Route          `json:"routes"`
}

// TLS terminates TLS on the proxy listener (HTTPS proxy: CONNECT or SOCKS5
// inside TLS) and on the admin listener. The pair is re-read on SIGHUP.
type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Limits protect the proxy itself. Zero means unlimited (dial_budget: 30s).
// They are applied at startup; changing them needs a restart, not a reload.
type Limits struct {
	IdleTimeout  Duration `json:"idle_timeout"`
	DialBudget   Duration `json:"dial_budget"`
	MaxConns     int      `json:"max_conns"`
	MaxPerClient int      `json:"max_conns_per_client"`
}

// Group is a pool of upstreams with its own strategy and health settings.
type Group struct {
	Upstreams     []string `json:"upstreams"`
	Strategy      string   `json:"strategy"`
	Cooldown      Duration `json:"cooldown"`
	Threshold     int      `json:"threshold"`
	ProbeInterval Duration `json:"probe_interval"`
	ProbeTarget   string   `json:"probe_target"` // host:port reached through each upstream; empty = TCP-connect probe only
}

// Route sends destinations matching Match (host glob, IP, CIDR or "private") to Group.
// Routes are checked in order; the first match wins.
type Route struct {
	Match string `json:"match"`
	Group string `json:"group"`
}

// Parse decodes and validates a config. Unknown fields are errors, so a
// typo like "stratgey" does not silently fall back to a default.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func (c *Config) validate() error {
	if len(c.Groups) == 0 {
		return errors.New("need at least one group")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls needs both cert and key")
	}
	if l := c.Limits; l.MaxConns < 0 || l.MaxPerClient < 0 || l.IdleTimeout < 0 || l.DialBudget < 0 || c.DrainTimeout < 0 {
		return errors.New("limits must not be negative")
	}
	names := make([]string, 0, len(c.Groups))
	for name, g := range c.Groups {
		names = append(names, name)
		if len(g.Upstreams) == 0 {
			return fmt.Errorf("group %q has no upstreams", name)
		}
		for _, u := range g.Upstreams {
			if _, err := upstream.Parse(u); err != nil {
				return fmt.Errorf("group %q: %w", name, err)
			}
		}
		if _, err := pool.ParseStrategy(g.Strategy); err != nil {
			return fmt.Errorf("group %q: %w", name, err)
		}
		if g.ProbeTarget != "" {
			h, p, err := net.SplitHostPort(g.ProbeTarget)
			if port, perr := strconv.Atoi(p); err != nil || perr != nil || port < 1 || port > 65535 || !upstream.ValidHost(h) {
				return fmt.Errorf("group %q: probe_target must be host:port", name)
			}
		}
		if g.Threshold < 0 {
			return fmt.Errorf("group %q: negative threshold", name)
		}
	}
	sort.Strings(names)
	if c.DefaultGroup == "" {
		if len(names) != 1 {
			return errors.New(`several groups: set "default_group"`)
		}
		c.DefaultGroup = names[0]
	}
	if _, ok := c.Groups[c.DefaultGroup]; !ok {
		return fmt.Errorf("default_group %q is not defined", c.DefaultGroup)
	}
	for i, r := range c.Routes {
		if _, ok := c.Groups[r.Group]; !ok {
			return fmt.Errorf("route %d: group %q is not defined", i, r.Group)
		}
		if _, err := acl.ParsePattern(r.Match); err != nil {
			return fmt.Errorf("route %d: %w", i, err)
		}
	}
	return nil
}

type compiledRoute struct {
	pat  acl.Pattern
	pool *pool.Pool
}

// Router is the built routing table. It implements proxy.Router.
type Router struct {
	pools  map[string]*pool.Pool
	routes []compiledRoute
	def    *pool.Pool
	cancel context.CancelFunc
}

// Build creates the pools, starts active probes where configured, and
// returns the router. Close it to stop the probes (e.g. after a reload).
func Build(c *Config) (*Router, error) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Router{pools: map[string]*pool.Pool{}, cancel: cancel}
	for name, g := range c.Groups {
		var ups []*upstream.Upstream
		for _, s := range g.Upstreams {
			u, err := upstream.Parse(s)
			if err != nil {
				cancel()
				return nil, err
			}
			ups = append(ups, u)
		}
		strat, err := pool.ParseStrategy(g.Strategy)
		if err != nil {
			cancel()
			return nil, err
		}
		p := pool.New(ups, strat, pool.Options{Threshold: g.Threshold, Cooldown: time.Duration(g.Cooldown)})
		if g.ProbeInterval > 0 {
			go p.Probe(ctx, time.Duration(g.ProbeInterval), 3*time.Second, g.ProbeTarget)
		}
		r.pools[name] = p
	}
	for _, rt := range c.Routes {
		pat, err := acl.ParsePattern(rt.Match)
		if err != nil {
			cancel()
			return nil, err
		}
		r.routes = append(r.routes, compiledRoute{pat, r.pools[rt.Group]})
	}
	r.def = r.pools[c.DefaultGroup]
	return r, nil
}

// Pool returns the pool for a destination host.
func (r *Router) Pool(host string) *pool.Pool {
	for _, rt := range r.routes {
		if rt.pat.Match(host) {
			return rt.pool
		}
	}
	return r.def
}

// Pools returns the named pools (for the admin API).
func (r *Router) Pools() map[string]*pool.Pool { return r.pools }

// Close stops background probes. Connections already relayed are unaffected.
func (r *Router) Close() { r.cancel() }

// FromGroup wraps a single group in a validated Config (used by the CLI flags).
func FromGroup(name string, g Group) (*Config, error) {
	c := &Config{Groups: map[string]Group{name: g}}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

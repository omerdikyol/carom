# carom

**Send outbound connections through several proxies, and keep going when one of them dies.**

carom is a SOCKS5 and HTTP proxy you run next to your clients. It forwards each connection through a pool of upstream proxies, takes a failing one out of rotation, and puts it back when it recovers. It is a single static Go binary with no dependencies.

![A terminal session: carom doctor passes, one of two upstreams is killed, 20 of 20 requests still succeed, the breaker opens, the upstream returns and the breaker closes](docs/failover.gif)

That is a real run of [`make demo`](scripts/demo-failover.sh), about 20 seconds. Also as an [asciinema cast](docs/failover.cast).

```sh
go install github.com/omerdikyol/carom/cmd/carom@latest        # or download a binary from Releases
carom -upstream 'socks5://10.0.0.1:1080,http://10.0.0.2:3128'   # listens on 127.0.0.1:1080
curl -x socks5h://127.0.0.1:1080 https://example.com
```

Check a config before you run it, and watch it while it runs:

```sh
carom doctor -config carom.json      # validates the config, ACL, TLS pair, and reaches every upstream
carom top -admin http://127.0.0.1:9090   # live view: state, in-flight, latency per upstream
```

## What it is for

- Giving a fleet of clients one stable egress address while the proxies, VPN exits or SSH tunnels behind it come and go.
- Splitting traffic by destination (`*.corp.example` through one group, everything else through another) with one config and a `SIGHUP` reload.
- Learning how a proxy is built: the parsers are fuzzed, the failure handling is tested end to end, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) says why each decision was made.

It is not a scraping or block-evasion tool, and nothing in it is designed to be one. It does not rotate identities; it routes and fails over.

## What has been measured

| | |
|---|---|
| Requests that failed while one of two upstreams was killed | 0 of 20 in the recording above; 0 of 1002 in the load test ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)) |
| Breaker open after the upstream died | 33 ms in that load test, with probes on |
| Runtime dependencies | 0 (standard library only) |
| Statement coverage of `internal/` | 90.7 %, race detector on; 8 fuzz targets on the parsers |
| Container image | 15 MB, distroless, non-root (`docker build -t carom .`) |

All load numbers are on loopback, on one machine, so they bound the proxy's own overhead and say nothing about a real network.

## Status

Version 0.1. No known users yet, so every claim above is from tests and benchmarks, not from production. The listener refuses to start on a non-loopback address without authentication. Report security problems as in [SECURITY.md](SECURITY.md).

## Features

- SOCKS5 (CONNECT and UDP ASSOCIATE), HTTP CONNECT and plain `http://` forwarding on one port, optionally over TLS
- Six pool strategies: round-robin, random, smooth weighted, least-connections, latency-aware (EWMA), client-sticky (rendezvous hash)
- A circuit breaker per upstream with exponential backoff, and probes that run a real handshake through each upstream
- Named upstream groups with destination routing, hot reload on `SIGHUP`, graceful drain on `SIGTERM`
- Listener auth, destination ACLs (with resolve-then-check and address pinning), idle timeouts, connection caps, one dial budget per request
- Prometheus metrics and a JSON pool view, with no client library

## Usage reference

- Upstreams: `direct`, `socks5://[u:p@]host:port`, `http://[u:p@]host:port` (CONNECT). More via `-upstreams-file` (one per line).
- Strategies (`-strategy`): `roundrobin`, `random`, `weighted` (smooth WRR, `?weight=N` on the upstream URL), `leastconn`, `latency` (EWMA of handshake time), `hash` (weighted rendezvous hashing on client IP, so a client sticks to one upstream). If an upstream fails, the next one is tried within the same request.
- Health: each upstream has a circuit breaker. `-threshold` consecutive failures open it for `-cooldown` (default 30s), doubling per consecutive failure up to 10m. After that one trial connection is let through (half-open): success closes it, failure reopens it. `-probe-interval` adds active TCP probes so dead hops open before traffic finds them and recovered ones are retried right away. A successful probe takes back the failures earlier probes counted; with `-probe-target`, which checks the whole handshake, it ends the streak altogether. A destination that is down never counts against an upstream.
- Scope: SOCKS5 CONNECT and UDP ASSOCIATE, HTTP CONNECT and plain `http://` forwarding (one request per upstream connection, `Connection: close`). No SOCKS5 BIND. The listener and admin API are plain TCP unless you configure TLS (see TLS below); UDP leaves the host directly instead of going through upstream pools. All known limits: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#known-limits).
- Test: `go test -race ./...` (end-to-end: direct, 3-hop chain, failover, rotation).

## Access control

carom refuses to start on a non-loopback address without `-auth`, because that is an open proxy; `-allow-open` overrides it deliberately. Docker: `docker run -p 1080:1080 -e CAROM_AUTH=user:pass carom`.

- `-auth user:pass` (or env `CAROM_AUTH`) makes clients authenticate: SOCKS5 username/password (RFC 1929) and HTTP `Proxy-Authorization: Basic`. Credentials are compared as SHA-256 digests in constant time.
- `-acl rules.txt` restricts destinations. First match wins, default allow:

```
deny  private             # loopback, RFC 1918, link-local, ULA, CGNAT
allow *.example.com 443
deny  *:25
```

  Denied SOCKS5 requests get reply code 2, HTTP clients get 403. CIDR and `private` rules match literal IP targets unless you turn on `-acl-resolve` (see "Checking resolved addresses" below).

## Config, routing and reload

`carom -config carom.json` (see `examples/carom.json`) defines named **groups**, each with its own upstreams, strategy and breaker settings, and **routes** that send a destination (host glob, IP, CIDR or `private`) to a group; first match wins, everything else goes to `default_group`. Unknown fields are rejected, so a typo cannot silently fall back to a default.

- `kill -HUP` rebuilds the pools and ACL from the file. New connections use the new setup, running tunnels finish on the old one. A config that fails validation is logged and the old one stays.
- `SIGINT`/`SIGTERM` stops accepting, waits up to `drain_timeout` (default 15s) for tunnels to finish, then closes the rest.
- Changing `listen` needs a restart.

## Observability

`-admin 127.0.0.1:9090` (or `"admin"` in the config) serves the following. It has no authentication unless you set `-admin-token`, so keep it on a private address:

- `/metrics`: Prometheus text. Connections active/accepted/finished by result (`ok`, `denied`, `auth_failed`, `dial_failed`, `bad_request`), upstream dial-latency histogram, dial failures, bytes in each direction, and per-upstream `up`, in-flight and latency gauges. The registry is about 150 lines in `internal/metrics`, no client library.
- `/pools`: JSON snapshot of every group: breaker state, reopen time, weight, in-flight, EWMA latency.
- `/healthz`: 200 while at least one group has an upstream that isn't held back, 503 otherwise.

## Limits

`limits` in the config (or `-idle-timeout`, `-max-conns`, `-max-conns-per-client`, `-dial-budget`) protect the proxy itself: tunnels with no traffic in either direction are closed after the idle timeout (so a silent peer can't hold goroutines and sockets forever), new connections over the global or per-client cap are closed immediately and counted in `carom_connections_finished_total{result="rejected_*"}`, and one dial budget (default 30s) covers the whole walk through the pool for a request, so a pool of blackholed upstreams can't hold a client for N times the per-hop timeout. Applied at startup, not on reload.

## Development

```
make test    # go vet + go test -race ./...
make bench   # strategy and tunnel-throughput benchmarks
make fuzz    # every parser fuzz target, FUZZ_TIME=15s each
make loadtest # load + chaos report on loopback; see docs/BENCHMARKS.md
```

### Probing through the upstream

`probe_interval` alone checks that each proxy upstream's port accepts a TCP connection. Add `probe_target` (`-probe-target host:port`) and the probe performs the full SOCKS5 / HTTP CONNECT handshake through the upstream to that target, which also catches an upstream that accepts connections but is broken. A probe target that refuses is treated as the target's fault, not the upstream's.

### Checking resolved addresses

CIDR and `private` rules only see literal IPs. With `-acl-resolve` (or `"acl_resolve": true`) carom resolves hostname targets itself and applies the ACL to every address they resolve to, denying if any one is denied. Direct upstreams then connect to the checked address instead of resolving the name a second time, which closes the DNS-rebinding gap. Proxy upstreams resolve the name on their own, so for them the check is advisory.

## TLS

- `-tls-cert`/`-tls-key` (or `"tls": {"cert", "key"}`) serve the proxy listener and the admin listener over TLS, so credentials in `Proxy-Authorization` or SOCKS5 login are not sent in clear. Clients use an HTTPS proxy (`curl -x https://...`) or SOCKS5 inside TLS. `SIGHUP` re-reads the pair, so renewals need no restart.
- `https://host:port?ca=/path/ca.pem` is an upstream that is reached over TLS (CONNECT inside), verified against the system roots or the given CA.
- `-admin-token` (or env `CAROM_ADMIN_TOKEN`) requires `Authorization: Bearer <token>` on `/metrics` and `/pools`; `/healthz` stays open for load balancers.

## UDP

SOCKS5 UDP ASSOCIATE is supported (DNS, QUIC, game traffic). The association lives as long as its TCP control connection. Datagrams go through the same auth, ACL (names are resolved and every address checked) and metrics; replies are only passed back from destinations the client has already sent to, and only to the client's own source port. UDP leaves this host directly rather than through upstream pools, and fragmented datagrams are dropped.

## How this was built

carom was built on 2026-12-15 by the repository owner working with AI coding agents (Claude and Gemini models), then reviewed by other agents. That is why the history is dense: 70-odd commits on feature branches in one day, with real timestamps. The commit prefix `CVS-14` refers to a private task board and means nothing outside it.

What backs the code up is checkable, not asserted: `go test -race ./...`, the fuzz targets (`make fuzz`), staticcheck and govulncheck in CI, and the load and chaos harness behind [docs/BENCHMARKS.md](docs/BENCHMARKS.md). The review rounds found real bugs (a numeric-IP ACL bypass, an idle timeout that cut one-way downloads, a half-open trial that could be wasted); the fixes and their regression tests are in the history.


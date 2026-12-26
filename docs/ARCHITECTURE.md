# Architecture

```
            clients                                   carom                                     upstreams
  SOCKS5 / HTTP CONNECT ──► Server.Serve ──► admit (caps) ──► handshake parse ──► ACL ──► Router ──► Pool ──► Upstream.Dial ──► SOCKS5 hop
                                                  │                 │                     │         │            │              HTTP CONNECT hop
                                                  │           auth (RFC 1929 /            │      Strategy       direct
                                                  │           Proxy-Authorization)   config.Router  + breaker
                                                  └──────────────── metrics ◄──────────────┴─────────┴────────────┘
                                                                         ▲
                                                           admin: /metrics /pools /healthz
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/carom` | Flags, config loading, SIGHUP reload, signal-driven drain. Flag mode is turned into a one-group config so both modes share one code path. |
| `internal/proxy` | (`udp.go`: UDP ASSOCIATE.) Listener, protocol sniffing (first byte `0x05` = SOCKS5, anything else = HTTP), the two server-side handshakes, auth, ACL enforcement, relay, connection tracking, limits, graceful shutdown. |
| `internal/upstream` | One hop: `direct`, SOCKS5 client (RFC 1928/1929) or HTTP CONNECT client. Classifies errors into *upstream* failures and *destination* failures (`TargetError`). |
| `internal/pool` | Members, strategies, circuit breaker, active probes, snapshots. |
| `internal/config` | Strict JSON schema, validation, building named groups and the destination router. |
| `internal/acl` | Rule engine and the `Pattern` type shared with routing. |
| `internal/metrics`, `internal/admin` | Prometheus text registry; the HTTP endpoints. |

## Decisions worth knowing

**Destination errors never penalise an upstream.** A refused port, an unreachable host (SOCKS5 reply 3–6) or an upstream's 502/503/504 means the hop worked and the target didn't. Treating those as upstream failures made one bad request open every breaker in the pool; the fix and its regression test are in `TestTargetFailureDoesNotSidelineUpstreams`.

**Strategies rank, the pool decides health.** `Strategy.Rank` only orders the members the breaker lets through; failover candidates come from that same ranking, and held-back members are appended last so a fully-down pool still gets tried instead of failing instantly.

**Circuit breaker.** closed → (threshold consecutive failures) → open for `cooldown · 2^trips` (capped) → half-open: exactly one connection is offered as the trial, success closes and resets the backoff, failure reopens with a longer one. Only the connection that holds the trial (`OrderTrial`) can reopen a half-open breaker; other requests that reach the member as a last resort can still succeed, and a success closes it, but their failures change nothing. A trial that was handed out but never dialled (a faster member answered) expires after 10 s so the member cannot be stuck half-open. Failures of a member that is already open (last-resort attempts) do not escalate the backoff. A successful probe of a closed member also clears failures, but only as far as it can see: a `probe_target` handshake ends the streak, while a TCP-only probe takes back just the probe failures, so an upstream that accepts connections and fails handshakes still opens.

**Hot reload swaps a pointer, not state.** `SIGHUP` builds a complete new `Router` (new pools, new probes) and an ACL, validates both, then swaps them atomically. New connections see the new setup; tunnels already running finish on the old pools, whose probes are stopped. A failed reload leaves the old setup untouched. Breaker state and EWMA latencies do not carry over, by design: a config change may have changed what the upstreams are.

**One policy per connection.** The router and the ACL live in a single immutable `policy` swapped with one atomic store and loaded once per connection, so a reload cannot be seen half applied (new ACL with old routes). Everything an unauthenticated client can make the server buffer is capped: the SOCKS5 handshake is length-prefixed, and the HTTP request head is limited to 64 KiB before the cap is lifted for the tunnel.

**Shutdown has two stages.** `Shutdown` first stops accepting and lets requests that are already past accept finish, including ones still dialling. Only when the drain deadline passes does it cancel in-flight dials and close every tracked connection. A request is never answered "200 / success" and then dropped: the upstream connection is registered before the reply is sent.

**Idle means idle in both directions.** The two copy goroutines share a last-activity timestamp, so a long one-way download is not cut when the quiet direction hits its read deadline; when the tunnel really is idle, or a copy fails, both sockets are closed so neither goroutine lingers.

**Validation before interpolation.** Anything from a client that ends up inside another protocol's bytes (a SOCKS5 domain name inside an `HTTP CONNECT` line to an upstream) goes through `upstream.ValidHost` first. The fuzz targets assert that no accepted target can contain a control byte or ambiguous delimiter; they found one real gap (`]` in a domain name) during development, kept as a regression seed in `testdata/`.

**HTTP CONNECT replies are read byte by byte.** A buffered reader could swallow tunnel data the server sends immediately after the `200` (SSH and SMTP servers speak first).

Hostnames whose last label is numeric (`2130706433`, `0x7f000001`, `127.1`) are rejected outright. Those are legacy `inet_aton` spellings of IPv4 addresses that libc resolvers and many proxies accept but IP/CIDR ACL rules, which only see canonical dotted quads, would never match.

## UDP ASSOCIATE

`internal/proxy/udp.go`. Two sockets per association: a *relay* socket the client talks to, and a separate *out* socket for destinations, so a destination can never impersonate the client. The first datagram from the control connection's IP fixes the client's source port; other IPs and ports are ignored. Replies are forwarded only from addresses the client has sent to (capped at 1024 per association), which keeps the relay from being used as an open reflector. Closing the control connection closes both sockets; an idle association ends after `idle_timeout` (5 min by default).

## Concurrency model

One goroutine per client connection plus two copy goroutines per tunnel. Shared state is small: the pool's breaker state under one mutex, in-flight counts and EWMA as atomics, the router and ACL as atomic pointers, the connection set under the server mutex. Everything is run under `-race` in CI.

## Known limits

- No SOCKS5 BIND. UDP ASSOCIATE leaves the host directly instead of through upstream pools, and drops fragments (`FRAG != 0`). Plain-HTTP forwarding handles `http://` request lines one request per upstream connection (no keep-alive reuse, no HTTP/2, no `Upgrade`/WebSocket outside CONNECT).
- CIDR/`private` ACL rules match literal IPs unless `acl_resolve` is on. Even then, proxy upstreams resolve the name themselves, so the check is advisory for them; only `direct` upstreams are pinned to the checked address.
- Probes check TCP reachability by default; with `probe_target` they run a full handshake through the upstream, but still only to that one target.
- The `latency` strategy never re-explores a member once it has a bad average, apart from breaker recovery.
- TLS is optional and off by default; the admin API authenticates with one shared bearer token, no per-user accounts.
- Limits (`limits`, `-max-conns`, …) and `listen` apply at startup, not on reload.

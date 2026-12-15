# Hopper Load & Chaos Benchmarks

- **Machine:** `arm64` (`Mac16,1`)
- **Go version:** `go version go1.25.3 darwin/arm64`
- **Date:** `2026-12-15 21:33:47 +03` (`2026-12-15T18:33:47Z`)
- **Command:** `go run ./tools/loadtest -hopper bin/hopper -duration 10s -clients 64   # or: make loadtest`

## Load & Chaos Test Report

- **Binary:** `bin/hopper`
- **Clients:** `64`
- **Network:** everything runs on one machine over loopback (target, fake upstreams, load generator and hopper share the CPU), so these are upper bounds on proxy overhead, not network performance.
- **Duration:** `10s`

### (a) Throughput

Config: `64` concurrent SOCKS5 clients, `4` local SOCKS5 upstreams (`roundrobin`), `2048 KiB` echo payload per connection, target duration `10s`.

| Metric | Value |
|---|---|
| Elapsed | 10.001s |
| Completed connections | 6085 (failed: 0) |
| Connection rate | 608.4 conns/s |
| Payload throughput (one-way) | 1216.88 MB/s |
| Relayed throughput (client + echo) | 2433.75 MB/s |
| Connect latency p50 | 47.619ms |
| Connect latency p95 | 69.643ms |
| Connect latency p99 | 84.953ms |
| Hopper `/metrics` `hopper_bytes_total` | 25595492334 bytes |

### (b) Strategy Comparison

Config: `4` local SOCKS5 upstreams (`up-0..up-2` fast, `up-3` with `+50ms` handshake delay), `10s` per strategy. For `weighted`, weights are `4, 2, 1, 1`. Counts are read from `/metrics` (`hopper_upstream_dial_seconds_count`).

| Strategy | up-0 | up-1 | up-2 | up-3 (+50ms) | Total Dials | Failed |
|---|---:|---:|---:|---:|---:|---:|
| roundrobin | 500 (25.0%) | 500 (25.0%) | 500 (25.0%) | 497 (24.9%) | 1997 | 0 |
| weighted | 999 (50.0%) (w=4) | 500 (25.0%) (w=2) | 250 (12.5%) (w=1) | 249 (12.5%) (w=1) | 1998 | 0 |
| leastconn | 1983 (99.2%) | 15 (0.8%) | 1 (0.1%) | 0 (0.0%) | 1999 | 0 |
| latency | 598 (30.0%) | 111 (5.6%) | 1276 (63.9%) | 11 (0.6%) | 1996 | 0 |

### (c) Chaos (Upstream Kill & Revival)

Config: `4` local SOCKS5 upstreams (`roundrobin`), `threshold=2`, `cooldown=10s`, `probe_interval=500ms`, `dial_budget=5s`.

| Metric | Measured |
|---|---|
| Success rate before kill | 100.00% (666/666) |
| Success rate during outage | 100.00% (1002/1002) |
| Success rate after recovery | 100.00% (667/667) |
| Time to breaker `open` in `/pools` | 33ms |
| Time until traffic stopped hitting killed upstream | 33ms (2 dial failures observed) |
| Time from revive to breaker `closed` | 154ms (167 connections routed after recovery) |

### (d) Memory (2000 Idle Tunnels)

Measured via `ps -o rss= -p <PID>` on the `hopper` process (`idle_timeout=5m`, `max_conns=0`).

| Metric | Value |
|---|---|
| Idle tunnels held open | 2000 / 2000 (`hopper_connections_active=2000`) |
| RSS before | 10288 KiB (10.05 MiB) |
| RSS after 2000 tunnels | 161344 KiB (157.56 MiB) |
| RSS delta | +151056 KiB (+147.52 MiB) |
| Estimated RSS per idle tunnel | 75.53 KiB |
| RSS after closing tunnels | 161920 KiB (158.12 MiB) |

## Reading the numbers

The tables above are measured by `tools/loadtest`; this section is interpretation, not measurement. Re-run with `make loadtest`; absolute numbers move between runs (a second 3 s run gave 541 conns/s against 608 here), the shapes do not.

- **Throughput.** Everything runs on loopback in one machine, so these are upper bounds on proxy overhead (the echo target, the fake upstreams, the load generator and hopper share the CPU), not network numbers. Connect latency includes a SOCKS5 handshake to hopper plus one to a fake upstream, under 64 concurrent clients.
- **Strategies.** `roundrobin` and `weighted` hit their targets exactly. `leastconn` sends almost everything to the first upstream because these connections are short and mostly do not overlap, so the in-flight counts are usually all zero and ties go to configuration order; it only spreads load when connections are long-lived. `latency` starves the slow upstream (0.6 %, versus 25 % under round-robin) but flaps between the three near-identical fast ones, because the ranking follows whichever EWMA is momentarily lowest.
- **Chaos.** Success stays at 100 % through the outage because a failed dial falls through to the next upstream inside the same request; the cost is the two failed dials before the breaker opens (`threshold=2`). Recovery to `closed` is fast here because the probe notices the revived port and releases a trial immediately instead of waiting out the cooldown.
- **Memory.** About 75 KiB per idle tunnel. That is consistent with two 32 KiB copy buffers held while a read is blocked (`copyIdle` takes its buffer before it knows data will arrive), two goroutine stacks and a 4 KiB `bufio.Reader`. Holding the buffer only after the first byte arrives would cut most of it; this is the obvious next optimisation, not yet done.

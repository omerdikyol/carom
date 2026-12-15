# carom Load & Chaos Test Tool

End-to-end load, strategy, chaos, and memory test harness for `carom` (`package main`, Go standard library only).

The tool starts a local TCP echo pool and in-process fake SOCKS5 CONNECT upstream servers, launches a compiled `carom` binary as a subprocess with a generated JSON config (`admin` API enabled for `/metrics`, `/pools`, and `/healthz`), runs four scenarios, and emits a Markdown report.

## Prerequisites

- Go 1.25+
- A compiled `carom` binary

Build `carom` (for example into a temporary directory):

```sh
go build -o /tmp/carom ./cmd/carom
```

## Usage

```sh
go run ./tools/loadtest -carom /tmp/carom
```

Write the report directly to a Markdown file:

```sh
go run ./tools/loadtest -carom /tmp/carom -duration 10s -clients 64 -out docs/BENCHMARKS.md
```

Quick verification run:

```sh
go run ./tools/loadtest -carom /tmp/carom -duration 5s
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `-carom` | `carom` | Path to the compiled `carom` binary (or binary name in `PATH`). |
| `-duration` | `10s` | Target duration for throughput and per-strategy/chaos phases. |
| `-clients` | `64` | Number of concurrent client goroutines (capped at 16 for paced strategy/chaos scenarios). |
| `-out` | `""` | Output file path for the Markdown report (defaults to stdout). |

## Scenarios

1. **(a) Throughput** — `C` concurrent SOCKS5 clients push and verify `2 MiB` echo payloads through `carom` (`roundrobin` over 4 local SOCKS5 upstreams) for `-duration`. Reports `conns/s`, one-way payload and bidirectional relayed `MB/s`, `p50`/`p95`/`p99` client-side connect latency, and `/metrics` `carom_bytes_total`.
2. **(b) Strategy Comparison** — Compares `roundrobin`, `weighted` (`4, 2, 1, 1`), `leastconn`, and `latency` across 4 upstreams where `up-3` adds a `50ms` handshake delay. Reports per-upstream dial distribution from `/metrics` (`carom_upstream_dial_seconds_count`).
3. **(c) Chaos** — Runs steady traffic over 4 upstreams (`roundrobin`, `threshold=2`, `cooldown=10s`, `probe_interval=500ms`), kills `up-0` mid-run (closing its listener and active connections), measures success rate before/during/after, time until `/pools` reports `open`, time until `carom_upstream_dial_failures_total` stops increasing, and recovery time back to `closed` after reviving `up-0` on the same port.
4. **(d) Memory** — Samples `ps -o rss= -p <PID>` before and after opening and holding `2000` concurrent idle SOCKS5 tunnels (`idle_timeout=5m`, `max_conns=0`), cross-checking `carom_connections_active` in `/metrics`.
